"""What the server is doing right now: how busy each processor core is, how much memory is in use and by whom, and a short history of both.

Everything comes from /proc, so it costs next to nothing and needs no extra program. A sample is taken every few seconds by VMOS itself (so the graph
already has a past when the page is opened) and more often while somebody is looking at it. Nothing is written to disk.
"""
from __future__ import annotations

import os
import threading
import time
from collections import deque

KEEP = 600            # samples kept: about 20 minutes when the page is open, longer when it is not
EVERY = 1.9           # seconds between samples, however many pages are asking
TOP = 7               # programs named one by one in the list of who uses the memory; the rest are added up
SMALL = 24 << 20      # a program holding less than this is not worth a line of its own
MCORES_PER_CORE = 4   # the Performance page draws each real logical core as this many finer "mCore" squares; a real core cannot be measured any finer than its own one number, so its mCores all show that number


def read_cpu(proc="/proc"):
    """[(busy, total)] for every logical core, in clock ticks since the server started.

    On a real computer that is all there is to it. On a virtual machine (this server usually is one) the host can also "steal" a slice of a
    tick from a vCPU to run something else on it instead -- another VM, or the host's own work -- and the guest's own /proc/stat reports that
    slice separately, as "steal", rather than folding it into idle. A guest that is not given real CPU time is not doing any work of its own
    regardless of why, so steal counts the same way idle does here: not busy. Counting it as busy instead (an easy mistake, since it is not
    idle either) is exactly what used to make every core flash to 100% the moment the host, not this server, got briefly busy -- a real but
    misleading reading, blamed on the wrong machine, and occasional because host contention is."""
    out = []
    with open(f"{proc}/stat") as f:
        for line in f:
            if not (line.startswith("cpu") and line[3:4].isdigit()):
                continue
            n = [int(x) for x in line.split()[1:]]
            n += [0] * (8 - len(n))
            idle = n[3] + n[4] + n[7]                  # waiting for the disk, and waiting for the host to give this vCPU a turn, are not work for the core
            total = sum(n[:8])                         # (guest time is already part of user time)
            out.append((total - idle, total))
    return out


def read_mem(proc="/proc"):
    """The server's memory in bytes: total, used (what cannot simply be given back), available, free, cache, and swap."""
    m = {}
    with open(f"{proc}/meminfo") as f:
        for line in f:
            k, _, v = line.partition(":")
            p = v.split()
            if p:
                m[k] = int(p[0]) * (1024 if len(p) > 1 else 1)
    total = m.get("MemTotal", 0)
    free = m.get("MemFree", 0)
    cache = m.get("Buffers", 0) + m.get("Cached", 0)
    avail = m.get("MemAvailable", free + cache)
    st, sf = m.get("SwapTotal", 0), m.get("SwapFree", 0)
    return {"total": total, "used": max(0, total - avail), "available": avail, "free": min(free, avail), "cache": cache,
            "swap_total": st, "swap_used": max(0, st - sf)}


def read_procs(proc="/proc"):
    """{pid: (name, parent pid, bytes)}. The bytes are what the program holds for itself, not files it merely has open: its own pages plus shared memory."""
    out = {}
    try:
        names = os.listdir(proc)
    except OSError:
        return out
    for d in names:
        if not d.isdigit():
            continue
        try:
            with open(f"{proc}/{d}/status") as f:
                txt = f.read()
        except OSError:                                # gone since the list was made, or hidden
            continue
        v = {}
        for line in txt.splitlines():
            k, _, rest = line.partition(":")
            if k in ("Name", "PPid", "RssAnon", "RssShmem", "VmRSS"):
                v[k] = rest.strip()
        try:
            kb = (int(v["RssAnon"].split()[0]) + int(v.get("RssShmem", "0 kB").split()[0])) if "RssAnon" in v else int(v["VmRSS"].split()[0])
            out[int(d)] = (v.get("Name", "?"), int(v.get("PPid", "0") or 0), kb * 1024)
        except (KeyError, ValueError, IndexError):     # a kernel thread has no memory of its own
            continue
    return out


def breakdown(procs, used, me, machines, index=None):
    """Who holds the memory that is in use. Rows biggest first: {key, label, kind, bytes, count} and, for a machine, `given` (what it was allowed).

    me        the pid of VMOS itself; the programs it started (not the machines) are added up as "VMOS helpers"
    machines  {pid: {"name", "given"}} of the awake machine(s)
    index     Index.stats()'s own answer, if there is one: added to Yado One's own row as `index`, since /proc can say how big that process is
              but nothing about what is inside it -- the one thing on this list a person could actually do something about.
    """
    kids = {}
    for pid, (_, ppid, _) in procs.items():
        kids.setdefault(ppid, []).append(pid)
    helpers, todo = set(), list(kids.get(me, []))
    while todo:
        p = todo.pop()
        if p in helpers or p in machines:
            continue
        helpers.add(p)
        todo += kids.get(p, [])
    rows, groups = [], {}
    for pid, (name, _, b) in procs.items():
        if pid in machines:
            mc = machines[pid]
            rows.append({"key": f"vm:{pid}", "label": mc["name"], "kind": "machine", "bytes": b, "count": 1, "given": mc.get("given", 0)})
        elif pid == me:
            row = {"key": "vmos", "label": "Yado One", "kind": "vmos", "bytes": b, "count": 1}
            if index:
                row["index"] = index
            rows.append(row)
        elif pid in helpers:
            g = groups.setdefault("\0helpers", {"key": "helpers", "label": "Yado One helpers", "kind": "helper", "bytes": 0, "count": 0})
            g["bytes"] += b
            g["count"] += 1
        else:
            g = groups.setdefault(name, {"key": f"p:{name}", "label": name, "kind": "program", "bytes": 0, "count": 0})
            g["bytes"] += b
            g["count"] += 1
    progs = sorted((g for g in groups.values() if g["kind"] == "program"), key=lambda g: -g["bytes"])
    named, rest = [], {"key": "others", "label": "", "kind": "program", "bytes": 0, "count": 0}
    for g in progs:
        if len(named) < TOP and g["bytes"] >= SMALL:
            named.append(g)
        else:
            rest["bytes"] += g["bytes"]
            rest["count"] += g["count"]
    rows += named + [g for g in groups.values() if g["kind"] == "helper" and g["bytes"] > 0]
    if rest["count"]:
        rest["label"] = "Other programs" if named else "Programs"
        rows.append(rest)
    rows = [r for r in rows if r["bytes"] > 0]
    left = used - sum(r["bytes"] for r in rows)
    if left > SMALL:                                   # what no program owns: the kernel, drivers, buffers for the network and disks
        rows.append({"key": "system", "label": "System and drivers", "kind": "system", "bytes": left, "count": 0})
    rows.sort(key=lambda r: (r["kind"] == "system", r["kind"] == "program" and r["key"] == "others", -r["bytes"]))
    return rows


def cpu_model(proc="/proc"):
    try:
        with open(f"{proc}/cpuinfo") as f:
            for line in f:
                if line.lower().startswith("model name"):
                    return " ".join(line.partition(":")[2].split())
    except OSError:
        pass
    return ""


class Perf:
    def __init__(self, proc="/proc", keep=KEEP):
        self.proc = proc
        self.mu = threading.Lock()
        self.hist = deque(maxlen=keep)
        self._prev = None
        self._last = 0.0
        self.model = cpu_model(proc)

    def _cores(self):
        cur = read_cpu(self.proc)
        if self._prev is None or len(self._prev) != len(cur):
            self._prev = cur
            time.sleep(0.25)                           # the very first look needs a second reading to say anything
            cur = read_cpu(self.proc)
        out = []
        for (b0, t0), (b1, t1) in zip(self._prev, cur):
            out.append(round(min(100.0, max(0.0, 100.0 * (b1 - b0) / (t1 - t0))), 1) if t1 > t0 else 0.0)
        self._prev = cur
        return out

    def sample(self, now=None, force=False):
        """Take a reading unless one was taken a moment ago. Returns the latest {t, cores, cpu, used, available, total}."""
        now = time.time() if now is None else now
        with self.mu:
            if self.hist and not force and 0 <= now - self._last < EVERY:
                return self.hist[-1]
            cores = self._cores()
            mem = read_mem(self.proc)
            row = {"t": round(now, 1), "cores": cores, "cpu": round(sum(cores) / len(cores), 1) if cores else 0.0,
                   "used": mem["used"], "available": mem["available"], "total": mem["total"]}
            self.hist.append(row)
            self._last = now
            return row

    def cores_now(self):
        """Each logical core's busy percent, read fresh right now -- not the throttled reading sample() feeds into history (EVERY seconds, for the
        slower memory graph and machine list). For a page that wants to redraw the live processor grid itself much more often than that."""
        with self.mu:
            return self._cores()

    def history(self, since=0.0):
        with self.mu:
            return [[r["t"], r["cpu"], r["used"], r["available"]] for r in self.hist if r["t"] > since]

    def view(self, me, machines, since=0.0, now=None, index=None):
        """Everything the Performance page shows, in one answer. `since` is the time of the last point the page already has."""
        row = self.sample(now)
        mem = read_mem(self.proc)
        try:
            load = [round(x, 2) for x in os.getloadavg()]
        except OSError:
            load = []
        return {"time": row["t"], "interval": EVERY,
                "cpu": {"cores": row["cores"], "busy": row["cpu"], "load": load, "model": self.model, "count": len(row["cores"])},
                "memory": mem, "uses": breakdown(read_procs(self.proc), mem["used"], me, machines, index), "history": self.history(since)}
