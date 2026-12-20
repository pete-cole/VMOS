"""Storage: the drives of the server, pools made of them, and volumes (encrypted virtual disks) that are attached to machines.

A *pool* is a place where volumes are kept: a single drive, a RAID array of several, or something that was already on the server. A *volume* is an encrypted disk file on a pool, exactly like a
machine's own disk (same encryption, same disk server), that can be given to one or more machines. Changing real drives is the root helper's work (deploy/storhelper.py); this class decides,
checks, asks the administrator for the password, and remembers. Everything it keeps is in the vault's index (`stor:pool:<id>`, `stor:vol:<id>`), so a pool and its volumes are known again after a restart."""
from __future__ import annotations

import json
import os
import secrets
import shutil
import threading
import time
from pathlib import Path

from ..blockstore import DiskStore
from ..crypto import PolicyError
from . import cmds as C
from . import model as M
from .host import DemoHost, HostError, RealHost
from .netmgr import NetMixin

MAX_PER_VM = 6                       # volumes one machine can have (a SATA controller has six ports)
MIN_GB, KEEP = 1, 0.98               # smallest volume; the share of a pool that volumes may add up to (the rest keeps the filesystem from filling up)
SYSTEM = {"id": "system", "name": "This server's main drive", "kind": "system", "level": "", "fs": "", "mount": "", "array": "", "disks": [], "size": 0, "created": 0}


def now():
    return time.time()


class StorageManager(NetMixin):
    def __init__(self, core, host=None):
        self.c = core
        self.mu = threading.RLock()
        cfg = core.cfg
        if host is None:
            demo = cfg.staging or os.environ.get("VMOS_STORAGE_DEMO") == "1"
            host = DemoHost(cfg, Path(cfg.vault_dir) / "stor-demo", step_s=0.8) if demo else RealHost(cfg)
        self.host = host

    # ---- what is remembered ---------------------------------------------------------------------------------------------------------------------
    @property
    def ix(self):
        return self.c.index

    def _need_vault(self):
        if not getattr(self.c.vault, "unlocked", False) or self.ix is None:
            raise PolicyError("Unlock the vault first.")

    def _raw(self, prefix):
        out = []
        for k, v in sorted(self.ix.kv_list(prefix).items()):
            try:
                out.append(json.loads(v))
            except ValueError:
                pass
        return out

    def pools(self, system=True):
        self.settle()
        ps = self._raw("stor:pool:")
        ps.sort(key=lambda p: p.get("created", 0))
        return ([dict(SYSTEM)] if system else []) + ps

    def pool(self, pid):
        return next((p for p in self.pools() if p["id"] == pid), None)

    def _put(self, kind, rec):
        self.ix.kv_set(f"stor:{kind}:{rec['id']}", json.dumps(rec))
        self.ix.save()

    def _del(self, kind, rid):
        self.ix.kv_del(f"stor:{kind}:{rid}")
        self.ix.save()

    def volumes_raw(self):
        return sorted(self._raw("stor:vol:"), key=lambda v: (v.get("created", 0), v["id"]))       # in the order they were made, so a machine's disks keep the same order every start

    def volume(self, vid):
        v = next((v for v in self.volumes_raw() if v["id"] == vid), None)
        if not v:
            raise PolicyError("There is no such volume.")
        return v

    # ---- jobs for the helper --------------------------------------------------------------------------------------------------------------------
    def _pending(self):
        raw = self.ix.kv_get("stor:pending")
        try:
            return json.loads(raw) if raw else None
        except ValueError:
            return None

    def _start(self, op, args, pending=None):
        try:
            jid = self.host.submit(op, args)
        except HostError as e:
            raise PolicyError(str(e))
        if pending is not None:
            self.ix.kv_set("stor:pending", json.dumps({**pending, "job": jid, "at": now()}))
            self.ix.save()
        return jid

    def settle(self):
        """When the helper has finished what was asked, remember the result: a new pool is written down, a removed one forgotten."""
        with self.mu:
            if self.ix is None:
                return
            p = self._pending()
            if not p:
                return
            j = self.host.job()
            if not j or j.get("id") != p["job"]:
                if now() - p.get("at", 0) > 600:                    # the helper never took it
                    self.ix.kv_del("stor:pending")
                    self.ix.save()
                return
            if j["state"] == "running":
                return
            self.ix.kv_del("stor:pending")
            if j["state"] == "done":
                r = j.get("result") or {}
                if p["kind"] in ("create", "adopt"):
                    rec = {**p["rec"], "mount": r.get("mount", p["rec"]["mount"]), "uuid": r.get("uuid", ""), "device": r.get("device", ""), "array": r.get("array", p["rec"].get("array", "")),
                           "members": r.get("members", []), "created": now()}
                    self.ix.kv_set(f"stor:pool:{rec['id']}", json.dumps(rec))
                elif p["kind"] == "remove":
                    self.ix.kv_del(f"stor:pool:{p['pool']}")
                self.c.audit.log("storage.done", op=j.get("op"), pool=p.get("pool") or p.get("rec", {}).get("id", ""))
            else:
                self.c.audit.log("storage.failed", op=j.get("op"), error=str(j.get("error", ""))[:200])
            self._settle_net(p, j)
            self.ix.save()

    def job(self):
        self.settle()
        return self.host.job()

    # ---- looking at the server --------------------------------------------------------------------------------------------------------------------
    def view(self):
        snap = self.host.snapshot()
        ps = self.pools(False)
        return snap, M.disks(snap, ps), M.arrays(snap), ps

    def overview(self):
        self._need_vault()
        snap, dview, arrs, ps = self.view()
        ok, why = self.host.ready()
        vols = self.volumes_list()
        pools = [self._pool_view(p, dview, arrs, vols) for p in self.pools()]
        job = self.job()
        machines = self.machines()
        net = self.net_overview(machines)
        out = {"demo": self.host.demo, "helper": {"ok": ok, "why": why, "fix": "cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan"},
               "missing": self.host.tool_packages(), "disks": dview, "arrays": arrs, "adoptable": M.adoptable(snap, dview), "pools": pools, "volumes": vols, "machines": machines,
               "job": job, "alerts": self.alerts(dview, arrs, pools) + self.net_alerts(net), **net, "limits": {"per_vm": MAX_PER_VM, "min_gb": MIN_GB}, "goals": [{"id": g, "text": M.GOAL_TEXT[g]} for g in C.GOALS],
               "levels": {k: {"name": v["name"], "plain": v["plain"], "min": v["min"]} for k, v in C.LEVELS.items()}, "at": now()}
        return out

    def _pool_view(self, p, dview, arrs, vols):
        mine = [v for v in vols if v["pool"] == p["id"]]
        ok, why = self.host.available(p)
        u = self.host.usage(p) if ok else {"total": p.get("size", 0), "free": 0, "used": 0}
        by = {d["key"]: d for d in dview}
        members = [{"key": d["key"], "name": by[d["key"]]["name"] if d["key"] in by else d.get("name", "?"), "title": by[d["key"]]["title"] if d["key"] in by else d.get("title", d.get("name", "?")),
                    "size": d.get("size", 0), "missing": d["key"] not in by, "health": by[d["key"]].get("health") if d["key"] in by else None} for d in p.get("disks", [])]
        arr = next((a for a in arrs if a["name"] == p.get("array")), None) if p.get("array") else None
        status, text = ("ok", "Healthy") if ok else ("offline", "Not available: " + why)
        if ok and arr and arr["status"] != "healthy":
            status, text = arr["status"], arr["text"]
        elif ok and any(m["missing"] for m in members):
            status, text = "degraded", "A drive is missing"
        committed = sum(v["size"] for v in mine)
        p_out = {**p, "level_name": C.LEVELS[p["level"]]["name"] if p.get("level") in C.LEVELS else ("Existing array" if p.get("array") else "Existing filesystem" if p["kind"] == "adopted" else "A NAS folder" if p["kind"] == "network" else ""),
                 "status": status, "text": text, "total": u["total"], "free": u["free"], "used": u["used"], "committed": committed, "volumes": len(mine), "members": members,
                 "array_info": arr, "available": ok, "room_gb": self.available_gb(p["id"]) if ok else 0, "can_remove": p["id"] != "system" and not mine,
                 "why_not": "" if p["id"] != "system" and not mine else "This is the server's own drive." if p["id"] == "system" else f"Delete its {len(mine)} volume{'s' if len(mine) > 1 else ''} first."}
        if p["id"] == "system":
            p_out["same_drive"] = True
        return p_out

    def alerts(self, dview, arrs, pools):
        out = []
        for a in arrs:
            if a["status"] == "degraded":
                out.append({"level": "bad", "text": f"The RAID array {a['name']} is degraded: a drive has failed or is missing. Replace it soon, or the next failure loses data.", "where": "pools"})
            elif a["status"] == "rebuilding":
                out.append({"level": "info", "text": f"The RAID array {a['name']} is rebuilding ({a['text'].split('(')[-1].rstrip(')') if a['progress'] is not None else 'in progress'}). It is safe to use, but a drive failing now would be serious.", "where": "pools"})
        for d in dview:
            h = d.get("health") or {}
            if h.get("ok") is False:
                out.append({"level": "bad", "text": f"{d['title']} ({d['name']}) says it is failing. Back up what is on it and replace it.", "where": "disks"})
            elif (h.get("realloc") or 0) > 0 or (h.get("pending") or 0) > 0:
                out.append({"level": "warn", "text": f"{d['title']} ({d['name']}) has bad sectors ({h.get('realloc') or 0} moved, {h.get('pending') or 0} waiting). It still works, but keep an eye on it.", "where": "disks"})
        for p in pools:
            if not p["available"]:
                out.append({"level": "bad", "text": f"The pool “{p['name']}” is not available. {p['text'].removeprefix('Not available: ').rstrip('.')}. Machines that use its volumes will not start.", "where": "pools"})
            elif p["total"] and p["used"] / p["total"] > 0.9:
                out.append({"level": "warn", "text": f"The pool “{p['name']}” is {p['used'] * 100 // p['total']} % full.", "where": "pools"})
        return out

    # ---- machines ---------------------------------------------------------------------------------------------------------------------------------
    def machines(self):
        out = []
        for m in self.ix.vms():
            vid = m["id"]
            try:
                if self.c.is_template_copy(vid):
                    continue
            except Exception:
                pass
            running = self.c.is_running(vid)
            frozen = (self.c._vmdir(vid) / "ram.state.enc").exists()
            keyed = bool(self.c.accounts.keyed(vid))
            why = ("It belongs to a person; volumes can only be attached to machines nobody owns." if keyed else "It is running. Shut it down first." if running else
                   "It is frozen (its memory is saved). Resume it, shut it down, then try again." if frozen else "")
            out.append({"id": vid, "name": m["name"], "running": running, "frozen": frozen, "keyed": keyed, "os": M.os_of(m), "can_change": not why, "why": why})
        return out

    def _machine(self, vid):
        m = next((m for m in self.machines() if m["id"] == vid), None)
        if not m:
            raise PolicyError("There is no such machine.")
        return m

    # ---- volumes ----------------------------------------------------------------------------------------------------------------------------------
    def volumes_list(self):
        names = {m["id"]: m["name"] for m in self.ix.vms()}
        pools = {p["id"]: p for p in self.pools()}
        out = []
        for v in self.volumes_raw():
            p = pools.get(v["pool"])
            ok, why = self.host.available(p) if p else (False, "its pool was removed")
            att = [{"vm": a["vm"], "name": names.get(a["vm"], "(deleted machine)"), "ro": bool(a.get("ro")), "running": self.c.is_running(a["vm"])} for a in v.get("attach", [])]
            out.append({**{k: v[k] for k in ("id", "name", "size", "pool", "serial", "created")}, "pool_name": p["name"] if p else "?", "available": ok, "why": why, "attach": att,
                        "used": self._used(v, p) if ok else 0, "note": v.get("note", "")})
        return out

    def _root(self, v, p=None):
        p = p or self.pool(v["pool"])
        return self.host.pool_dir(p) / v["id"]

    def _used(self, v, p):
        try:
            return os.stat(self._root(v, p) / "data" / "disk.xts").st_blocks * 512
        except OSError:
            return 0

    def _keys(self, vid):
        s = self.c.vault.subkey
        return s(f"vol:{vid}:disk", 64), s(f"vol:{vid}:mac"), s(f"vol:{vid}:meta"), self.c.vault.admin_pub

    def store_of(self, v):
        key = (f"vol-{v['id']}", "data")
        if key not in self.c.stores:
            self.c.stores[key] = DiskStore.open(self._root(v), v["id"], *self._keys(v["id"]), max_snaps=2, name="data")
        return self.c.stores[key]

    def available_gb(self, pid):
        p = self.pool(pid)
        if not p:
            return 0
        ok, _ = self.host.available(p)
        if not ok:
            return 0
        u = self.host.usage(p)
        committed = sum(v["size"] for v in self.volumes_raw() if v["pool"] == pid)
        room = u["total"] * KEEP - committed
        if pid == "system":
            room = min(room, u["free"] * 0.9)
        return max(0, int(room)) // (1 << 30)

    def create_volume(self, admin_pw, name, pool, size_gb, attach=()):
        self._need_vault()
        name = (name or "").strip()
        if not name or len(name) > 40:
            raise PolicyError("Give the volume a name (up to 40 letters).")
        if any(v["name"].lower() == name.lower() for v in self.volumes_raw()):
            raise PolicyError(f"There is already a volume called “{name}”.")
        p = self.pool(pool)
        if not p:
            raise PolicyError("Choose a pool for the volume.")
        ok, why = self.host.available(p)
        if not ok:
            raise PolicyError(f"The pool “{p['name']}” is not available: {why}")
        size_gb = int(size_gb or 0)
        if size_gb < MIN_GB:
            raise PolicyError(f"A volume is at least {MIN_GB} GB.")
        room = self.available_gb(pool)
        if size_gb > room:
            raise PolicyError(f"The pool “{p['name']}” has room for {room} GB of new volumes" + (" (volumes use real space only as data is written, but the sizes you give may not add up to more than the pool holds)." if room else "."))
        for a in attach:
            self._check_attach(a["vm"], None, bool(a.get("ro")), [])
        self.c.admin(admin_pw, "storage.volume.create", name=name, pool=pool, size_gb=size_gb)
        vid = secrets.token_hex(4)
        v = {"id": vid, "name": name, "pool": pool, "size": size_gb << 30, "serial": "YADO-" + vid, "created": now(), "attach": []}
        root = self._root(v, p)
        root.mkdir(parents=True, exist_ok=True)
        try:
            st = DiskStore.create(root, vid, v["size"], *self._keys(vid), name="data", max_snaps=2)
        except Exception:
            shutil.rmtree(root, ignore_errors=True)
            raise
        self.c.stores[(f"vol-{vid}", "data")] = st
        v["attach"] = [{"vm": a["vm"], "ro": bool(a.get("ro"))} for a in attach]
        self._put("vol", v)
        self.c.audit.log("storage.volume.created", volume=vid, pool=pool, size_gb=size_gb, machines=[a["vm"] for a in attach])
        return vid

    def _check_attach(self, vm, v, ro, current):
        """Why this machine cannot be given this volume now (raises), given the attachments the volume would otherwise have."""
        m = self._machine(vm)
        if not m["can_change"]:
            raise PolicyError(f"“{m['name']}”: {m['why']}")
        if any(a["vm"] == vm for a in current):
            raise PolicyError(f"“{m['name']}” already has this volume.")
        if sum(1 for x in self.volumes_raw() if any(a["vm"] == vm for a in x.get("attach", [])) and (not v or x["id"] != v["id"])) >= MAX_PER_VM:
            raise PolicyError(f"“{m['name']}” already has {MAX_PER_VM} volumes, which is the most one machine can have.")
        writers = [a for a in current if not a.get("ro")]
        if not ro and current:
            raise PolicyError("A volume can be changed by one machine at a time, and it already belongs to another. Attach it to this one read-only, or detach it from the other first." if current else "")
        if ro and writers:
            raise PolicyError("A machine is changing this volume, so another can't read it safely at the same time. Detach it from that machine first, or attach this one when nothing is writing to it.")

    def attach(self, admin_pw, vid, vm, ro=False):
        self._need_vault()
        v = self.volume(vid)
        self._check_attach(vm, v, bool(ro), v.get("attach", []))
        self.c.admin(admin_pw, "storage.volume.attach", volume=vid, vm=vm, ro=bool(ro))
        v["attach"] = [*v.get("attach", []), {"vm": vm, "ro": bool(ro)}]
        self._put("vol", v)
        self.c.audit.log("storage.volume.attached", volume=vid, vm=vm, ro=bool(ro))

    def detach(self, admin_pw, vid, vm):
        self._need_vault()
        v = self.volume(vid)
        if not any(a["vm"] == vm for a in v.get("attach", [])):
            raise PolicyError("That machine does not have this volume.")
        m = next((m for m in self.machines() if m["id"] == vm), None)
        if m and not m["can_change"] and not m["keyed"]:
            raise PolicyError(f"“{m['name']}”: {m['why']}")
        self.c.admin(admin_pw, "storage.volume.detach", volume=vid, vm=vm)
        v["attach"] = [a for a in v["attach"] if a["vm"] != vm]
        self._put("vol", v)
        self.c.audit.log("storage.volume.detached", volume=vid, vm=vm)

    def rename_volume(self, admin_pw, vid, name):
        self._need_vault()
        v = self.volume(vid)
        name = (name or "").strip()
        if not name or len(name) > 40:
            raise PolicyError("Give the volume a name (up to 40 letters).")
        if any(x["name"].lower() == name.lower() and x["id"] != vid for x in self.volumes_raw()):
            raise PolicyError(f"There is already a volume called “{name}”.")
        self.c.admin(admin_pw, "storage.volume.rename", volume=vid, name=name)
        v["name"] = name
        self._put("vol", v)

    def delete_volume(self, admin_pw, vid, confirm=""):
        self._need_vault()
        v = self.volume(vid)
        if v.get("attach"):
            raise PolicyError("Detach the volume from its machines first.")
        if (confirm or "").strip().lower() != v["name"].lower():
            raise PolicyError("Type the volume's name to confirm.")
        self.c.admin(admin_pw, "storage.volume.delete", volume=vid, name=v["name"])
        st = self.c.stores.pop((f"vol-{vid}", "data"), None)
        if st is not None:
            try:
                st.close()
            except Exception:
                pass
        p = self.pool(v["pool"])
        if p and self.host.available(p)[0]:
            shutil.rmtree(self._root(v, p), ignore_errors=True)
        self._del("vol", vid)
        self.c.audit.log("storage.volume.deleted", volume=vid)

    def guide(self, vid, os_name, ro=None):
        v = self.volume(vid)
        if ro is None:
            ro = bool(v.get("attach")) and all(a.get("ro") for a in v["attach"])
        return M.guide(os_name, v, ro)

    # ---- machines starting and going away -----------------------------------------------------------------------------------------------------
    def for_start(self, vid):
        """What a machine that is about to start is given: [{"id", "name", "serial", "ro", "export", "store"}]. Raises, before anything else is touched, when a volume cannot be given."""
        from ..core import VMOSError
        out = []
        for v in self.volumes_raw():
            a = next((a for a in v.get("attach", []) if a["vm"] == vid), None)
            if not a:
                continue
            p = self.pool(v["pool"])
            ok, why = self.host.available(p) if p else (False, "its pool was removed from Yado One")
            if not ok:
                raise VMOSError(f"This machine has the volume “{v['name']}”, which lives on the storage pool “{p['name'] if p else '?'}”, and that is not available: {why} "
                                "Fix it on the Storage page, or detach the volume from this machine, then start it again.")
            out.append({"id": v["id"], "name": v["name"], "serial": v["serial"], "ro": bool(a.get("ro")), "export": f"vol-{v['id']}", "store": self.store_of(v)})
        return out

    def machine_deleted(self, vid):
        with self.mu:
            self.machine_deleted_net(vid)
            for v in self.volumes_raw():
                if any(a["vm"] == vid for a in v.get("attach", [])):
                    v["attach"] = [a for a in v["attach"] if a["vm"] != vid]
                    self._put("vol", v)

    # ---- drives and pools -------------------------------------------------------------------------------------------------------------------------
    def rescan(self):
        self._need_vault()
        self.c.audit.log("storage.rescan")
        return self._start("rescan", {})

    def check_health(self):
        self._need_vault()
        self.c.audit.log("storage.health")
        return self._start("smart", {})

    @staticmethod
    def _devs(sel):
        return [{"path": d["path"], "size": d["size"], "serial": d["serial"], "wwn": d["wwn"]} for d in sel]

    @staticmethod
    def _disk_rec(d):
        return {"key": d["key"], "name": d["name"], "title": d["title"], "serial": d["serial"], "wwn": d["wwn"], "size": d["size"], "model": d["model"]}

    def options(self, keys):
        self._need_vault()
        _, dview, _, _ = self.view()
        sel = [d for d in dview if d["key"] in keys]
        return {"options": M.options(sel), "pool_id": self._new_pool_id(), "goal_text": M.GOAL_TEXT}

    def _new_pool_id(self):
        taken = {p["id"] for p in self.pools()}
        while True:
            pid = secrets.token_hex(3)
            if pid not in taken and C.valid_id(pid):
                return pid

    def plan_pool(self, spec):
        self._need_vault()
        _, dview, _, ps = self.view()
        spec = {**spec, "pool_id": spec.get("pool_id") or self._new_pool_id()}
        if any(p["id"] == spec["pool_id"] for p in self.pools()):
            spec["pool_id"] = self._new_pool_id()
        return M.plan_create({"disks": dview}, ps, spec)

    def create_pool(self, admin_pw, spec):
        self._need_vault()
        plan = self.plan_pool(spec)
        if not plan["ok"]:
            raise PolicyError(" ".join(plan["errors"]))
        if plan["needs_confirm"] and not spec.get("confirm_erase"):
            raise PolicyError("Some of these drives hold data. Confirm that it may be erased.")
        if not self.host.ready()[0]:
            raise PolicyError(self.host.ready()[1])
        _, dview, _, _ = self.view()
        sel = [d for d in dview if d["key"] in spec["disks"]]
        self.c.admin(admin_pw, "storage.pool.create", name=plan["name"], level=spec["level"], drives=[d["name"] for d in sel], erased=bool(plan["needs_confirm"]))
        L = plan["layout"]
        rec = {"id": plan["pool_id"], "name": plan["name"], "kind": "single" if spec["level"] == "single" else "raid", "level": spec["level"], "fs": spec["fs"], "mount": plan["mount"], "array": "",
               "disks": [self._disk_rec(d) for d in sel], "size": L["usable"], "source": "new"}
        return self._start("pool.create", {"pool_id": plan["pool_id"], "level": spec["level"], "fs": spec["fs"], "devices": self._devs(sel), "erase_ok": bool(spec.get("confirm_erase"))},
                           {"kind": "create", "rec": rec})

    def adopt_pool(self, admin_pw, name, source):
        self._need_vault()
        snap, dview, _, ps = self.view()
        name = (name or "").strip()
        if not name or len(name) > 40:
            raise PolicyError("Give the pool a name (up to 40 letters).")
        if any(p["name"].lower() == name.lower() for p in self.pools()):
            raise PolicyError(f"There is already a pool called “{name}”.")
        cand = next((c for c in M.adoptable(snap, dview) if c["id"] == source), None)
        if not cand:
            raise PolicyError("That is not on this server any more. Search for drives again.")
        if not self.host.ready()[0]:
            raise PolicyError(self.host.ready()[1])
        self.c.admin(admin_pw, "storage.pool.adopt", name=name, source=source)
        pid = self._new_pool_id()
        by = {d["name"]: d for d in dview}
        rec = {"id": pid, "name": name, "kind": "adopted", "level": cand["level"] if cand["level"] in C.LEVELS else "", "fs": cand["fs"], "mount": C.mount_of(pid), "array": cand["array"],
               "disks": [self._disk_rec(by[n]) for n in cand["disks"] if n in by], "size": cand["size"], "source": "adopted"}
        return self._start("pool.adopt", {"pool_id": pid, "dev": cand["dev"], "fs": cand["fs"], "uuid": cand["uuid"]}, {"kind": "adopt", "rec": rec})

    def remove_pool(self, admin_pw, pid, wipe=False, confirm=""):
        self._need_vault()
        p = self.pool(pid)
        if not p or pid == "system":
            raise PolicyError("There is no such pool.")
        if p.get("kind") == "network":
            raise PolicyError("This is a NAS folder. Take it off the “Network and cloud” tab (switch off “Keep volumes here”).")
        if any(v["pool"] == pid for v in self.volumes_raw()):
            raise PolicyError("Delete the volumes on this pool first.")
        if wipe and (confirm or "").strip().lower() != p["name"].lower():
            raise PolicyError("Type the pool's name to confirm that its drives are erased.")
        snap, dview, _, _ = self.view()
        by = {d["key"]: d for d in dview}
        sel = [by[d["key"]] for d in p["disks"] if d["key"] in by]
        self.c.admin(admin_pw, "storage.pool.remove", pool=pid, name=p["name"], erase=bool(wipe))
        args = {"pool_id": pid, "wipe": bool(wipe), "array": p.get("array", ""), "members": [m for m in p.get("members", [])], "devices": self._devs(sel)}
        return self._start("pool.release", args, {"kind": "remove", "pool": pid})

    def wipe_disks(self, admin_pw, keys, confirm=False):
        self._need_vault()
        _, dview, _, _ = self.view()
        sel = [d for d in dview if d["key"] in keys]
        if not sel or len(sel) != len(set(keys)):
            raise PolicyError("Choose the drives to erase.")
        for d in sel:
            if not d["usable"]:
                raise PolicyError(f"{d['title']} ({d['name']}) can't be erased here: {d['why']}")
        if not confirm:
            raise PolicyError("Confirm that everything on these drives may be erased.")
        self.c.admin(admin_pw, "storage.disk.wipe", drives=[d["name"] for d in sel])
        return self._start("disk.wipe", {"devices": self._devs(sel)})
