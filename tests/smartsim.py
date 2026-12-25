"""A pretend network for the SmartSecurity tests: machines whose programs open connections and move bytes, the server's connection table as `conntrack -L` shows it (counters that only go
up while a connection lives), and the watchers' reports (which program owns which connection). Time is the test's own clock, so weeks pass in seconds.

Nothing here is the thing under test: it only plays the outside world to the real service (vmos/smartsec/service.py)."""
from conftest import ADM

KB, MB, GB = 1 << 10, 1 << 20, 1 << 30
PATHS = {"calc.exe": "C:\\Windows\\System32\\calc.exe", "explorer.exe": "C:\\Windows\\explorer.exe", "notepad.exe": "C:\\Windows\\System32\\notepad.exe", "svchost.exe": "C:\\Windows\\System32\\svchost.exe",
         "powershell.exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "chrome.exe": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "msedge.exe": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
         "outlook.exe": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "teams.exe": "C:\\Program Files\\WindowsApps\\MSTeams\\ms-teams.exe", "onedrive.exe": "C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe"}


PARENTS = {"svchost.exe": "services.exe", "tiworker.exe": "services.exe", "explorer.exe": "userinit.exe", "onedrive.exe": "explorer.exe"}


class Clock:
    def __init__(self, t):
        self.t = float(t)

    def __call__(self):
        return self.t


class World:
    def __init__(self, sm, core, start=1_800_000_000.0, learn_hours=0):
        self.sm, self.core, self.clock = sm, core, Clock(start)
        sm.now = self.clock
        sm.flows = self.table
        sm._limit = lambda *a, **k: True
        self.dns: dict[str, set] = {}                         # what the server's own name look-ups answer: every name an honest connection was made under, and the addresses it led to
        sm.resolve = lambda name: sorted(self.dns.get(name, ()))
        sm.sync_mail = True
        sm.tick = lambda: None                                # the server's own five-second clock runs in real time and would look in at random moments of the pretend weeks: here the
        self.sm = sm                                          # World turns the clock itself (step), so that the same seed always gives the same weeks
        sm.intel.refresh = lambda *a, **k: {}
        sm.set_cfg(ADM, {"learn_hours": learn_hours})
        self.conns: dict[tuple, dict] = {}
        self.port = 49152
        self.tok: dict[str, tuple] = {}
        self.ip = {}
        sm.last_flow = 0
        sm._tick()                                            # the first look only takes stock

    def machine(self, name, watcher=True):
        vid = self.core.create_vm(name, 0.01, 64, 1)["id"]
        ip = self.core.fw.ensure(vid)["ip"]
        self.ip[vid] = ip
        if watcher:
            self.enrol(vid)
        return vid

    def enrol(self, vid):
        ip = self.ip.setdefault(vid, self.core.fw.ensure(vid)["ip"])
        c = self.sm.new_code(ADM, vid, "https://192.168.1.10:8443")
        self.sm.hits.clear()
        r = self.sm.agent_enrol(c["code"], ip)
        self.tok[vid] = (f"{r['id']}.{r['secret']}", ip)
        self.report(vid)                                      # the first report (as the watcher sends right after it is installed)

    def send(self, vid, proc, dst, out=0, inn=0, host="", port=443, proto="tcp", path=None, signed=True, key=None, hidden=False, lie=False):
        """A connection by `proc` moves this much. key: the same key again is the same connection still open (its counters go up); without one it is a new, short connection.
        hidden: the watcher does not see whose connection it is (a rootkit, or a virtual machine inside the machine).
        lie: the name is only what the machine's watcher SAYS the address is called (a machine that was taken over): the server's own look-up of that name does not lead there."""
        if host and not lie:
            self.dns.setdefault(host, set()).add(dst)
        k = (vid, key) if key is not None else (vid, object())
        c = self.conns.get(k)
        if c is None:
            self.port = 49152 + (self.port - 49152 + 1) % 16000
            c = self.conns[k] = {"vid": vid, "proto": proto, "sport": self.port, "dst": dst, "dport": port, "o": 0, "i": 0, "proc": proc, "path": path if path is not None else PATHS.get(proc, f"C:\\Program Files\\{proc[:-4].title()}\\{proc}"),
                                 "signed": signed, "host": host, "keep": key is not None, "hidden": hidden, "fresh": True}
        c["o"] += int(out)
        c["i"] += int(inn)
        c["fresh"] = True
        return c

    def close(self, vid, key):
        self.conns.pop((vid, key), None)

    def table(self):
        return [{"proto": c["proto"], "ttl": 100, "state": "ESTABLISHED", "src": self.ip[c["vid"]], "dst": c["dst"], "sport": str(c["sport"]), "dport": str(c["dport"]), "bytes_out": c["o"], "bytes_in": c["i"],
                 "reply_src": c["dst"], "reply_dst": "203.0.113.200", "replied": True} for c in self.conns.values()]

    def body(self, vid, **extra):
        mine = [c for c in self.conns.values() if c["vid"] == vid and not c["hidden"]]
        procs = {c["proc"]: {"name": c["proc"], "path": c["path"], "parent": PARENTS.get(c["proc"], "explorer.exe"), "signed": c["signed"], "cmd": ""} for c in mine}
        b = {"v": 1, "sensor": "1", "host": "PC", "os": "Windows 11 Pro", "boot": self.clock.t - 5 * 86400, "uptime": 5 * 86400, "procs": list(procs.values()),
             "conns": [{"proc": c["proc"], "path": c["path"], "dst": c["dst"], "port": c["dport"], "host": c["host"], "signed": c["signed"]} for c in mine if c["proto"] == "tcp"],
             "socks": [{"t": c["proto"], "l": c["sport"], "n": c["proc"], "p": c["path"], "s": c["signed"]} for c in mine], "names": {c["dst"]: c["host"] for c in mine if c["host"]}, "sampled": 13,
             "dns": [], "persist": [], "cmds": [], "files": {"renamed_per_min": 0, "new_ext": []}, "rate": {}, "decoys": []}
        b.update(extra)
        return b

    def report(self, vid, **extra):
        tok, ip = self.tok[vid]
        return self.sm.report(tok, ip, self.body(vid, **extra))

    def step(self, seconds=300, report=True, only=None, **extra):
        """Time passes: the firewall looks at its connection table, then each watcher reports. Short connections are gone afterwards.
        extra: more for the reports to say (commands seen, decoys touched...). only: the one machine whose report says it (left out: every machine's)."""
        self.clock.t += seconds
        self.sm.last_flow = 0
        self.sm._tick()                                       # what the server's clock does: closes stale alerts, looks at the connection table, refreshes what is usual across the business
        if report:
            for vid in list(self.tok):
                if not self.sm.is_quarantined(vid):
                    self.report(vid, **(extra if only in (None, vid) else {}))
        for k in [k for k, c in self.conns.items() if not c["keep"]]:
            del self.conns[k]

    def state(self, vid):
        return "quarantined" if self.sm.is_quarantined(vid) else self.sm.status_of(vid)

    def reasons(self, vid):
        return [r for f in self.sm.flags() if f["vid"] == vid and not f["closed"] for r in f["reasons"]]

    def rules(self, vid):
        return sorted({r for f in self.sm.flags() if f["vid"] == vid and not f["closed"] for r in f["rules"]})
