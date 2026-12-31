"""The database service: PostgreSQL, MariaDB and Redis for the machines and apps that need a database.

Like the directory, it does not run as an ordinary VMOS machine. It is an appliance: a small read-only Linux system disc (built once by the root helper from Ubuntu's signed archive, see
tools/database/) plus an encrypted data disk that lives in the vault. It has its own QEMU process (the always-on service vmos-database, vmos/dbrun.py), its own control channel and its own
firewall zone, so locking VMOS never stops it. VMOS treats what is inside it as untrusted: everything the guest says is checked on the way in (dirchan.py), the guest has no way to reach
VMOS or the Internet, and a database accepts only its own user, with its own password, over an encrypted connection, from the one machine it was given to.

This file is the host side: the settings and the records of every database, the steps that make and hand out a database, maintenance (now and on a schedule), the watch that keeps the
server up and looks for flaws (dirsec.py's monitor, pointed at the database programs), the firewall rules, and what the page shows. VMOS never stores a database password: it is made, shown
once, and only the database server holds it (as a hash)."""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from pathlib import Path

from . import aptnet
from . import dbmodel as DM
from . import dbstate as S
from . import dirmodel as D
from .dbmodel import DB_VID, DB_ZONE, DbError
from .dbrun import PROFILE
from .directory import _free_gb, _meminfo_mb, _tail, _worst
from .dirchan import ChanError, Channel
from .dirrun import PROTO, Runner, RunnerClient, RunnerError
from .dirsec import Monitor
from .fw import compile as C
from .fw import model as M
from .runtime import Qmp

__all__ = ["Database", "DbMonitor", "DEFAULTS", "IMAGE_RE"]

IMAGE_RE = PROFILE.image_re
NAME = PROFILE.name
BOOT_WAIT_S = int(os.environ.get("VMOS_DB_BOOT_S", 600))
ACK_DAYS = 7
BUILD_STALE_S = 300
RULE_PREFIX = "sys-db-"
SERVICE = {"postgres": "postgres", "mariadb": "mysql", "redis": "redis"}            # the firewall's name for each kind's port
STALE_DUMP_DAYS = 14
MAINT_RETRY_S = 600

DEFAULTS = {"enabled": False, "ready": False, "demo": False, "mem": 2048, "cpus": 2, "auto_update": True, "window": "03:30", "checks_hours": 6, "image": "", "image_sha": "", "ip": "",
            "created": 0, "kept": False, "prev_image": ""}

DB_SRC = re.compile(r"^(postgresql(-\d+)?|mariadb(-[\d.]+)?|mysql-[\d.]+|redis|valkey|openssl|nftables|linux|systemd|glibc)$")


def _now() -> float:
    return time.time()


class DbMonitor(Monitor):
    """dirsec.Monitor pointed at the database programs: which Ubuntu fixes are waiting for the system disc, and which flaws Ubuntu lists for them that have no fix yet."""
    urgent_re = re.compile(r"^(postgresql|libpq|mariadb|libmariadb|mysql|redis|valkey|libvalkey|hiredis|openssl|libssl)")

    def check_exposure(self, manifest: dict) -> dict:
        self.watch = tuple(sorted({p["s"] for p in manifest.get("packages", []) if DB_SRC.match(str(p.get("s") or ""))}))
        return super().check_exposure(manifest)


class Database:
    def __init__(self, core, spawn=subprocess.Popen, channel=Channel, qmp=Qmp, monitor=None, sleep=time.sleep, now=_now, runner=None):
        self.c = core
        self.mkchan, self.sleep, self.now = channel, sleep, now
        self.demo_dumps: dict = {}
        if runner is not None:
            self.rn = runner
        elif core.cfg.db_runner == "service" and not core.cfg.staging:
            self.rn = RunnerClient(Path(core.cfg.db_run_dir) / "runner.sock", prof=PROFILE)
        else:
            self.rn = Runner(core.cfg, spawn=spawn, qmp=qmp, sleep=sleep, now=now, prof=PROFILE)
        self.mon = monitor or DbMonitor()
        self._net_mu, self._net = threading.Lock(), (0.0, None)
        self.mu = threading.RLock()               # settings, records, process handles (held only for a moment)
        self.wmu = threading.RLock()              # one change by the administrator at a time (these wait for the guest and for the firewall: the page can still read the status meanwhile)
        self.gmu = threading.Lock()               # one conversation with the guest at a time
        self.job = None                           # the set-up / update job that is running or has just failed
        self.mjob = None                          # the maintenance run that is going on (one at a time)
        self.chan = None
        self.key = self.admin_pub = None
        self.doc = None
        self.sealed_error = ""
        self.vmst = {"alive": False, "since": 0.0, "at": 0.0, "exit": None, "key": False, "op": {}}
        self.starting = False
        self.restarts, self.since, self.fails = 0, 0.0, 0
        self.next_try = 0.0
        self.fresh = False                        # the next build of the system starts from a clean base system (set by a reset)
        self.guest = {"status": {}, "hello": {}, "selftest": None, "tls": None, "at": 0}
        self.alerts: dict[str, list] = {}
        self.update = {"state": "", "message": "", "at": 0, "snapshot": ""}
        self.last = {"status": 0.0, "ping": 0.0, "time": 0.0, "selftest": 0.0, "checks": 0.0, "snapshot": 0.0, "build": 0.0, "drift": 0.0, "sched": 0.0}
        self._stop = threading.Event()
        self.thread = None
        self._dev = None

    # ---- where things are ------------------------------------------------------------------------------------------------------------
    @property
    def cfg(self):
        return self.c.cfg

    @property
    def fw(self):
        return self.c.fw

    @property
    def preview(self) -> bool:
        from .previewer import PREVIEW_CTX
        return bool(self.cfg.staging) or bool(PREVIEW_CTX.get())      # a Public Preview visitor walks the Databases setup on made-up data: every step works, nothing real is built

    def p(self, ext: str) -> str:
        return str(Path(self.cfg.db_run_dir) / f"{NAME}.{ext}")

    @property
    def images_dir(self) -> Path:
        return Path(self.cfg.db_dir) / "images"

    @property
    def vm_dir(self) -> Path:
        return Path(self.cfg.vault_dir) / "database"

    @property
    def dev(self):
        if self._dev is None:
            from .dev import Dev
            self._dev = Dev(self.c)
        return self._dev

    def vault_up(self) -> bool:
        """False while VMOS is locked. The database server carries on either way; only what needs the vault (the firewall, the audit log, the update helper) waits."""
        return bool(self.c.vault.unlocked) and self.c.index is not None

    # ---- the runner (the machine's owner) -----------------------------------------------------------------------------------------------
    def run(self, cmd: str, args: dict | None = None, timeout=None) -> dict:
        if self.preview:
            return {}
        try:
            return self.rn.call(cmd, args, timeout=timeout)
        except RunnerError as e:
            if e.code == "down":
                raise DbError("The database service (vmos-database) is not running. On the server:  sudo systemctl start vmos-database   (or run the installer again: cd ~/VMOS && sudo ./deploy/install.sh --lan)") from None
            raise DbError(str(e)) from None

    def runner_state(self) -> dict:
        try:
            st = {**self.rn.call("vm.status"), "down": False} if not self.preview else {"down": False}
        except RunnerError:
            st = {"down": True}
        self.vmst = {"alive": False, "since": 0.0, "exit": None, "key": False, "op": {}, **st, "at": self.now()}
        return self.vmst

    def alive(self) -> bool:
        return bool(self.runner_state().get("alive"))

    # ---- the key and the records (see dbstate.py) ---------------------------------------------------------------------------------------
    @property
    def sealed(self) -> bool:
        return self.key is None and S.has_state(self.vm_dir)

    def _wrap_key(self):
        return self.c.vault.subkey("db:keywrap", 32)

    def _new_key(self):
        with self.mu:
            key = secrets.token_bytes(32)
            self.vm_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.vm_dir, 0o700)
            S.wrap_key(self.vm_dir, self._wrap_key(), key)
            self.key, self.admin_pub, self.doc, self.sealed_error = key, str(self.c.vault.admin_pub or ""), {}, ""
            self._give_key()

    def _give_key(self):
        if self.key is None or self.preview:
            return
        st = self._safe_status()
        if st.get("key") and st.get("alive"):
            return                                             # it is running with its key: leave it alone
        self.run("key.set", {"key": base64.b64encode(self.key).decode(), "admin_pub": self.admin_pub or ""})

    def _safe_status(self) -> dict:
        try:
            return self.rn.call("vm.status")
        except RunnerError:
            return {}

    def _load_doc(self):
        try:
            self.doc = S.load_state(self.vm_dir, self.key)
            self.sealed_error = ""
        except S.StateError as e:
            self.doc, self.sealed_error = None, str(e)
            self.key = None

    def _try_adopt(self):
        """VMOS (re)started while the database server was already running: the runner still holds the key, so ask it for it and carry on, locked or not."""
        if self.key is not None or self.preview or not S.has_state(self.vm_dir):
            return
        try:
            k = self.rn.call("key.get")
            self.key, self.admin_pub = base64.b64decode(k["key"]), str(k.get("admin_pub") or "")
        except (RunnerError, ValueError, KeyError):
            return
        self._load_doc()

    def unlocked(self):
        """VMOS has just been unlocked. A server whose key this program does not hold yet (the whole machine restarted) gets its key from the vault now and hands it to the runner."""
        with self.mu:
            if self.key is None and not self.preview and S.has_key(self.vm_dir):
                try:
                    self.key = S.unwrap_key(self.vm_dir, self._wrap_key())
                    self.admin_pub = str(self.c.vault.admin_pub or "")
                    self._load_doc()
                except S.StateError as e:
                    self.sealed_error = str(e)
            if self.sealed_error:
                self._set_alerts("key", [DM.alert("key", "critical", "The database server's key cannot be opened", self.sealed_error,
                                                  "The databases cannot be read. Restore the vault's files from a backup, or switch the database server off and set it up again.")])
                return
            self._set_alerts("key", [])
            try:
                self._give_key()
            except DbError:
                pass
            self._flush_audit()

    def on_lock(self):
        """VMOS is locking. The database server is NOT stopped and keeps its key; only what belonged to the vault is let go."""
        self._flush_audit()

    # ---- the settings and the records ----------------------------------------------------------------------------------------------------
    def conf(self) -> dict:
        d = (self.doc or {}).get("conf")
        out = {**DEFAULTS, "mem": int(self.cfg.db_mem), **(d if isinstance(d, dict) else {})}
        return out

    def _commit(self):
        if self.key is not None and self.doc is not None:
            S.save_state(self.vm_dir, self.key, self.doc)

    def save(self, conf: dict):
        with self.mu:
            if self.doc is None:
                self.doc = {}
            self.doc["conf"] = {k: conf.get(k, v) for k, v in DEFAULTS.items()}
            self._commit()

    def update_conf(self, **kw) -> dict:
        with self.mu:
            c = {**self.conf(), **kw}
            self.save(c)
            return c

    def _doc_get(self, name, default=None):
        return (self.doc or {}).get(name, default)

    def _doc_set(self, name, value):
        with self.mu:
            if self.doc is None:
                self.doc = {}
            if value is None:
                self.doc.pop(name, None)
            else:
                self.doc[name] = value
            self._commit()

    def records(self) -> dict:
        d = self._doc_get("dbs", {})
        return d if isinstance(d, dict) else {}

    def record(self, rid: str) -> dict:
        r = self.records().get(str(rid or ""))
        if not r:
            raise DbError("That database is not there any more.")
        return r

    def put_record(self, rec: dict):
        with self.mu:
            d = dict(self.records())
            d[rec["id"]] = rec
            self._doc_set("dbs", d)

    def del_record(self, rid: str):
        with self.mu:
            d = dict(self.records())
            d.pop(rid, None)
            self._doc_set("dbs", d)

    def wipe(self):
        with self.mu:
            try:
                self.run("key.drop")
            except DbError:
                pass
            S.erase(self.vm_dir)
            self.key = self.admin_pub = self.doc = None
            self.sealed_error = ""

    def audit(self, event, **detail):
        d = {k: v for k, v in detail.items() if isinstance(v, (str, int, float, bool)) or v is None}
        try:
            if self.vault_up():
                self._flush_audit()
                self.c.audit.log("database." + event, **d)
            else:                                                   # VMOS is locked: kept (encrypted) and written into the audit log at the next unlock
                with self.mu:
                    q = list(self._doc_get("aq", []))
                    q.append({"e": str(event)[:60], "d": d, "t": int(self.now())})
                    self._doc_set("aq", q[-S.MAX_QUEUE:])
        except Exception:  # noqa: BLE001 - the audit log must never be the reason a database action fails
            pass

    def _flush_audit(self):
        with self.mu:
            q = self._doc_get("aq", [])
            if not q or not self.vault_up():
                return
            self._doc_set("aq", None)
        for e in q:
            try:
                self.c.audit.log("database." + str(e.get("e", "event")), queued_at=int(e.get("t", 0)), **{k: v for k, v in (e.get("d") or {}).items() if k != "queued_at"})
            except Exception:  # noqa: BLE001
                pass

    # ---- is it OK to start? --------------------------------------------------------------------------------------------------------------
    def _internet(self) -> dict:
        with self._net_mu:
            t, r = self._net
            if r is not None and self.now() - t < (60 if r["ok"] else 5):
                return r
            try:
                r = aptnet.reach()
            except Exception as e:  # noqa: BLE001
                r = {"ok": False, "mirror": aptnet.DEFAULT, "proxy": "", "why": f"The check could not run ({type(e).__name__}).", "tried": []}
            self._net = (self.now(), r)
            return r

    def preflight(self) -> dict:
        """Everything that decides whether the database server can be set up, in words. level: ok | info | warn | block."""
        cfg, out = self.cfg, []

        def add(cid, level, title, detail="", fix=""):
            out.append({"id": cid, "level": level, "title": title, "detail": detail, "fix": fix})
        if self.preview:
            add("preview", "info", "This is the preview", "You can go through every step here. Nothing is created in the preview; the real thing is made after you publish.")
        elif cfg.net_mode != "tap":
            add("network", "block", "Networking is switched off on this server", "The database server needs the private machine network.", "Turn networking on (VMOS_NET=tap) and restart Yado One.")
        else:
            add("network", "ok", "The private machine network is on")
        if not self.preview:
            if cfg.db_runner != "service":
                add("service", "info", "The database server runs inside Yado One", "This is a test set-up: the databases stop whenever Yado One restarts.")
            else:
                try:
                    st = self.rn.call("vm.status")
                except RunnerError:
                    add("service", "block", "The database service is not running", "The database server runs in its own always-on service, so that locking or updating Yado One never stops it.",
                        "Run on the server:  cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan")
                else:
                    if st.get("proto") != PROTO:
                        add("service", "warn", "The database service is an older version", "It works with what it has. Restart it at a quiet time to get the newest:  sudo systemctl restart vmos-database", "")
                    else:
                        add("service", "ok", "The always-on database service is running")
        if shutil.which(cfg.qemu_bin):
            add("qemu", "ok", "QEMU is installed")
        else:
            add("qemu", "block" if not self.preview else "info", "QEMU is not installed", "", "Run the installer again:  sudo ./deploy/install.sh --lan")
        if os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK):
            add("kvm", "ok", "Hardware acceleration (KVM) is available")
        else:
            add("kvm", "warn", "No usable hardware acceleration (KVM)", "The database server still works, but it starts slowly (minutes instead of seconds) and is slower under load.",
                "On Hyper-V, turn on nested virtualization for this virtual machine. On a physical server, enable VT-x / AMD-V in the BIOS.")
        need = int(self.conf().get("mem") or cfg.db_mem) + 768
        have = _meminfo_mb()
        if have and have < need:
            add("ram", "block" if have < need - 512 else "warn", "Not much free memory", f"The database server needs {cfg.db_mem} MB and this server has {have} MB free right now.",
                "Switch off a machine you are not using, or give this server more memory.")
        else:
            add("ram", "ok", f"Enough free memory ({have} MB)" if have else "Memory looks fine")
        gb = _free_gb(cfg.vault_dir)
        if gb < 4:
            add("disk", "block", "Not enough free disk space", f"The database disk can grow to {cfg.db_disk_gb} GB and {gb:.1f} GB is free.", "Free some space or remove machines you no longer need.")
        else:
            add("disk", "ok", f"Enough free disk space ({gb:.0f} GB)")
        img = self.current_image()
        if img:
            add("image", "ok", "The database server's system is ready", f"Built {img.get('built', '')[:10]}: " + ", ".join(f"{k} {v}" for k, v in (img.get("engines") or {}).items() if v) + ".")
        else:
            work = _free_gb("/var/tmp")
            if self.preview:
                add("image", "info", "The database server's system will be built once", "After you publish, the first build takes about 10 to 25 minutes and needs the Internet. You can leave the page; it carries on by itself.")
            elif not self.dev.helper_ready():
                add("image", "block", "The update helper is not installed", "It builds the database server's system the first time. It is part of the standard install.", "Run on the server:  cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan")
            elif work < 5:
                add("image", "block", "Not enough space to build the database server's system", f"The build needs about 5 GB free in /var/tmp and {work:.1f} GB is free.", "Free some space and try again.")
            else:
                add("image", "info", "The database server's system will be built once", "This takes about 10 to 25 minutes and needs the Internet. You can leave this page open or come back later; it carries on by itself.")
        if not self.preview and not img:
            net = self._internet()
            if not net["ok"]:
                add("internet", "block", "The server cannot reach the Ubuntu software archive", (net["why"] or "Nothing answered.") + f" The first build downloads PostgreSQL, MariaDB and Redis from {net['mirror']}.",
                    "Fix the Internet connection, DNS, proxy or firewall of this server, then check again.")
        return {"checks": out, "ok": not any(c["level"] == "block" for c in out), "preview": self.preview}

    # ---- the system disc ---------------------------------------------------------------------------------------------------------------------
    def images(self) -> list[dict]:
        out = []
        try:
            names = sorted((n for n in os.listdir(self.images_dir) if IMAGE_RE.match(n)), reverse=True)
        except OSError:
            return out
        for n in names:
            p = self.images_dir / n
            try:
                if not p.is_file() or p.is_symlink():
                    continue
                man = self._manifest(n)
                out.append({"name": n, "bytes": p.stat().st_size, "built": str(man.get("built") or ""), "suite": str(man.get("suite") or ""), "engines": man.get("engines") if isinstance(man.get("engines"), dict) else {},
                            "sha256": str(man.get("sha256") or ""), "kernel": str(man.get("kernel") or "")})
            except OSError:
                continue
        return out

    def _manifest(self, name: str) -> dict:
        try:
            d = json.loads((self.images_dir / (name + ".json")).read_text())
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def current_image(self) -> dict | None:
        want = self.conf().get("image")
        imgs = self.images()
        if want:
            return next((i for i in imgs if i["name"] == want), None)
        return imgs[0] if imgs else None

    def newest_image(self) -> dict | None:
        imgs = self.images()
        return imgs[0] if imgs else None

    def verify_image(self, name: str, expect: str = "") -> str:
        """The sha256 of the system disc, checked against what VMOS recorded the first time it used it (and against the build's own record). A disc that changed is never started."""
        p = self.images_dir / name
        if not IMAGE_RE.match(name) or not p.is_file() or p.is_symlink():
            raise DbError("The database server's system disc is missing. Open the Databases page and press “Build a new system disc”.")
        got = D.build_hash(p)
        sibling = ""
        try:
            sibling = (self.images_dir / (name + ".sha256")).read_text().split()[0].lower()
        except (OSError, IndexError):
            pass
        if (expect and got != expect) or (sibling and got != sibling):
            self._set_alerts("image", [DM.alert("image", "critical", "The database server's system disc was changed", "Its fingerprint no longer matches the one recorded when it was built. Something other than Yado One wrote to it.",
                                                "Yado One will not start it. Build a new system disc from the Databases page, and look into who can write to the server's folders.")])
            raise DbError("The database server's system disc does not match its fingerprint, so Yado One will not start it. Build a new system disc from the Databases page.")
        self._set_alerts("image", [])
        return got

    def build_status(self) -> dict:
        try:
            st = json.loads((Path(self.cfg.devops_dir) / "dbbuild" / "status.json").read_text())
        except (OSError, ValueError):
            st = {}
        if not isinstance(st, dict):
            st = {}
        out = {"state": str(st.get("state") or "idle")[:12], "step": str(st.get("step") or "")[:120], "message": str(st.get("message") or "")[:400],
               "started": st.get("started"), "updated": st.get("updated"), "iso": str(st.get("iso") or "")[:200], "tail": str(st.get("tail") or "")[-1200:]}
        if out["state"] == "running" and self.now() - float(out["updated"] or 0) > BUILD_STALE_S:
            out.update(state="failed", message="The build stopped answering. Look at:  journalctl -u vmos-dbbuild  and  /var/lib/vmos-devops/dbbuild/build.log")
        return out

    def start_build(self, fresh=False) -> bool:
        """Asks the root helper to build a new system disc (about 10 to 25 minutes, in the background). False: one is already being built.
        fresh: do not trust the base system saved by earlier builds; make it again."""
        if self.build_status()["state"] == "running":
            return False
        from .dev import DevError
        try:
            self.dev._request("db-build", **({"fresh": True} if fresh else {}))
        except DevError as e:
            raise DbError(str(e)) from None
        self.last["build"] = self.now()
        return True

    # ---- alerts --------------------------------------------------------------------------------------------------------------------------------
    def _set_alerts(self, source: str, items: list[dict]):
        with self.mu:
            if items:
                self.alerts[source] = [dict(a, source=source) for a in items if a]
            else:
                self.alerts.pop(source, None)

    def _acks(self) -> dict:
        d = self._doc_get("ack", {})
        if not isinstance(d, dict):
            return {}
        cut = self.now() - ACK_DAYS * 86400
        out = {}
        for k, v in d.items():
            when, lvl = (v if isinstance(v, list) and len(v) == 2 else (v, "critical"))
            if isinstance(when, (int, float)) and not isinstance(when, bool) and when > cut:
                out[k] = (when, str(lvl))
        return out

    def all_alerts(self) -> list[dict]:
        acks = self._acks()
        with self.mu:
            flat = [a for lst in self.alerts.values() for a in lst]
        out = [{**a, "ack": a["id"] in acks and DM.SEVERITY.get(a["level"], 0) <= DM.SEVERITY.get(acks[a["id"]][1], 0)} for a in flat]
        out.sort(key=lambda a: (a["ack"], -DM.SEVERITY.get(a["level"], 0), a["title"]))
        return out

    def level(self) -> str:
        return _worst([a for a in self.all_alerts() if not a["ack"]])

    def ack(self, aid: str):
        aid = str(aid or "")[:120]
        cur = next((a for a in self.all_alerts() if a["id"] == aid), None)
        if cur is None:
            raise DbError("That alert is no longer there.")
        acks = {k: [w, lv] for k, (w, lv) in self._acks().items()}
        acks[aid] = [self.now(), cur["level"]]
        self._doc_set("ack", acks)
        self.audit("alert.read", alert=aid)

    # ---- the network: its own zone, and one rule for each machine that uses a database -----------------------------------------------------
    def _taken_subnets(self, pol) -> list[str]:
        out = [z["subnet"] for z in M.bridge_zones(pol)]
        for extra in (self.cfg.vm_subnet, (pol.get("vpn") or {}).get("subnet")):
            if extra:
                out.append(str(extra))
        return out

    def plan_network(self) -> tuple[dict, str]:
        """(the zone the database server sits in, its fixed address). Nothing is changed."""
        pol = self.fw.policy()
        zone = M.by_id(pol["zones"], DB_ZONE) or {"id": DB_ZONE, "name": "Databases", "kind": "bridge", "subnet": D.pick_subnet(self._taken_subnets(pol)), "dhcp": True, "intra": "allow", "lock": True,
                                                   "host": {"dhcp": True, "dns": False, "ping": True},
                                                   "note": "The database server (PostgreSQL, MariaDB, Redis) lives here, alone. Only the machines that were given a database can reach it, and it cannot reach the Internet."}
        ip = C.free_ip(zone, set())
        if not ip:
            raise DbError("The databases' zone has no free address left.")
        return zone, ip

    def _wanted_rules(self, pol) -> list[dict]:
        """One rule for each (machine, kind of database) that has a database assigned: the machine may reach the database server on that kind's port, and nothing else."""
        asg = self.fw._assignments()
        vms = {v["id"]: v for v in self.c.index.vms()}
        seen, out = set(), []
        for rec in self.records().values():
            vid = rec.get("vid") or ""
            svc = SERVICE.get(rec["engine"])
            if not vid or vid not in vms or not svc or (vid, svc) in seen:
                continue
            a = asg.get(vid) or self.fw.ensure(vid, pol)
            seen.add((vid, svc))
            out.append({"id": f"{RULE_PREFIX}{vid}-{svc}", "name": f"“{vms[vid]['name']}” may use {DM.engine(rec['engine'])['name']} on the database server", "enabled": True, "src_zone": a["zone"], "dst_zone": DB_ZONE,
                        "src": f"machine:{vid}", "dst": f"machine:{DB_VID}", "service": svc, "action": "allow", "log": False, "schedule": "",
                        "comment": "Made by the Databases page. It follows the databases you give to this machine there.", "origin": "system", "pin": False})
        return out

    def sync_rules(self, admin_pw: str, action="database.rules") -> str:
        """Makes the zone (if it is new) and exactly the rules the assigned databases need, as ONE change of the firewall: it either all works or nothing changes. Returns the server's address."""
        zone, ip = self.plan_network()
        if self._pretending():
            return ip
        pol = self.fw.policy()
        wanted = self._wanted_rules(pol)

        def fn(p):
            if not M.by_id(p["zones"], DB_ZONE):
                p["zones"].append(zone)
            p["rules"] = [r for r in p["rules"] if not str(r.get("id", "")).startswith(RULE_PREFIX)] + [dict(r) for r in wanted]
        fw = self.fw
        with fw.mu:
            had = fw.ix.kv_get(f"net:{DB_VID}")
            if not had:
                fw.ix.kv_set(f"net:{DB_VID}", json.dumps({"zone": DB_ZONE, "ip": ip, "mac": C.mac_for(DB_VID), "pin": True, "fixed": True}))
            try:
                fw.change(fn, admin_pw, action, zone=DB_ZONE)
            except Exception:
                if not had:
                    fw.ix.kv_del(f"net:{DB_VID}")
                raise
            raw = fw.ix.kv_get(f"net:{DB_VID}")
        return str((json.loads(raw) if raw else {}).get("ip") or ip)

    def remove_network(self, admin_pw: str):
        def fn(p):
            p["rules"] = [r for r in p["rules"] if not str(r.get("id", "")).startswith(RULE_PREFIX)]
            if M.by_id(p["zones"], DB_ZONE) and len(p["zones"]) > 1:
                p["rules"] = [r for r in p["rules"] if not (r.get("origin") == "system" and DB_ZONE in (r.get("src_zone"), r.get("dst_zone")))]
                p["nat"] = [n for n in p.get("nat", []) if not (n.get("origin") == "system" and n.get("src_zone") == DB_ZONE)]
                p["zones"] = [z for z in p["zones"] if z["id"] != DB_ZONE]
        self.fw.change(fn, admin_pw, "database.off", zone=DB_ZONE)

    def service_machines(self) -> dict:
        if self.sealed:
            return {DB_VID: "Database server"}
        c = self.conf()
        return {DB_VID: "Database server"} if c["enabled"] and not c["demo"] else {}

    # ---- the machine: start, talk, stop -------------------------------------------------------------------------------------------------------
    def _port_exists(self, ifname: str) -> bool:
        return os.path.exists(f"/sys/class/net/{ifname}")

    def _netdev(self) -> dict:
        if self.vault_up() and self.fw is not None:
            net, note = self.fw.attach(DB_VID)
            if not net:
                raise DbError("The database server could not be connected to its network. " + (note or "")[:200])
            self._doc_set("net", {"ifname": str(net.get("ifname") or ""), "mac": str(net["mac"])})
            return net
        net = self._doc_get("net") or {}
        if not net.get("mac") or (net.get("ifname") and not self._port_exists(net["ifname"])):
            raise DbError("The database server's network port is not there and Yado One is locked, so it cannot be made now. The server starts by itself as soon as Yado One is unlocked.")
        return net

    def boot(self):
        """Starts the database server and waits until it answers. Raises DbError with something a person can act on."""
        with self.mu:
            if self.alive():
                return
            conf = self.conf()
            img = self.current_image() or self.newest_image()
            if not img:
                raise DbError("The database server's system disc is missing. Open the Databases page and press “Build the system disc”.")
            sha = self.verify_image(img["name"], conf["image_sha"] if img["name"] == conf["image"] else "")
            if conf["image"] != img["name"] or conf["image_sha"] != sha:
                conf = self.update_conf(image=img["name"], image_sha=sha)
            self._give_key()
            net = self._netdev()
            self.run("vm.start", {"mem": conf["mem"], "cpus": conf["cpus"], "iso": img["name"], "ifname": net.get("ifname") or "", "mac": net["mac"]})
            self.since = self.now()
            self.chan = self.mkchan(self.p("ctl"), label="database server")
        try:
            self._wait_guest()
        except Exception:
            self.stop_vm(graceful=False)
            raise

    def _adopt_channel(self):
        with self.mu:
            if self.chan is None:
                self.chan = self.mkchan(self.p("ctl"), label="database server")
                self.since = float(self.vmst.get("since") or self.now())
        if not self.chan.connect(3):
            raise DbError("The database server is running but did not take the connection yet.")

    def _wait_guest(self):
        end = self.now() + BOOT_WAIT_S
        connected = False
        while self.now() < end:
            if self._stop.is_set():
                raise DbError("Yado One is shutting down.")
            if not self.alive():
                raise DbError("The database server stopped while starting. " + (_tail(self.p("err"), 300) or _tail(self.p("serial"), 300)).strip()[-300:])
            if not connected:
                connected = bool(self.chan.connect(3))
                if not connected:
                    self.sleep(1)
                    continue
            try:
                self.guest["hello"] = self.chan.request("hello", {}, timeout=4)
                self.guest["at"] = self.now()
                return
            except ChanError:
                self.sleep(2)
        raise DbError("The database server started but did not answer in time. " + _tail(self.p("serial"), 300).strip()[-300:])

    def stop_vm(self, graceful=True, timeout=60):
        with self.mu:
            chan = self.chan
        asked = False
        if graceful and chan is not None and self.alive():
            try:
                chan.request("shutdown", {}, timeout=15)
                asked = True
            except ChanError:
                pass
        try:
            self.run("vm.stop", {"graceful": bool(graceful), "timeout": int(timeout), "asked": asked}, timeout=int(timeout) + 90)
        finally:
            try:
                if chan is not None:
                    chan.close()
            except Exception:  # noqa: BLE001
                pass
            with self.mu:
                self.chan = None

    def call(self, cmd: str, args=None, timeout=60.0, wait=20.0, on_event=None):
        """One request to the guest. Raises DbError with words for a person."""
        if self._pretending():
            return self._pretend(cmd, args or {})
        chan = self.chan
        if chan is None or not self.alive():
            raise DbError("The database server is not running right now.")
        fast = cmd in ("hello", "time.set", "tls")
        if not fast and not self.gmu.acquire(timeout=wait):
            raise DbError("The database server is busy with another job. Try again in a minute.")
        try:
            return chan.request(cmd, args or {}, timeout=timeout, on_event=on_event)
        except ChanError as e:
            msg = str(e)
            if e.code == "down":
                msg = "The database server is not answering."
            elif e.code == "timeout":
                msg = "The database server took too long to answer."
            elif e.code == "busy":
                msg = "The database server is busy with another job. Try again in a minute."
            raise DbError(msg) from None
        finally:
            if not fast:
                self.gmu.release()

    # ---- the preview: the same screens and the same steps, with made-up answers and nothing real changed -----------------------------------------
    def _pretending(self) -> bool:
        return self.preview or bool(self.conf()["demo"])

    def _pretend(self, cmd: str, args: dict) -> dict:
        if cmd == "db.maintain":
            self.sleep(2)
            tasks = [str(t) for t in args.get("tasks") or []]
            if any(t in ("dump", "snapshot") for t in tasks):
                key = f"{args.get('engine')}:{args.get('name')}"
                self.demo_dumps[key] = ([{"file": f"{args.get('name')}-{int(self.now())}.sql.gz", "bytes": 2_400_000, "at": int(self.now())}] + self.demo_dumps.get(key, []))[:3]
            return {"ok": True, "results": [{"id": t, "ok": True, "seconds": 1, "output": []} for t in tasks]}
        if cmd == "status":
            return self._pretend_status()
        if cmd == "selftest":
            return {"checks": [{"id": i, "title": t, "level": "critical", "ok": True} for i, t in (("tls", "Connections are encrypted"), ("auth", "Nobody can connect without the password"), ("net", "Only the chosen machines can reach it"),
                                                                                                   ("disk", "The data disk is encrypted"), ("dumps", "Saved copies can be read back"))]}
        if cmd == "tls":
            return {"pem": "", "sha256": ""}
        return {}

    def _pretend_status(self) -> dict:
        dbs = []
        for rec in self.records().values():
            key, m = f"{rec['engine']}:{rec['name']}", rec.get("maint") or {}
            dbs.append({"engine": rec["engine"], "name": rec["name"], "bytes": (3 + sum(map(ord, rec["name"])) % 40) * 1024 * 1024, "connections": 2 if rec.get("vid") else 0,
                        "locked": bool(m.get("state") in ("running", "stuck") and m.get("level") == "full"), "dumps": [dict(x) for x in self.demo_dumps.get(key, [])]})
        return {"engines": {e: {"installed": True, "version": v, "on": True, "running": True} for e, v in (("postgres", "16.4"), ("mariadb", "10.11.8"), ("redis", "7.0.15"))}, "dbs": dbs,
                "disk": {"total": 20 * 1024 ** 3, "free": 18 * 1024 ** 3}, "phase": "running"}

    # ---- set up and switch off the server ---------------------------------------------------------------------------------------------------
    CREATE_STEPS = [("network", "Setting up its private network"), ("image", "Getting the database server's system ready"), ("disk", "Creating its encrypted disk"),
                    ("start", "Starting the database server"), ("test", "Testing security"), ("ready", "Finishing up")]
    RESUME_STEPS = [("network", "Setting up its private network"), ("start", "Starting the database server"), ("test", "Testing security"), ("ready", "Finishing up")]
    UPDATE_STEPS = [("snapshot", "Saving a restore point of the databases"), ("stop", "Stopping the old system"), ("swap", "Switching to the new system"),
                    ("start", "Starting the new system"), ("test", "Testing security"), ("ready", "Finishing up")]
    RESTORE_STEPS = [("stop", "Stopping the database server"), ("restore", "Putting the data back"), ("start", "Starting the database server"), ("test", "Testing security"), ("ready", "Finishing up")]

    def busy(self) -> bool:
        return bool(self.job and self.job["state"] == "running")

    def clean_form(self, form: dict) -> dict:
        form = form or {}
        try:
            mem, cpus = int(form.get("mem") or self.cfg.db_mem), int(form.get("cpus") or 2)
            hours = int(form.get("checks_hours") or 6)
        except (TypeError, ValueError):
            raise DbError("Memory, processors and the check interval must be numbers.") from None
        if not 1024 <= mem <= 16384 or not 1 <= cpus <= 8 or not 1 <= hours <= 24:
            raise DbError("Memory is 1024 to 16384 MB, processors 1 to 8, and the security check runs every 1 to 24 hours.")
        window = str(form.get("window") or "03:30")
        if not DM.WINDOW_RE.match(window):
            raise DbError("The update time is a clock time such as 03:30.")
        return {**DEFAULTS, "mem": mem, "cpus": cpus, "auto_update": bool(form.get("auto_update", True)), "window": window, "checks_hours": hours}

    def create_server(self, form: dict, admin_pw: str) -> dict:
        """Sets the database server up: checks, the network (done here, while the administrator's password is at hand) and then a background job for the rest."""
        with self.wmu:
            if self.sealed:
                raise DbError("A database server already exists, but Yado One cannot open its records right now" + (f" ({self.sealed_error})" if self.sealed_error else "") + ". Nothing was changed.")
            if self.conf()["enabled"] or self.conf()["kept"] or self.busy():
                raise DbError("A database server already exists.")
            conf = self.clean_form(form)
            pf = self.preflight()
            if not pf["ok"]:
                bad = next(c for c in pf["checks"] if c["level"] == "block")
                raise DbError(f"{bad['title']}. {bad['detail']} {bad['fix']}".strip())
            self.c.admin(admin_pw, "database.create")
            conf.update(enabled=True, created=int(self.now()), demo=self.preview)
            self._new_key()
            self.save(conf)
            try:
                conf["ip"] = "10.247.1.2" if self.preview else self.sync_rules(admin_pw, "database.on")
                self.save(conf)
            except Exception:
                self.wipe()
                shutil.rmtree(self.vm_dir, ignore_errors=True)
                raise
            self.audit("create", mem=conf["mem"])
            self._start_job("create")
        return self.status()

    def retry(self, admin_pw: str = "") -> dict:
        with self.wmu:
            c = self.conf()
            if not c["enabled"] or c["ready"] or self.busy():
                raise DbError("There is nothing to try again.")
            if self.preview or c["demo"]:
                raise DbError("This is only a preview.")
            self.c.admin(admin_pw, "database.retry")
            self._start_job("create")
        return self.status()

    def _start_job(self, kind: str, target: str = ""):
        steps = {"create": self.CREATE_STEPS, "resume": self.RESUME_STEPS, "update": self.UPDATE_STEPS, "restore": self.RESTORE_STEPS}[kind]
        job = {"id": secrets.token_hex(4), "kind": kind, "state": "running", "error": "", "step": "", "detail": "", "tail": "", "started": self.now(), "finished": 0, "target": target,
               "steps": [{"id": i, "title": t, "state": "todo"} for i, t in steps]}
        if kind in ("create", "resume"):
            job["steps"][0]["state"] = "done"
        self.job = job
        self._set_alerts("job", [])
        threading.Thread(target=self._run_job, args=(job,), daemon=True, name="db-job").start()

    def _mark(self, job, sid, state, detail=""):
        for s in job["steps"]:
            if s["id"] == sid:
                s["state"] = state
        job["step"] = sid if state == "doing" else job["step"]
        if detail != "":
            job["detail"] = detail

    def _run_job(self, job):
        kind = job["kind"]
        fns = {"image": self._s_image, "disk": self._s_disk, "start": self._s_start, "test": self._s_test, "ready": self._s_ready, "snapshot": self._s_snapshot, "stop": self._s_stop,
               "swap": self._s_swap, "restore": self._s_restore}
        try:
            for st in job["steps"]:
                if st["state"] == "done":
                    continue
                self._mark(job, st["id"], "doing", "")
                if self._stop.is_set():
                    raise DbError("Yado One is locking, so this stopped. It carries on when Yado One is unlocked: press Try again.")
                if self.preview or self.conf()["demo"]:
                    self.sleep(0.7)
                else:
                    fns[st["id"]](job)
                self._mark(job, st["id"], "done", "")
            job["state"] = "done"
        except DbError as e:
            job["error"] = str(e)
            self._mark(job, job["step"], "failed")
            self.audit("job.failed", kind=kind, step=job["step"], error=str(e)[:200])
            if kind == "update":
                self._rollback_update(job)
            elif kind != "create":
                self._job_alert(kind, job["error"])
            job["state"] = "failed"
        except Exception as e:  # noqa: BLE001
            job["error"] = f"Something unexpected went wrong ({type(e).__name__}: {str(e)[:160]}). Press Try again; if it happens again, start over."
            self._mark(job, job["step"], "failed")
            self.audit("job.failed", kind=kind, step=job["step"], error=type(e).__name__)
            if kind != "create":
                self._job_alert(kind, job["error"])
            job["state"] = "failed"
        finally:
            job["finished"] = self.now()
            if job["state"] == "done" and (self.preview or self.conf()["demo"]):
                self.update_conf(ready=True)
                self.guest["at"] = self.now()

    def _job_alert(self, kind, error):
        what = {"resume": "Starting the database server again did not finish", "restore": "Putting the data back did not finish", "update": "The update did not finish"}.get(kind, "A database job did not finish")
        self._set_alerts("job", [DM.alert("job-failed", "high", what, error[:400], "The watch tries to start the server again by itself. Look at the self-test and the restore points on this page.")])

    def _s_image(self, job):
        c = self.conf()
        img = self.current_image()
        if img:
            if not c["image"]:
                self.update_conf(image=img["name"])
            return
        t0 = self.now()
        if self.build_status()["state"] != "running":
            self.start_build(fresh=self.fresh)
        self._wait_build(job, t0)
        img = self.newest_image()
        if not img:
            raise DbError("The build finished but no system disc was found. Look at /var/lib/vmos-devops/dbbuild/build.log")
        self.fresh = False
        self.update_conf(image=img["name"], image_sha="")

    def _wait_build(self, job, t0, limit=3600):
        end = self.now() + limit
        seen = False
        while self.now() < end:
            if self._stop.is_set():
                raise DbError("Yado One is locking. The build carries on by itself; press Try again after unlocking.")
            st = self.build_status()
            if st["state"] == "running" or (st["started"] or 0) >= t0 - 2:
                seen = True
            if seen and st["state"] == "done":
                return
            if seen and st["state"] == "failed":
                raise DbError("Building the database server's system failed: " + (st["message"] or "see /var/lib/vmos-devops/dbbuild/build.log"))
            if not seen and self.now() - t0 > 120:
                raise DbError("The update helper did not start the build. Look at:  systemctl status vmos-devops")
            job["detail"] = st["step"] or "Waiting for the build to start"
            job["tail"] = st["tail"]
            self.sleep(4)
        raise DbError("The build is taking far too long. Look at /var/lib/vmos-devops/dbbuild/build.log")

    def _s_disk(self, job):
        self._give_key()
        self.run("store.create", {"size_gb": int(self.cfg.db_disk_gb)})

    def _s_start(self, job):
        self.boot()
        self._wait_running(job)

    def _wait_running(self, job=None, limit=900):
        """The machine answers a minute or two before its engines are ready; the steps after this one need them."""
        end = self.now() + limit
        while self.now() < end:
            if self._stop.is_set():
                raise DbError("Yado One is locking, so this stopped. It carries on when Yado One is unlocked.")
            if not self.alive():
                raise DbError("The database server stopped while starting. " + (_tail(self.p("err"), 300) or _tail(self.p("serial"), 300)).strip()[-300:])
            try:
                h = self.chan.request("hello", {}, timeout=6)
            except ChanError:
                self.sleep(2)
                continue
            self.guest["hello"], self.guest["at"] = h, self.now()
            ph = h.get("phase")
            if ph == "running":
                return
            if ph == "error":
                raise DbError("The database server did not start: " + str(h.get("detail") or "no details") + " Open the self-test on this page, or press Try again.")
            if job is not None:
                job["detail"] = str(h.get("detail") or "Starting the database programs.")[:160]
            self.sleep(3)
        raise DbError("The database server took too long to start. Press Try again; if it keeps happening, restore the data from a restore point.")

    def _s_test(self, job):
        res = self.run_selftest()
        bad = [x for x in res["checks"] if not x["ok"] and x["level"] == "critical"]
        if bad:
            raise DbError("The security test failed: " + "; ".join(f"{x['title']}" + (f" ({x['detail']})" if x["detail"] else "") for x in bad[:3]) + ". Your data is kept; press Try again, or start over.")

    def _s_ready(self, job):
        c = self.conf()
        self.guest["hello"], self.guest["at"] = self.call("hello"), self.now()
        if job["kind"] in ("create", "resume"):
            self.update_conf(ready=True, ip=self.guest["hello"].get("ip") or c["ip"])
            self.audit("ready")
        elif job["kind"] == "update":
            self.mon.updates = {**self.mon.updates, "urgent": []}
            self.last["checks"] = 0.0
        self.guest["tls"] = self.call("tls")
        self.refresh_guest(force=True)

    def _s_snapshot(self, job):
        snap = self.run("store.snapshot", {"kind": "pre-patch", "overflow": True})
        if not snap.get("id"):
            raise DbError("The restore point could not be made, so the update was not started.")
        self.update["snapshot"] = snap["id"]
        job["snap"] = snap["id"]

    def _s_stop(self, job):
        self.stop_vm(graceful=True)

    def _s_swap(self, job):
        c = self.conf()
        name = job["target"]
        job["old"] = c["image"]
        sha = self.verify_image(name, "")
        self.update_conf(image=name, image_sha=sha, prev_image=c["image"])

    def _s_restore(self, job):
        self.run("store.restore", {"id": job["target"]})
        self._wait_op(job)

    def _wait_op(self, job, limit=3600):
        end = self.now() + limit
        while self.now() < end:
            op = self.runner_state().get("op") or {}
            if op.get("name") != "restore":
                raise DbError("The database service was restarted while the data was being put back. Press Try again.")
            if op.get("state") == "done":
                return
            if op.get("state") == "failed":
                raise DbError("Putting the data back failed: " + str(op.get("error") or "no details"))
            job["detail"] = str(op.get("detail") or job.get("detail") or "")
            self.sleep(1)
        raise DbError("Putting the data back is taking far too long.")

    def _rollback_update(self, job):
        """A new system that does not pass its tests is undone: the data goes back to the restore point made just before, and the old system starts again."""
        old, snap = job.get("old"), job.get("snap")
        job["detail"] = "Putting the old system and its data back"
        try:
            if not old:
                if not self.alive():
                    self.boot()
                return
            self.stop_vm(graceful=True, timeout=30)
            self.update_conf(image=old, image_sha="", prev_image="")
            if snap:
                self.run("store.restore", {"id": snap})
                self._wait_op(job)
            self.boot()
            job["error"] += " The old system and the data from before the update were put back, and the database server is running again."
            self._set_alerts("update", [DM.alert("update-failed", "warn", "The last update did not pass its tests and was undone", job["error"][:400], "Look at the self-test on this page, then try again later.")])
        except Exception as e:  # noqa: BLE001
            job["error"] += f" Putting the old system back also failed ({str(e)[:120]}). Open the Databases page and press Try again."
            self._set_alerts("update", [DM.alert("update-failed", "critical", "An update failed and the database server is down", job["error"][:400], "Press Try again on the Databases page, or restore from a restore point.")])

    def run_selftest(self) -> dict:
        res = self.call("selftest", timeout=900, wait=120)
        checks = [{"id": str(x.get("id") or "")[:40], "title": str(x.get("title") or x.get("id") or "")[:120], "level": str(x.get("level") or "warn"), "ok": bool(x.get("ok")),
                   "detail": str(x.get("detail") or "")[:240], "fix": str(x.get("fix") or "")[:300]} for x in (res.get("checks") or [])[:60] if isinstance(x, dict)]
        out = {"at": int(self.now()), "ok": all(x["ok"] for x in checks) and bool(checks), "checks": checks}
        self.guest["selftest"] = out
        self._set_alerts("selftest", [DM.alert(f"selftest:{x['id']}", "high" if x["level"] == "critical" else "warn", x["title"], x["detail"], x["fix"]) for x in checks if not x["ok"]])
        self.last["selftest"] = self.now()
        return out

    # ---- the machines and apps the databases are for -------------------------------------------------------------------------------------
    def machines(self) -> list[dict]:
        """Every machine a database can be given to, with the address the firewall gave it."""
        if not self.vault_up() or self.fw is None:
            return []
        from .selftest import NAME as SELFTEST_NAME
        asg = self.fw._assignments()
        out = []
        for v in self.c.index.vms():
            if v["name"] == SELFTEST_NAME or self.c.is_template_copy(v["id"]):
                continue
            a = asg.get(v["id"]) or {}
            out.append({"vid": v["id"], "name": v["name"], "ip": a.get("ip", ""), "zone": a.get("zone", ""), "os": self._vm_os(v["id"]), "private": bool(self.c.accounts.keyed(v["id"]))})
        return out

    def _vm_os(self, vid: str) -> str:
        """"windows", "linux" or "" (not read yet): from the vulnerability check's inventory of the machine."""
        v = getattr(self.c, "vuln", None)
        try:
            fam = ((v._mdoc(vid).get("report") or {}).get("os") or {}).get("family") if v is not None else ""
        except Exception:  # noqa: BLE001
            fam = ""
        return fam if fam in ("windows", "linux") else ""

    def detect(self, vid: str) -> dict:
        """Which software on the machine needs a database, from what the vulnerability check read from its disk. {"scanned": False} until the machine has been read."""
        v = getattr(self.c, "vuln", None)
        if v is None:
            return {"scanned": False, "apps": [], "why": "Unlock Yado One first: the list of software comes from the vulnerability check."}
        if not any(m["vid"] == vid for m in self.machines()):
            raise DbError("That machine is not there.")
        try:
            d = v.machine_detail(vid)
        except KeyError:
            return {"scanned": False, "apps": [], "why": "This machine has not been read yet. Press “Look inside the machine” and Yado One reads its list of installed software (nothing is started)."}
        fam = (d.get("os") or {}).get("family", "") if isinstance(d.get("os"), dict) else ""
        return {"scanned": True, "at": d.get("scanned"), "os": fam, "os_name": (d.get("os") or {}).get("name", "") if isinstance(d.get("os"), dict) else "", "apps": DM.detect_apps(d.get("items") or [], fam)}

    def scan_machine(self, vid: str) -> dict:
        """Asks the vulnerability check to read the machine's software list now (its disk is read from outside: nothing is started and no password is needed)."""
        v = getattr(self.c, "vuln", None)
        if v is None:
            raise DbError("Unlock Yado One first.")
        from .vuln.service import VulnError
        try:
            return v.scan(vid)
        except KeyError:
            raise DbError("That machine is not there.") from None
        except VulnError as e:
            raise DbError(str(e)) from None

    # ---- making, giving and taking back a database --------------------------------------------------------------------------------------
    def _live(self) -> dict:
        c = self.conf()
        if not c["enabled"] or not c["ready"]:
            raise DbError("The database server is not set up yet.")
        if self.busy():
            raise DbError("The database server is being set up or updated right now. Wait for it to finish.")
        if self._pretending():
            return c
        if not self.alive() or self.guest["hello"].get("phase") != "running":
            raise DbError("The database server is not running right now. Yado One is starting it; try again in a minute.")
        return c

    def _vm_ip(self, vid: str) -> tuple[str, dict]:
        vm = next((m for m in self.machines() if m["vid"] == vid), None)
        if not vm:
            raise DbError("That machine is not there.")
        a = self.fw._assignments().get(vid) or self.fw.ensure(vid)
        return str(a["ip"]), vm

    def plan(self, form: dict) -> dict:
        """What the wizard will do, in words, before anything is changed."""
        form = form or {}
        eid = str(form.get("engine") or "")
        eng = DM.ENGINE.get(eid)
        if not eng or not eng["hosted"]:
            raise DbError("Choose one of the kinds of database that Yado One can run for you.")
        app_id = str(form.get("app") or "")
        app = DM.APP.get(app_id) if app_id else None
        if app_id and not app:
            raise DbError("That program is not on the list.")
        if app and eid not in app["needs"] and eid not in app.get("also", []):
            raise DbError(f"{app['name']} cannot use {eng['name']}. It works with: " + ", ".join(DM.ENGINE[e]["name"] for e in app["needs"]) + ".")
        taken = {r["name"] for r in self.records().values() if r["engine"] == eid}
        want = str(form.get("name") or "").strip().lower()
        if want:
            name = DM.check_name(want)
            if name in taken:
                raise DbError(f"There is already a {eng['name']} database called “{name}”. Choose another name.")
        else:
            name = DM.suggest_name((app or {}).get("db") or form.get("label") or "db", taken)
        mode = str(form.get("mode") or "later")
        vid, vm, ip = "", None, ""
        if mode == "vm":
            vid = str(form.get("vid") or "")
            if self.vault_up():
                ip, vm = self._vm_ip(vid)
            else:
                raise DbError("Unlock Yado One first.")
        label = str(form.get("label") or "").strip()[:60] or (f"{app['name']} on {vm['name']}" if app and vm else f"{app['name']}" if app else name)
        steps = [f"Make a {eng['name']} database called “{name}” with its own user, protected by a long random password that is shown once."]
        warn = []
        if vm:
            steps.append(f"Let only “{vm['name']}” ({ip}) connect to it, over an encrypted connection.")
            steps.append(f"Add a firewall rule on Firewall: “{vm['name']}” may reach the database server on port {eng['port']}. Nothing else gets through.")
            steps.append("Show the exact settings to type on the machine" + (f" for {app['name']}" if app else "") + ".")
            if vm["private"]:
                warn.append("This machine belongs to one person, so Yado One cannot look inside it. The instructions are written for you to pass on to them.")
        else:
            steps.append("Nobody can connect to it yet. You can give it to a machine later; until then it is closed.")
        return {"engine": eid, "engine_name": eng["name"], "name": name, "user": name, "label": label, "app": app_id, "app_name": (app or {}).get("name", ""), "mode": mode, "vid": vid,
                "vm_name": (vm or {}).get("name", ""), "vm_ip": ip, "port": eng["port"], "steps": steps, "warnings": warn}

    def _client_ip(self, rec: dict) -> str:
        if not rec.get("vid"):
            return ""
        ip, _ = self._vm_ip(rec["vid"])
        return ip

    def create_db(self, form: dict, admin_pw: str) -> dict:
        """Makes a database (for a machine now, or in advance) and returns it with its password and the instructions. The password is not kept anywhere."""
        c = self._live()
        pl = self.plan(form)
        with self.wmu:
            self.c.admin(admin_pw, "database.db.create", engine=pl["engine"], name=pl["name"], vm=pl["vid"])
            if any(r["engine"] == pl["engine"] and r["name"] == pl["name"] for r in self.records().values()):
                raise DbError(f"There is already a database called “{pl['name']}”.")
            rec = {"id": secrets.token_hex(4), "engine": pl["engine"], "name": pl["name"], "user": pl["user"], "label": pl["label"], "vid": pl["vid"], "app": pl["app"], "ip": pl["vm_ip"], "created": int(self.now()),
                   "schedule": DM.clean_schedule(None), "next": 0, "last": None, "maint": None}
            pw = DM.make_password()
            self.call("db.create", {"engine": rec["engine"], "name": rec["name"], "user": rec["user"], "password": pw, "client": rec["ip"]}, timeout=300, wait=60)
            self.put_record(rec)
            try:
                if rec["vid"]:
                    self.sync_rules(admin_pw, "database.assign")
            except Exception:
                self.del_record(rec["id"])
                try:
                    self.call("db.drop", {"engine": rec["engine"], "name": rec["name"], "user": rec["user"]}, timeout=120)
                except DbError:
                    pass
                raise
            if form.get("schedule"):
                try:
                    self._set_schedule(rec["id"], form["schedule"])
                except DbError:
                    pass
            self.audit("db.create", engine=rec["engine"], name=rec["name"], vm=rec["vid"], app=rec["app"])
        self.refresh_guest(force=True)
        return {"db": self._view(self.record(rec["id"])), "password": pw, "instructions": self.instructions(rec["id"], pw), "server_ip": c["ip"]}

    def instructions(self, rid: str, password: str = "") -> dict:
        """What to do on the machine's side. Without a password the instructions show a placeholder: a new password is made with “Make a new password”."""
        rec = self.record(rid)
        c = self.conf()
        out = DM.instructions(rec["engine"], c["ip"] or "<database server address>", rec["name"], rec["user"], password or "<the password>", self._vm_os(rec.get("vid") or "") if rec.get("vid") else "",
                              rec.get("app") or "")
        out["has_password"] = bool(password)
        out["maintenance_mode"] = DM.maint_mode(rec.get("app") or "")
        return out

    def attach(self, rid: str, vid: str, app: str, admin_pw: str) -> dict:
        """Gives an existing database to a machine (or to another machine). The database's own password is not changed: use “Make a new password” to get one to type on the machine."""
        self._live()
        rec = dict(self.record(rid))
        if app and app not in DM.APP:
            raise DbError("That program is not on the list.")
        if app:
            a = DM.APP[app]
            if rec["engine"] not in a["needs"] and rec["engine"] not in a.get("also", []):
                raise DbError(f"{a['name']} cannot use that kind of database.")
        ip, vm = self._vm_ip(vid)
        with self.wmu:
            self.c.admin(admin_pw, "database.db.attach", name=rec["name"], vm=vid)
            old = dict(rec)
            rec.update(vid=vid, ip=ip, app=app or "")
            self.call("db.allow", {"engine": rec["engine"], "name": rec["name"], "user": rec["user"], "client": ip}, timeout=120, wait=60)
            self.put_record(rec)
            try:
                self.sync_rules(admin_pw, "database.assign")
            except Exception:
                self.put_record(old)
                try:
                    self.call("db.allow", {"engine": old["engine"], "name": old["name"], "user": old["user"], "client": old.get("ip", "")}, timeout=120)
                except DbError:
                    pass
                raise
            self.audit("db.attach", name=rec["name"], vm=vid, app=app or "")
        return self._view(self.record(rid))

    def detach(self, rid: str, admin_pw: str) -> dict:
        """Takes the database back from its machine: nobody can connect to it any more, and the firewall rule is removed. The data is kept."""
        self._live()
        rec = dict(self.record(rid))
        with self.wmu:
            self.c.admin(admin_pw, "database.db.detach", name=rec["name"], vm=rec.get("vid") or "")
            old = dict(rec)
            rec.update(vid="", ip="", app="")
            self.call("db.allow", {"engine": rec["engine"], "name": rec["name"], "user": rec["user"], "client": ""}, timeout=120, wait=60)
            self.put_record(rec)
            try:
                self.sync_rules(admin_pw, "database.unassign")
            except Exception:
                self.put_record(old)
                raise
            self.audit("db.detach", name=rec["name"])
        return self._view(self.record(rid))

    def reset_password(self, rid: str, admin_pw: str) -> dict:
        """Makes a new password (the old one stops working at once) and shows it once, with the instructions."""
        self._live()
        rec = self.record(rid)
        if rec.get("maint") and rec["maint"].get("state") == "running":
            raise DbError("Maintenance is running on this database. Try again when it has finished.")
        with self.wmu:
            self.c.admin(admin_pw, "database.db.password", name=rec["name"])
            pw = DM.make_password()
            self.call("db.password", {"engine": rec["engine"], "name": rec["name"], "user": rec["user"], "password": pw}, timeout=120, wait=60)
            self.audit("db.password", name=rec["name"])
        return {"password": pw, "instructions": self.instructions(rid, pw)}

    def delete_db(self, rid: str, confirm: str, admin_pw: str) -> dict:
        """Deletes a database for good, with its saved copies."""
        self._live()
        rec = self.record(rid)
        if str(confirm or "").strip().lower() != rec["name"]:
            raise DbError("To delete the database, type its name exactly.")
        if rec.get("maint") and rec["maint"].get("state") in ("running", "stuck"):
            raise DbError("Maintenance is running on this database. Try again when it has finished.")
        with self.wmu:
            self.c.admin(admin_pw, "database.db.delete", name=rec["name"], engine=rec["engine"])
            self.call("db.drop", {"engine": rec["engine"], "name": rec["name"], "user": rec["user"]}, timeout=300, wait=60)
            self.del_record(rid)
            if rec.get("vid"):
                try:
                    self.sync_rules(admin_pw, "database.unassign")
                except Exception as e:  # noqa: BLE001 - the data is gone; an old rule only lets a machine knock on a closed door. The page offers Repair.
                    self._set_alerts("rules", [DM.alert("rules", "warn", "A firewall rule could not be tidied up", str(e)[:300], "Press Repair on this page.")])
            self.audit("db.delete", name=rec["name"], engine=rec["engine"])
        return {"deleted": True}

    def certificate(self) -> dict:
        """The database server's own certificate (what a machine should trust) and its fingerprint."""
        if self.preview or self.conf()["demo"]:
            return {"pem": "", "sha256": "", "preview": True}
        if self.guest.get("tls") and self.guest["tls"].get("pem"):
            return self.guest["tls"]
        if not self.alive():
            raise DbError("The database server is not running right now.")
        t = self.call("tls")
        self.guest["tls"] = {"pem": str(t.get("pem") or ""), "sha256": str(t.get("sha256") or "")}
        return self.guest["tls"]

    def repair(self, admin_pw: str) -> dict:
        """Makes everything agree again: each machine's current address is given to its database, and the firewall rules are rebuilt from the records."""
        self._live()
        with self.wmu:
            self.c.admin(admin_pw, "database.repair")
            for rec in list(self.records().values()):
                if not rec.get("vid"):
                    continue
                try:
                    ip = self._client_ip(rec)
                except DbError:
                    continue                                                   # the machine is gone: its database is kept, closed to everyone
                self.call("db.allow", {"engine": rec["engine"], "name": rec["name"], "user": rec["user"], "client": ip}, timeout=120, wait=60)
                self.put_record({**rec, "ip": ip})
            self.sync_rules(admin_pw, "database.repair")
            self._set_alerts("rules", [])
            self.audit("repair")
        return self.status()

    def vm_deleted(self, vid: str):
        """A machine was deleted: its databases are kept but closed (nobody can reach them) until they are given to another machine."""
        with self.mu:
            for rec in list(self.records().values()):
                if rec.get("vid") == vid:
                    self.put_record({**rec, "vid": "", "ip": "", "close": True})
                    self.audit("db.orphaned", name=rec["name"], vm=vid)
        self._close_pending()

    def _close_pending(self):
        """Closes the databases whose machine was deleted: no address may connect. Tried again by the watch if the server was busy or down at the time."""
        for rec in list(self.records().values()):
            if not rec.get("close"):
                continue
            if self.preview or self.conf()["demo"]:
                self.put_record({k: v for k, v in rec.items() if k != "close"})
                continue
            if not self.alive() or self.chan is None:
                return
            try:
                self.call("db.allow", {"engine": rec["engine"], "name": rec["name"], "user": rec["user"], "client": ""}, timeout=60, wait=5)
            except DbError:
                continue
            cur = self.records().get(rec["id"])
            if cur is not None:
                self.put_record({k: v for k, v in cur.items() if k != "close"})

    # ---- maintenance: now, on a schedule, with the database closed to its app while it runs ----------------------------------------------------
    def maintenance_busy(self) -> bool:
        return bool(self.mjob and self.mjob["state"] == "running")

    def maintain(self, rid: str, level: str, admin_pw: str, source="manual") -> dict:
        """Starts maintenance of one database in the background. quick: the app keeps running. full: the database is closed to its app (and the machine is shown as in maintenance) until it is done."""
        self._live()
        rec = self.record(rid)
        tasks = DM.plan_tasks(rec["engine"], level)
        with self.wmu:
            if self.maintenance_busy():
                raise DbError("Another database is being looked after right now. Wait for it to finish.")
            if source == "manual":
                self.c.admin(admin_pw, "database.maintain", name=rec["name"], level=level)
            job = {"id": secrets.token_hex(4), "db": rid, "name": rec["name"], "engine": rec["engine"], "level": level, "source": source, "state": "running", "detail": "Starting", "tasks": tasks,
                   "done": [], "started": self.now(), "finished": 0, "error": ""}
            self.mjob = job
            self._set_maint(rid, {"state": "running", "level": level, "since": int(self.now()), "source": source})
            self.audit("maintain.start", name=rec["name"], level=level, source=source)
            threading.Thread(target=self._run_maint, args=(job,), daemon=True, name="db-maint").start()
        return self.maintenance_view()

    def _set_maint(self, rid, m):
        with self.mu:
            rec = self.records().get(rid)
            if rec is not None:
                self.put_record({**rec, "maint": m})
        self._sync_flags()

    def _lock(self, rec: dict, on: bool):
        self.call("db.lock", {"engine": rec["engine"], "name": rec["name"], "user": rec["user"], "on": bool(on)}, timeout=120, wait=120)

    def _run_maint(self, job):
        rid = job["db"]
        rec = self.records().get(rid)
        ok, results, err, t0 = False, [], "", self.now()
        try:
            if rec is None:
                raise DbError("The database is gone.")
            if job["level"] == "full":
                job["detail"] = "Closing the database to its app"
                self._lock(rec, True)
            job["detail"] = "Working"

            def ev(step, msg):
                job["detail"] = str(msg)[:160]
            res = self.call("db.maintain", {"engine": rec["engine"], "name": rec["name"], "user": rec["user"], "tasks": job["tasks"]}, timeout=7200, wait=120, on_event=ev)
            results = [{"id": str(x.get("id") or "")[:20], "ok": bool(x.get("ok")), "seconds": int(x.get("seconds") or 0), "output": [str(o)[:200] for o in (x.get("output") or [])[:8]]}
                       for x in (res.get("results") or [])[:10] if isinstance(x, dict)]
            ok = bool(res.get("ok"))
        except DbError as e:
            err = str(e)
        except Exception as e:  # noqa: BLE001
            err = f"Something unexpected went wrong ({type(e).__name__})."
        finally:
            stuck = ""
            if rec is not None:
                try:
                    if job["level"] == "full":
                        job["detail"] = "Opening the database to its app again"
                        self._lock(rec, False)
                except DbError as e:
                    stuck = str(e)
            last = {"at": int(self.now()), "level": job["level"], "ok": ok and not stuck, "seconds": int(self.now() - t0), "tasks": results, "error": (err or stuck)[:300], "source": job["source"]}
            if rec is not None and rid in self.records():
                with self.mu:
                    cur = self.records()[rid]
                    self.put_record({**cur, "last": last, "maint": ({"state": "stuck", "level": job["level"], "since": int(self.now()), "source": job["source"]} if stuck else None)})
                self._sync_flags()
            job.update(state="done" if last["ok"] else "failed", error=last["error"], finished=self.now(), results=results)
            self.audit("maintain.end", name=job["name"], level=job["level"], ok=bool(last["ok"]))
            self._maint_alerts()

    def _recover_maintenance(self):
        """A maintenance run was interrupted (VMOS restarted in the middle of it) or could not open the database again: open it now, so that nothing stays closed by mistake."""
        if self.maintenance_busy() or not self.alive() or self.chan is None:
            return
        for rec in list(self.records().values()):
            m = rec.get("maint")
            if not m or m.get("state") not in ("running", "stuck"):
                continue
            try:
                self._lock(rec, False)
            except DbError:
                self._set_maint(rec["id"], {**m, "state": "stuck"})
                continue
            last = {"at": int(self.now()), "level": m.get("level", "quick"), "ok": False, "seconds": 0, "tasks": [], "source": m.get("source", ""),
                    "error": "The maintenance was interrupted (Yado One or the server restarted). The database was opened again; run it once more."}
            self.put_record({**rec, "maint": None, "last": last})
            self._sync_flags()
            self.audit("maintain.recovered", name=rec["name"])
        self._maint_alerts()

    def _maint_alerts(self):
        items = []
        for rec in self.records().values():
            m, last = rec.get("maint"), rec.get("last")
            if m and m.get("state") == "stuck":
                items.append(DM.alert(f"maint-stuck:{rec['id']}", "high", f"“{rec['name']}” is still closed after maintenance", "Yado One could not open it again. Its app cannot connect until it is.",
                                      "Yado One keeps trying. If this stays, press Perform maintenance and choose Full: opening the database again is the last thing a full maintenance does."))
            elif last and not last.get("ok") and self.now() - last.get("at", 0) < 3 * 86400:
                items.append(DM.alert(f"maint-failed:{rec['id']}", "warn", f"Maintenance of “{rec['name']}” did not finish", last.get("error") or "A task reported a problem. Open the details on the database's card.", "Run it again; if it keeps failing, look at the details."))
        self._set_alerts("maintenance", items)

    def _sync_flags(self):
        """The "in maintenance" chip of each machine: on while a database that belongs to it is being looked after (kept in the vault's index, read by the machine list)."""
        if not self.vault_up():
            return
        ix = self.c.index
        want = {}
        for rec in self.records().values():
            m = rec.get("maint")
            if m and rec.get("vid"):
                want[rec["vid"]] = {"db": rec["name"], "engine": rec["engine"], "level": m.get("level", "quick"), "since": m.get("since", 0), "state": m.get("state", "running")}
        have = {k[len("dbmaint:"):]: v for k, v in ix.kv_list("dbmaint:").items()}
        for vid, val in want.items():
            if json.dumps(val, sort_keys=True) != have.get(vid):
                ix.kv_set(f"dbmaint:{vid}", json.dumps(val, sort_keys=True))
        for vid in have:
            if vid not in want:
                ix.kv_del(f"dbmaint:{vid}")

    def maintenance_view(self) -> dict | None:
        j = self.mjob
        if not j:
            return None
        return {k: j.get(k) for k in ("id", "db", "name", "engine", "level", "source", "state", "detail", "tasks", "started", "finished", "error", "results")}

    def _set_schedule(self, rid: str, sched) -> dict:
        s = DM.clean_schedule(sched)
        with self.mu:
            rec = self.record(rid)
            self.put_record({**rec, "schedule": s, "next": int(DM.next_run(s, self.now())) if s["on"] else 0})
        return s

    def set_schedule(self, rid: str, sched: dict, admin_pw: str) -> dict:
        rec = self.record(rid)
        s = DM.clean_schedule(sched)
        self.c.admin(admin_pw, "database.schedule", name=rec["name"], on=bool(s["on"]), every=s["every"], level=s["level"])
        self._set_schedule(rid, s)
        self.audit("schedule", name=rec["name"], on=bool(s["on"]), every=s["every"], at=s["time"], level=s["level"])
        return self._view(self.record(rid))

    def _tick_schedules(self):
        """Starts the maintenance that is due. It needs no password: the administrator chose it with the password, and it never changes the firewall (the database itself is closed and opened)."""
        if self.maintenance_busy() or self.busy():
            return
        n = self.now()
        for rec in sorted(self.records().values(), key=lambda r: r.get("next") or 0):
            s = rec.get("schedule") or {}
            if not s.get("on") or not rec.get("next") or rec["next"] > n:
                continue
            late = n - rec["next"]
            nxt = int(DM.next_run(s, n))
            self.put_record({**rec, "next": nxt})
            if late > 6 * 3600:                                               # the server was off at the time: wait for the next one rather than run at a surprising hour
                self.audit("schedule.skipped", name=rec["name"])
                continue
            try:
                self.maintain(rec["id"], s["level"], "", source="schedule")
            except DbError as e:
                self.audit("schedule.failed", name=rec["name"], error=str(e)[:160])
                self._set_alerts("schedule", [DM.alert(f"schedule:{rec['id']}", "warn", f"Scheduled maintenance of “{rec['name']}” could not start", str(e)[:300], "It is tried again at the next time on its schedule.")])
            return

    # ---- the watch: starts the server, keeps its clock right, reads its health, looks for flaws, runs what is scheduled ---------------------------------------
    def start(self):
        """Called once when the program starts, locked or not. If the database server is already running (VMOS was restarted, or locked) this picks it up where it is; otherwise it brings it
        up by itself. Either way it keeps it up."""
        if self.thread and self.thread.is_alive():
            return
        self._stop.clear()
        self._try_adopt()
        self.thread = threading.Thread(target=self._loop, daemon=True, name="db-watch")
        self.thread.start()

    def stop(self):
        """The program is ending (this is NOT what a lock does). A separate runner keeps the server going on its own; one that lives inside this program powers the machine off cleanly."""
        self._stop.set()
        t = self.thread
        if t and t is not threading.current_thread():
            t.join(timeout=30)
        self.thread = None
        try:
            if isinstance(self.rn, Runner):
                self.stop_vm(graceful=True)
            else:
                with self.mu:
                    chan, self.chan = self.chan, None
                if chan is not None:
                    chan.close()
        finally:
            self.guest = {"status": {}, "hello": {}, "selftest": None, "tls": None, "at": 0}
            self.alerts.clear()

    def _loop(self):
        while not self._stop.is_set():
            try:
                self._tick()
            except Exception as e:  # noqa: BLE001 - the watch must outlive any single failure
                self.audit("watch.error", error=f"{type(e).__name__}: {str(e)[:120]}")
            self._stop.wait(5)

    def _tick(self):
        if self.key is None:
            self._try_adopt()
        c = self.conf()
        if c["enabled"] and not self.preview and isinstance(self.rn, RunnerClient):
            rs = self.runner_state()
            if not rs.get("down") and rs.get("proto", PROTO) != PROTO:
                self._set_alerts("runner", [DM.alert("runner", "info", "The database service has a newer version waiting", "The database server keeps running with the version it started with.",
                                                     "Restart it at a quiet time (the databases are unavailable for a minute or two):  sudo systemctl restart vmos-database")])
            else:
                self._set_alerts("runner", [])
        if self.preview or c["demo"] or not (c["enabled"] and c["ready"]) or self.busy():
            return
        if not self.alive():
            self._ensure_running(c)
            return
        if self.chan is None:
            try:
                self._adopt_channel()
            except DbError:
                return
        n = self.now()

        def due(k, every):
            return n - self.last[k] >= every
        if due("ping", 30):
            self._ping()
        if not self.alive():
            return
        if due("time", 60):
            self._send_time()
        if due("status", 60):
            self.refresh_guest()
        if due("selftest", 6 * 3600):
            self._bg(self.run_selftest)
        if due("snapshot", 3600):
            self._daily_snapshot()
        if due("checks", c["checks_hours"] * 3600):
            self._start_checks(c)
        if due("drift", 600):
            self._drift()
        self._recover_maintenance()
        self._close_pending()
        if due("sched", 30):
            self.last["sched"] = n
            self._tick_schedules()
        self._sync_flags()
        self._maybe_update(c)

    def _bg(self, fn, *a):
        try:
            return fn(*a)
        except DbError as e:
            if "busy" not in str(e):
                self.guest["error"] = str(e)[:200]
        return None

    def _ensure_running(self, c):
        if self.starting or self._stop.is_set() or self.now() < self.next_try:
            return
        if self.key is None:
            return                                          # the whole machine restarted and nobody has unlocked VMOS yet: the key arrives with the first unlock
        self.starting = True
        was_up = bool(self.since)
        try:
            self.boot()
            self.fails = 0
            n = self.now()
            self.last.update(ping=n, time=0.0, status=0.0, selftest=n - 6 * 3600 + 120, snapshot=n, checks=0.0, drift=0.0)
            if was_up:
                self.restarts += 1
                self._set_alerts("vm", [DM.alert("vm", "warn", "The database server stopped by itself and was started again", f"It has restarted {self.restarts} time(s) since Yado One was unlocked.",
                                                 "If this keeps happening, look at the self-test on this page and consider building a new system disc.")])
            else:
                self._set_alerts("vm", [])
        except DbError as e:
            self.fails += 1
            self.next_try = self.now() + min(600, 15 * 2 ** min(self.fails, 6))
            self._set_alerts("vm", [DM.alert("vm-down", "high", "The database server cannot start", str(e)[:400], "Yado One tries again by itself. If the message mentions the system disc, press “Build the system disc”.")])
            self.audit("start.failed", error=str(e)[:200])
        finally:
            self.starting = False

    def _ping(self):
        self.last["ping"] = self.now()
        try:
            self.guest["hello"] = self.chan.request("hello", {}, timeout=6)
            self.guest["at"] = self.now()
            self.fails_ping = 0
        except (ChanError, AttributeError):
            self.fails_ping = getattr(self, "fails_ping", 0) + 1
            if self.fails_ping >= 4 and not self.maintenance_busy():              # two minutes without an answer: it is stuck, not slow (a long maintenance run keeps the guest busy, not stuck)
                self.fails_ping = 0
                self.audit("hung", note="no answer for two minutes")
                self.stop_vm(graceful=False)

    def _send_time(self):
        self.last["time"] = self.now()
        try:
            self.chan.request("time.set", {"epoch": int(self.now())}, timeout=6)
        except (ChanError, AttributeError):
            pass

    def refresh_guest(self, force=False):
        self.last["status"] = self.now()
        try:
            st = self.call("status", wait=20 if force else 0.05)
            self.guest["status"] = st
            self.guest["at"] = self.now()
            self.guest.pop("error", None)
            self._stale_copies(st)
        except DbError as e:
            if "busy" not in str(e):
                self.guest["error"] = str(e)[:200]

    def _stale_copies(self, st: dict):
        """A database nobody has saved a copy of for a while: a reminder (the maintenance's first task saves one)."""
        by = {f"{d.get('engine')}:{d.get('name')}": d for d in (st.get("dbs") or []) if isinstance(d, dict)}
        items = []
        for rec in self.records().values():
            if rec["engine"] == "redis":
                continue
            g = by.get(f"{rec['engine']}:{rec['name']}")
            if g is None or self.now() - rec.get("created", 0) < 86400:
                continue
            newest = max([int(x.get("at") or 0) for x in g.get("dumps") or []] or [0])
            if not newest:
                items.append(DM.alert(f"nocopy:{rec['id']}", "info", f"No saved copy of “{rec['name']}” yet", "Nothing has been saved from this database.", "Press Perform maintenance (quick) once, or schedule it."))
            elif self.now() - newest > STALE_DUMP_DAYS * 86400:
                items.append(DM.alert(f"oldcopy:{rec['id']}", "info", f"The newest saved copy of “{rec['name']}” is more than {STALE_DUMP_DAYS} days old", "", "Press Perform maintenance (quick), or schedule it."))
        self._set_alerts("copies", items)

    def _drift(self):
        """Do the records, the machines and the firewall still agree? A machine that moved to another zone has a new address; a rule may have been removed by hand."""
        self.last["drift"] = self.now()
        if not self.vault_up() or self.fw is None:
            return
        items = []
        try:
            vms = {m["vid"]: m for m in self.machines()}
            pol = self.fw.policy()
            want = {r["id"] for r in self._wanted_rules(pol)}
            have = {r["id"] for r in pol["rules"] if str(r.get("id", "")).startswith(RULE_PREFIX) and r.get("enabled", True)}
            for rec in self.records().values():
                vid = rec.get("vid")
                if not vid:
                    continue
                m = vms.get(vid)
                if m is None:
                    items.append(DM.alert(f"gone:{rec['id']}", "warn", f"The machine of “{rec['name']}” is gone", "Its database is closed to everyone until you give it to a machine.", "Open the database's card and press Give to a machine."))
                elif m["ip"] and m["ip"] != rec.get("ip"):
                    items.append(DM.alert(f"moved:{rec['id']}", "high", f"“{m['name']}” has a new address, so “{rec['name']}” is closed to it", f"It was {rec.get('ip') or 'unknown'}, now {m['ip']}.", "Press Repair on this page."))
            if want != have:
                items.append(DM.alert("rules-out", "high", "The firewall rules for the databases do not match", "A rule that lets a machine reach its database is missing, or one that should not be there is.", "Press Repair on this page."))
        except Exception as e:  # noqa: BLE001 - a look at the firewall must never stop the watch
            items.append(DM.alert("drift-error", "info", "Yado One could not compare the databases with the firewall", str(e)[:200], ""))
        self._set_alerts("assign", items)

    def _daily_snapshot(self):
        self.last["snapshot"] = self.now()
        if not self.alive():
            return
        try:
            newest = max([x["at"] for x in self.snapshots()] or [0])
            if self.now() - newest >= 86400:
                self.run("store.snapshot", {"kind": "auto"})
        except DbError as e:
            self.guest["snap_note"] = str(e)[:120]

    def _start_checks(self, c):
        self.last["checks"] = self.now()
        threading.Thread(target=self._checks, args=(c,), daemon=True, name="db-checks").start()

    def _checks(self, c):
        man = self._manifest(c["image"]) if c["image"] else {}
        if not man:
            return
        upd, exp = self.mon.check_updates(man), self.mon.check_exposure(man)
        items = []
        if upd.get("urgent"):
            items.append(DM.alert("upd-urgent", "high", "A security update for the database programs is available", ", ".join(f"{x['name']} {x['have']} → {x['new']}" for x in upd["urgent"][:3]),
                                  "Yado One installs it by itself" + (" now." if c["auto_update"] else " when you press Apply patch.")))
        elif upd.get("count"):
            items.append(DM.alert("upd", "info", f"{upd['count']} system update(s) are available", "Ordinary updates; none is marked urgent for the database programs.", "They are installed with the next patch, or when you press Apply patch."))
        if upd.get("error"):
            items.append(DM.alert("upd-error", "warn", "Yado One could not check for updates", upd["error"], "Check the server's Internet connection."))
        self._set_alerts("updates", items)
        ex = [{k: v for k, v in a.items() if k in ("id", "level", "title", "detail", "fix", "cve")} for a in exp.get("items", [])]
        if exp.get("error"):
            ex.append(DM.alert("exp-error", "warn", "Yado One could not read Ubuntu's security list", exp["error"], "Check the server's Internet connection."))
        self._set_alerts("exposure", ex)

    def _in_window(self, window: str) -> bool:
        t = time.localtime(self.now())
        mins = t.tm_hour * 60 + t.tm_min
        h, m = (int(x) for x in window.split(":"))
        return 0 <= (mins - (h * 60 + m)) % 1440 < 60

    def _maybe_update(self, c):
        if self.busy() or self.maintenance_busy() or not self.alive() or self._stop.is_set():
            return
        want_patch = bool(self.update.get("patch"))
        if not c["auto_update"] and not want_patch:
            return
        urgent = bool(self.mon.updates.get("urgent"))
        newer = self.newest_image()
        failed = self.update.setdefault("failed", {})
        if newer and c["image"] and newer["name"] > c["image"]:
            if failed.get(newer["name"], 0) > self.now() - 86400 and not want_patch:
                return
            if want_patch or urgent or self._in_window(c["window"]):
                failed[newer["name"]] = self.now()
                self.update["patch"] = False
                self.audit("update.auto" if not want_patch else "update.patch", image=newer["name"], urgent=urgent)
                self._start_job("update", target=newer["name"])
            return
        wanted = want_patch or urgent or (self.mon.updates.get("count", 0) > 0 and self._in_window(c["window"]))
        if wanted and self.vault_up() and self.build_status()["state"] != "running" and self.now() - self.last["build"] > (3 * 3600 if urgent or want_patch else 20 * 3600):
            self.last["build"] = self.now()
            try:
                self.start_build()
                self.audit("build.auto", urgent=urgent)
            except DbError as e:
                self._set_alerts("build", [DM.alert("build", "warn", "Yado One could not start the build of a newer system disc", str(e)[:300], "Open the Databases page and press “Apply patch” to try again.")])

    # ---- what the administrator can do with the server ------------------------------------------------------------------------------------------
    def _not_in_preview(self):
        if self._pretending():
            raise DbError("This is only a preview. This button works on the real site after you publish.")

    def patch(self, admin_pw: str) -> dict:
        """Apply the waiting security fixes: a newer system disc is built (if there is none yet) and then switched to, with a restore point first and an automatic undo if it does not pass its tests."""
        c = self._live()
        self._not_in_preview()
        if self.maintenance_busy():
            raise DbError("A database is being looked after right now. Try again when it has finished.")
        self.c.admin(admin_pw, "database.patch")
        self.update["patch"] = True
        self.last["build"] = 0.0
        self.audit("patch.requested")
        if self.build_status()["state"] != "running" and not (self.newest_image() and c["image"] and self.newest_image()["name"] > c["image"]):
            self.start_build()
        return self.status()

    def build_now(self, admin_pw: str) -> dict:
        self.c.admin(admin_pw, "database.build")
        self._not_in_preview()
        started = self.start_build()
        self.audit("build", started=started)
        return {"started": started}

    def update_now(self, admin_pw: str) -> dict:
        c = self._live()
        self._not_in_preview()
        newer = self.newest_image()
        if not newer or not c["image"] or newer["name"] <= c["image"]:
            raise DbError("There is no newer system disc. Press “Apply patch” (or “Build a new system disc”) first; it takes about 10 to 25 minutes.")
        if self.maintenance_busy():
            raise DbError("A database is being looked after right now. Try again when it has finished.")
        self.c.admin(admin_pw, "database.update", image=newer["name"])
        self.audit("update", image=newer["name"])
        self._start_job("update", target=newer["name"])
        return self.status()

    def set_options(self, admin_pw: str, auto_update=None, window=None, checks_hours=None) -> dict:
        c = self.conf()
        if not c["enabled"]:
            raise DbError("There is no database server.")
        kw = {}
        if auto_update is not None:
            kw["auto_update"] = bool(auto_update)
        if window is not None:
            if not DM.WINDOW_RE.match(str(window)):
                raise DbError("The update time is a clock time such as 03:30.")
            kw["window"] = str(window)
        if checks_hours is not None:
            if not 1 <= int(checks_hours) <= 24:
                raise DbError("The security check runs every 1 to 24 hours.")
            kw["checks_hours"] = int(checks_hours)
        self.c.admin(admin_pw, "database.options", **{k: v for k, v in kw.items()})
        self.update_conf(**kw)
        self.audit("options", **kw)
        return self.status()

    def selftest_now(self, admin_pw: str = "") -> dict:
        self._live()
        return self.run_selftest()

    def snapshots(self) -> list[dict]:
        try:
            snaps = self.run("store.snaps").get("snaps", [])
        except DbError:
            return []
        return [{"id": x["id"], "at": int(x["created"]), "kind": x.get("kind", "auto")} for x in reversed(snaps)]

    def snapshot_now(self, admin_pw: str) -> dict:
        self._live()
        self._not_in_preview()
        self.c.admin(admin_pw, "database.snapshot")
        s = self.run("store.snapshot", {"kind": "manual"})
        self.audit("snapshot")
        return {"id": s.get("id", "")}

    def restore_snapshot(self, admin_pw: str, sid: str) -> dict:
        self._live()
        self._not_in_preview()
        if self.maintenance_busy():
            raise DbError("A database is being looked after right now. Try again when it has finished.")
        if not any(s["id"] == sid for s in self.snapshots()):
            raise DbError("That restore point no longer exists.")
        self.c.admin(admin_pw, "database.restore", restore_point=str(sid)[:20])
        self.audit("restore", restore_point=str(sid)[:20])
        self._start_job("restore", target=sid)
        return self.status()

    def run_check_now(self):
        self.last["checks"] = 0.0
        self._start_checks(self.conf())

    def disable(self, admin_pw: str, delete_data=False, confirm="") -> dict:
        with self.wmu:
            c = self.conf()
            if not c["enabled"] and not c["kept"]:
                raise DbError("There is no database server to switch off.")
            if self.busy() or self.maintenance_busy():
                raise DbError("It is being set up, updated or looked after right now. Wait for it to finish.")
            if delete_data and c["ready"] and not c["demo"] and str(confirm or "").strip().lower() != "delete all databases":
                raise DbError("To delete all the databases, type: delete all databases")
            self.c.admin(admin_pw, "database.off", delete=bool(delete_data), databases=len(self.records()))
            deadline = self.now() + 30
            while self.starting and self.now() < deadline:
                self.sleep(0.5)
            self.update_conf(enabled=False)
            if not self.preview and not c["demo"]:
                self.stop_vm(graceful=True)
                try:
                    self.fw.forget(DB_VID)
                    self.remove_network(admin_pw)
                except Exception:
                    self.update_conf(kept=True)
                    raise
            if delete_data or c["demo"] or not c["ready"]:
                self.wipe()
                shutil.rmtree(self.vm_dir, ignore_errors=True)
                self.audit("deleted")
            else:
                self.update_conf(kept=True)
                if not self.preview and not c["demo"]:
                    try:
                        self.run("key.drop")
                    except DbError:
                        pass
                self.audit("switched-off")
            self.job, self.alerts = None, {}
            self.guest = {"status": {}, "hello": {}, "selftest": None, "tls": None, "at": 0}
            self._sync_flags()
        return self.status()

    def reset_page(self, admin_pw: str) -> dict:
        """Puts the Databases page back to how it looks when nothing is wrong, whatever state it got stuck in (a set-up that stopped, a build that was cut short by a reboot, a warning that
        will not go away). It never touches a database: the records, their data, passwords and restore points stay exactly as they are.
        * A set-up that never finished, with no database in it, is taken away completely and the next build of the system starts from scratch: the page shows the first screen again.
        * A server that is set up keeps everything, and only what the page remembers about trouble is forgotten: the failed job, the warnings, what was last heard from the server. It is all
          looked at again straight away."""
        with self.wmu:
            if self.sealed:
                raise DbError("A database server exists, but Yado One cannot open its records right now" + (f" ({self.sealed_error})" if self.sealed_error else "") + ". Nothing was changed.")
            if self.busy():
                raise DbError("The database server is being set up or changed right now. Wait for that to finish, or until it says it stopped, then reset.")
            if self.maintenance_busy():
                raise DbError("A database is being looked after right now. Wait for that to finish, then reset.")
            if not self.preview and self.build_status()["state"] == "running":
                raise DbError("The database server's system is being built right now (10 to 25 minutes). Resetting would not stop it. Wait for it to finish; if it has stopped answering for 5 minutes it is counted as failed and you can reset.")
            c = self.conf()
            recs = self.records()
            self.c.admin(admin_pw, "database.reset", databases=len(recs), ready=bool(c["ready"]))
            taken_away = bool(c["enabled"] and not c["ready"] and not recs)
            if taken_away:
                self.update_conf(enabled=False)
                if not self.preview and not c["demo"]:
                    deadline = self.now() + 30
                    while self.starting and self.now() < deadline:
                        self.sleep(0.5)
                    self.stop_vm(graceful=True)
                    try:
                        self.fw.forget(DB_VID)
                        self.remove_network(admin_pw)
                    except Exception:
                        self.update_conf(enabled=True)
                        raise
                self.wipe()
                shutil.rmtree(self.vm_dir, ignore_errors=True)
                self.fresh = True
            self.job, self.alerts = None, {}
            self.guest = {"status": {}, "hello": {}, "selftest": None, "tls": None, "at": 0}
            self.update = {"state": "", "message": "", "at": 0, "snapshot": ""}
            self.mon.updates = {"checked": 0, "outdated": [], "urgent": [], "error": ""}
            self.mon.exposures = {"checked": 0, "items": [], "error": ""}
            self.last = {k: 0.0 for k in self.last}
            self.fails, self.next_try = 0, 0.0
            self.audit("reset", databases=len(recs), taken_away=taken_away)
            self._sync_flags()
        out = self.status()
        out["reset"] = {"databases": len(recs), "taken_away": taken_away}
        return out

    def switch_on(self, admin_pw: str) -> dict:
        with self.wmu:
            c = self.conf()
            if c["enabled"] or not c["kept"]:
                raise DbError("There is no switched-off database server to turn on.")
            if self.busy():
                raise DbError("Something is running right now.")
            self.c.admin(admin_pw, "database.on")
            if not self.preview and not c["demo"]:
                pf = self.preflight()
                if not pf["ok"]:
                    bad = next(x for x in pf["checks"] if x["level"] == "block")
                    raise DbError(f"{bad['title']}. {bad['detail']} {bad['fix']}".strip())
            self.update_conf(enabled=True, kept=False)
            try:
                if not self.preview and not c["demo"]:
                    self.update_conf(ip=self.sync_rules(admin_pw, "database.on"))
            except Exception:
                self.update_conf(enabled=False, kept=True)
                raise
            self.audit("switched-on")
            self._start_job("resume")
        return self.status()

    # ---- what the page shows -----------------------------------------------------------------------------------------------------------------------
    def _phase(self, c: dict) -> str:
        j = self.job
        if j and j["state"] == "running":
            return "working"
        if j and j["state"] == "failed" and c["enabled"] and not c["ready"]:
            return "error"
        if not c["enabled"]:
            return "kept" if c["kept"] else "off"
        if not c["ready"]:
            return "error"
        if c["demo"]:
            return "ready"
        h = self.guest["hello"]
        if self.alive() and h and self.now() - self.guest["at"] < 120:
            gp = h.get("phase")
            if gp == "running":
                return "ready"
            return "down" if gp == "error" else "starting"
        return "starting" if (self.starting or self.alive()) else "down"

    def _view(self, rec: dict, vms: list | None = None) -> dict:
        eng = DM.ENGINE.get(rec["engine"]) or {"name": rec["engine"], "port": 0}
        gs = self._pretend_status() if self._pretending() else (self.guest.get("status") or {})
        by = {f"{d.get('engine')}:{d.get('name')}": d for d in gs.get("dbs", []) if isinstance(d, dict)}
        g = by.get(f"{rec['engine']}:{rec['name']}", {})
        vm = next((m for m in (self.machines() if vms is None else vms) if m["vid"] == rec.get("vid")), None) if rec.get("vid") else None
        app = DM.APP.get(rec.get("app") or "")
        s = rec.get("schedule") or DM.clean_schedule(None)
        dumps = [{"file": str(x.get("file") or "")[:80], "bytes": int(x.get("bytes") or 0), "at": int(x.get("at") or 0)} for x in g.get("dumps") or [] if isinstance(x, dict)]
        return {"id": rec["id"], "engine": rec["engine"], "engine_name": eng["name"], "port": eng["port"], "name": rec["name"], "user": rec["user"], "label": rec.get("label") or rec["name"],
                "vid": rec.get("vid") or "", "vm_name": (vm or {}).get("name", ""), "vm_gone": bool(rec.get("vid") and vm is None and self.vault_up()), "vm_ip": rec.get("ip") or "", "app": rec.get("app") or "",
                "app_name": (app or {}).get("name", ""), "created": rec.get("created", 0), "bytes": int(g.get("bytes") or 0), "connections": int(g.get("connections") or 0), "locked": bool(g.get("locked")),
                "dumps": dumps, "schedule": s, "schedule_text": DM.describe_schedule(s), "next": int(rec.get("next") or 0) if s.get("on") else 0, "last": rec.get("last"), "maint": rec.get("maint"),
                "tasks": DM.tasks(rec["engine"]), "maintenance_mode": DM.maint_mode(rec.get("app") or "")}

    def databases(self, vms: list | None = None) -> list[dict]:
        vms = self.machines() if vms is None else vms
        return [self._view(r, vms) for r in sorted(self.records().values(), key=lambda r: (r.get("created", 0), r["name"]))]

    def summary(self) -> dict:
        c = self.conf()
        return {"enabled": bool(c["enabled"]), "phase": self._phase(c), "level": self.level() if c["enabled"] else "ok", "count": len(self.records())}

    def status(self) -> dict:
        c = self.conf()
        ph = self._phase(c)
        out = {"preview": self.preview, "phase": ph, "demo": bool(c["demo"]), "level": self.level() if c["enabled"] else "ok", "now": int(self.now())}
        j = self.job
        if j:
            out["job"] = {k: j[k] for k in ("id", "kind", "state", "error", "step", "detail", "tail", "started", "finished", "steps")}
        if ph in ("off", "kept"):
            out["preflight"] = self.preflight()
            out["suggest"] = {"mem": self.cfg.db_mem, "window": "03:30", "checks_hours": 6}
        if ph == "kept":
            out["kept"] = {"databases": len(self.records())}
        if c["enabled"] or ph == "error":
            out["conf"] = {"mem": c["mem"], "cpus": c["cpus"], "auto_update": c["auto_update"], "window": c["window"], "checks_hours": c["checks_hours"], "created": c["created"], "ip": c["ip"]}
            img = self.current_image()
            newer = self.newest_image()
            is_newer = bool(newer and c["image"] and newer["name"] > c["image"])
            out["image"] = {"name": c["image"], "built": (img or {}).get("built", ""), "engines": (img or {}).get("engines", {}), "suite": (img or {}).get("suite", ""), "newer": is_newer,
                            "newer_built": (newer or {}).get("built", "") if is_newer else "", "patching": bool(self.update.get("patch"))}
            out["build"] = self.build_status()
            if self._pretending():
                self.guest["status"], self.guest["at"] = self._pretend_status(), self.now()
                self.guest["hello"] = {"phase": "running", "ip": c["ip"], "uptime": int(self.now() - (c["created"] or self.now()))}
            hl = self.guest["hello"]
            err = "" if hl.get("phase") == "running" else (self.guest.get("error", "") or (hl.get("detail", "") if hl.get("phase") in ("error", "starting") else ""))
            rs = self.runner_state()
            out["vm"] = {"up": self.alive() or self._pretending(), "ip": hl.get("ip", ""), "uptime": hl.get("uptime", 0), "restarts": self.restarts, "error": err, "guest_phase": hl.get("phase", "")}
            out["service"] = {"mode": "service" if isinstance(self.rn, RunnerClient) else "local", "down": bool(rs.get("down")), "key": bool(rs.get("key")), "proto_ok": rs.get("proto", PROTO) == PROTO,
                              "vault_locked": not self.vault_up(), "keeps_running": True}
            st = self.guest.get("status") or {}
            out["engines"] = [{"id": e, "name": DM.ENGINE[e]["name"], **{k: v for k, v in (st.get("engines") or {}).get(e, {}).items() if k in ("installed", "version", "on", "running")}} for e in ("postgres", "mariadb", "redis")]
            out["disk"] = st.get("disk") or {}
            vms = self.machines()
            out["databases"] = self.databases(vms)
            out["machines"] = vms
            out["selftest"] = self.guest.get("selftest")
            out["maintenance"] = self.maintenance_view()
            out["security"] = {"level": out["level"], "alerts": self.all_alerts(), "updates": {k: self.mon.updates.get(k) for k in ("checked", "count", "security_count", "error")},
                               "exposure_checked": self.mon.exposures.get("checked", 0)}
            out["snapshots"] = self.snapshots()
        return out
