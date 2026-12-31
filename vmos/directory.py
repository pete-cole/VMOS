"""The directory service: a Samba Active Directory domain controller that Windows servers, Windows PCs and Linux machines can join.

It does not run as an ordinary VMOS machine. It is an appliance: a small read-only Linux system disc (built once by the root helper, see tools/directory/) plus an encrypted data disk
that lives in the vault. It has its own QEMU process, its own disk server and its own control channel, so it comes up by itself when VMOS is unlocked and never depends on the single
"awake machine" slot. VMOS treats what is inside it as untrusted: everything the guest says is checked on the way in (dirchan.py), and the guest has no way to reach VMOS or the
Internet (its own firewall zone, and its own firewall inside).

This file is the host side: the settings, the steps that create the domain, starting and stopping, the watch that notices trouble (dirsec.py) and what the page shows."""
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
from . import dirmodel as D
from . import dirstate as S
from .diradvancedsvc import AdvancedMixin
from .dirchan import ChanError, Channel
from .dirmodel import DIR_VID, DIR_ZONE, DirError
from .dirpolicysvc import PolicyMixin
from .dirshellsvc import ShellMixin
from .dirrun import IMAGE_RE, NAME, PROTO, SERIAL, STORE, Runner, RunnerClient, RunnerError, build_dir_cmd  # noqa: F401 - re-exported: other modules and the tests use these names from here
from .dirsec import Monitor
from .fw import compile as C
from .fw import model as M
from .runtime import Qmp

__all__ = ["Directory", "DEFAULTS", "build_dir_cmd", "IMAGE_RE", "NAME", "PROTO", "SERIAL", "STORE"]

BOOT_WAIT_S = int(os.environ.get("VMOS_DIR_BOOT_S", 600))             # without KVM a first start takes minutes
WINDOW_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
ACK_DAYS = 7
BUILD_STALE_S = 300
RULE_PREFIX = "sys-dir-"
FORWARD_ID = "directory"
LEVELS = ("ok", "warn", "high", "critical")

DEFAULTS = {"enabled": False, "ready": False, "demo": False, "domain": "", "netbios": "", "host": "dc1", "kind": "other", "zone": DIR_ZONE, "zone_new": True, "clients": [],
            "mem": 1536, "cpus": 2, "legacy": False, "policy": dict(D.POLICY_DEFAULT), "auto_update": True, "window": "03:30", "checks_hours": 6, "image": "", "image_sha": "",
            "ip": "", "paused": False, "created": 0, "kept": False, "prev_image": ""}


def _now() -> float:
    return time.time()


def _meminfo_mb() -> int:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) // 1024
    except (OSError, ValueError):
        pass
    return 0


def _free_gb(path) -> float:
    p = Path(path)
    while not p.exists() and p != p.parent:
        p = p.parent
    try:
        st = os.statvfs(p)
        return st.f_bavail * st.f_frsize / (1 << 30)
    except OSError:
        return 0.0


def _tail(path, n=1500) -> str:
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - n))
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def _worst(alerts) -> str:
    top = 0
    for a in alerts:
        top = max(top, D.SEVERITY.get(a.get("level"), 0))
    return {0: "ok", 1: "warn", 2: "high", 3: "critical"}[top] if top else "ok"


class Directory(PolicyMixin, AdvancedMixin, ShellMixin):
    def __init__(self, core, spawn=subprocess.Popen, channel=Channel, qmp=Qmp, monitor=None, sleep=time.sleep, now=_now, runner=None):
        self.c = core
        self.mkchan, self.sleep, self.now = channel, sleep, now
        # The machine itself belongs to the runner (dirrun.py): a separate always-on service on a real server, the same code inside this program in tests and in the preview.
        if runner is not None:
            self.rn = runner
        elif core.cfg.dir_runner == "service" and not core.cfg.staging:
            self.rn = RunnerClient(Path(core.cfg.dir_run_dir) / "runner.sock")
        else:
            self.rn = Runner(core.cfg, spawn=spawn, qmp=qmp, sleep=sleep, now=now)
        self.mon = monitor or Monitor()
        self._net_mu, self._net = threading.Lock(), (0.0, None)        # the last answer of the Internet check (see _internet)
        self.mu = threading.RLock()               # settings, process handles
        self.gmu = threading.Lock()               # one conversation with the guest at a time (it answers one thing at a time)
        self.job = None                           # the create/start-over job that is running or has just failed
        self.chan = None                          # the machine's own serial channel (users, groups, health)
        self.key = self.admin_pub = None          # the directory's own disk key and the vault's public admin key (memory only; a wrapped copy of the key is on disk, see dirstate.py)
        self.doc = None                           # the directory's records (dirstate.py): settings, read alerts, group baseline, network port, audit events queued while locked
        self.sealed_error = ""
        self.vmst = {"alive": False, "since": 0.0, "at": 0.0, "exit": None, "key": False, "op": {}}     # what the runner last said about the machine
        self.starting = False
        self.restarts, self.since, self.fails = 0, 0.0, 0
        self.next_try = 0.0
        self.guest = {"status": {}, "hello": {}, "selftest": None, "integrity": None, "computers": [], "events_at": "", "at": 0}
        self.alerts: dict[str, dict] = {}         # source -> list of alerts
        self.update = {"state": "", "message": "", "at": 0, "snapshot": ""}
        self.last = {"status": 0.0, "ping": 0.0, "time": 0.0, "integrity": 0.0, "events": 0.0, "selftest": 0.0, "checks": 0.0, "snapshot": 0.0, "build": 0.0}
        self._stop = threading.Event()
        self.thread = None
        self._dev = None

    # ---- where things are ---------------------------------------------------------------------------------------------------------
    @property
    def cfg(self):
        return self.c.cfg

    @property
    def fw(self):
        return self.c.fw

    @property
    def preview(self) -> bool:
        return bool(self.cfg.staging)

    def p(self, ext: str) -> str:
        return str(Path(self.cfg.dir_run_dir) / f"{NAME}.{ext}")

    @property
    def images_dir(self) -> Path:
        return Path(self.cfg.dir_dir) / "images"

    @property
    def vm_dir(self) -> Path:
        return Path(self.cfg.vault_dir) / "directory"

    @property
    def dev(self):
        if self._dev is None:
            from .dev import Dev
            self._dev = Dev(self.c)
        return self._dev

    def vault_up(self) -> bool:
        """False while VMOS is locked. The directory carries on either way; only what needs the vault (changing the firewall, the audit log, the update helper's request) waits."""
        return bool(self.c.vault.unlocked) and self.c.index is not None

    # ---- the runner (the machine's owner) ------------------------------------------------------------------------------------------------
    def run(self, cmd: str, args: dict | None = None, timeout=None) -> dict:
        """One request to the runner; its refusals come back as DirError with words a person can act on. Nothing in the preview ever reaches a runner."""
        if self.preview:
            return {}
        try:
            return self.rn.call(cmd, args, timeout=timeout)
        except RunnerError as e:
            if e.code == "down":
                raise DirError("The directory service (vmos-directory) is not running. On the server:  sudo systemctl start vmos-directory   (or run the installer again: cd ~/VMOS && sudo ./deploy/install.sh --lan)") from None
            raise DirError(str(e)) from None

    def runner_state(self) -> dict:
        """What the runner says about the machine. {"alive": False, "down": True} when the runner cannot be reached."""
        try:
            st = {**self.rn.call("vm.status"), "down": False} if not self.preview else {"down": False}
        except RunnerError:
            st = {"down": True}
        self.vmst = {"alive": False, "since": 0.0, "exit": None, "key": False, "op": {}, **st, "at": self.now()}
        return self.vmst

    def alive(self) -> bool:
        return bool(self.runner_state().get("alive"))

    # ---- the key and the directory's own records (see dirstate.py) ----------------------------------------------------------------------------
    @property
    def sealed(self) -> bool:
        """There is a directory, but this program does not hold its key yet (VMOS restarted and has not been unlocked, and the runner does not have it either)."""
        return self.key is None and S.has_state(self.vm_dir)

    def _wrap_key(self):
        return self.c.vault.subkey("dir:keywrap", 32)

    def _new_key(self):
        """Makes the directory's own key when a directory is created: wrapped with the vault's key for after a restart of the whole server, and given to the runner now."""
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
        if self._safe_status().get("key"):
            return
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
        """VMOS (re)started while the directory was already running: the runner still holds the key, so ask it for it and carry on, locked or not."""
        if self.key is not None or self.preview or not S.has_state(self.vm_dir):
            return
        try:
            k = self.rn.call("key.get")
            self.key, self.admin_pub = base64.b64decode(k["key"]), str(k.get("admin_pub") or "")
        except (RunnerError, ValueError, KeyError):
            return
        self._load_doc()

    def unlocked(self):
        """VMOS has just been unlocked. A directory whose key this program does not hold yet (the whole server restarted) gets its key from the vault now and hands it to the
        runner; then whatever was logged while VMOS was locked goes into the audit log."""
        with self.mu:
            if self.key is None and not self.preview and S.has_key(self.vm_dir):
                try:
                    self.key = S.unwrap_key(self.vm_dir, self._wrap_key())
                    self.admin_pub = str(self.c.vault.admin_pub or "")
                    self._load_doc()
                except S.StateError as e:
                    self.sealed_error = str(e)
            if self.sealed_error:
                self._set_alerts("key", [D.alert("key", "critical", "The directory's key cannot be opened", self.sealed_error, "The directory data cannot be read. Restore the vault's files from a backup, or switch the directory off and make a new one.")])
                return
            self._set_alerts("key", [])
            try:
                self._give_key()
            except DirError:
                pass                                                   # the runner is not up yet; the watch tries again
            self._flush_audit()

    def on_lock(self):
        """VMOS is locking. The directory server is NOT stopped and its key stays where it is: only what belonged to the vault is let go."""
        self._flush_audit()

    # ---- the settings ---------------------------------------------------------------------------------------------------------------
    def conf(self) -> dict:
        d = (self.doc or {}).get("conf")
        out = {**DEFAULTS, **(d if isinstance(d, dict) else {})}
        out["policy"] = D.clean_policy(out.get("policy"))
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

    def wipe(self):
        """The directory is deleted: its key, its records and the key held by the runner."""
        with self.mu:
            try:
                self.run("key.drop")
            except DirError:
                pass
            S.erase(self.vm_dir)
            self.key = self.admin_pub = self.doc = None
            self.sealed_error = ""

    def audit(self, event, **detail):
        d = {k: v for k, v in detail.items() if isinstance(v, (str, int, float, bool)) or v is None}
        try:
            if self.vault_up():
                self._flush_audit()
                self.c.audit.log("directory." + event, **d)
            else:                                                   # VMOS is locked: kept (encrypted, with the directory's records) and written into the audit log at the next unlock
                with self.mu:
                    q = list(self._doc_get("aq", []))
                    q.append({"e": str(event)[:60], "d": d, "t": int(self.now())})
                    self._doc_set("aq", q[-S.MAX_QUEUE:])
        except Exception:  # noqa: BLE001 - the audit log must never be the reason a directory action fails
            pass

    def _flush_audit(self):
        with self.mu:
            q = self._doc_get("aq", [])
            if not q or not self.vault_up():
                return
            self._doc_set("aq", None)
        for e in q:
            try:
                self.c.audit.log("directory." + str(e.get("e", "event")), queued_at=int(e.get("t", 0)), **{k: v for k, v in (e.get("d") or {}).items() if k != "queued_at"})
            except Exception:  # noqa: BLE001
                pass

    # ---- is it OK to start? -----------------------------------------------------------------------------------------------------------
    def preflight(self) -> dict:
        """Everything that decides whether creating a directory can work, in words. level: ok | info | warn | block."""
        cfg, out = self.cfg, []

        def add(cid, level, title, detail="", fix=""):
            out.append({"id": cid, "level": level, "title": title, "detail": detail, "fix": fix})
        if self.preview:
            add("preview", "info", "This is the preview", "You can go through every step here. Nothing is created in the preview; the real thing is made after you publish.")
        elif cfg.net_mode != "tap":
            add("network", "block", "Networking is switched off on this server", "The directory server needs the private machine network.", "Turn networking on (VMOS_NET=tap) and restart Yado One.")
        else:
            add("network", "ok", "The private machine network is on")
        if not self.preview:
            if cfg.dir_runner != "service":
                add("service", "info", "The directory server runs inside Yado One", "This is a test set-up: the directory stops whenever Yado One restarts.")
            else:
                try:
                    st = self.rn.call("vm.status")
                except RunnerError:
                    add("service", "block", "The directory service is not running", "The directory server runs in its own always-on service, so that locking or updating Yado One never stops it.",
                        "Run on the server:  cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan")
                else:
                    if st.get("proto") != PROTO:
                        add("service", "warn", "The directory service is an older version", "It works with what it has. Restart it at a quiet time to get the newest:  sudo systemctl restart vmos-directory", "")
                    else:
                        add("service", "ok", "The always-on directory service is running")
        if shutil.which(cfg.qemu_bin):
            add("qemu", "ok", "QEMU is installed")
        else:
            add("qemu", "block" if not self.preview else "info", "QEMU is not installed", "", "Run the installer again:  sudo ./deploy/install.sh --lan")
        if os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK):
            add("kvm", "ok", "Hardware acceleration (KVM) is available")
        elif os.path.exists("/dev/kvm"):
            from .runtime import kvm_problem
            pr = kvm_problem() or {}
            add("kvm", "warn", "Hardware acceleration (KVM) is there but this service cannot use it", "The directory server still works, but it starts slowly and creating the domain takes several minutes instead of one. " + pr.get("detail", ""),
                (pr.get("fix", "") + "  " + pr.get("cmd", "")).strip())
        else:
            add("kvm", "warn", "No hardware acceleration (KVM)", "The directory server still works, but it starts slowly and creating the domain takes several minutes instead of one.",
                "On Hyper-V, turn on nested virtualization for this virtual machine. On a physical server, enable VT-x / AMD-V in the BIOS.")
        need = int(self.conf().get("mem") or cfg.dir_mem) + 768
        have = _meminfo_mb()
        if have and have < need:
            add("ram", "block" if have < need - 512 else "warn", "Not much free memory", f"The directory server needs {cfg.dir_mem} MB and this server has {have} MB free right now.",
                "Switch off a machine you are not using, or give this server more memory.")
        else:
            add("ram", "ok", f"Enough free memory ({have} MB)" if have else "Memory looks fine")
        gb = _free_gb(cfg.vault_dir)
        if gb < 4:
            add("disk", "block", "Not enough free disk space", f"The directory's disk can grow to {cfg.dir_disk_gb} GB and {gb:.1f} GB is free.", "Free some space or remove machines you no longer need.")
        else:
            add("disk", "ok", f"Enough free disk space ({gb:.0f} GB)")
        img = self.current_image()
        if img:
            add("image", "ok", "The directory server's system is ready", f"Built {img.get('built', '')[:10]}, Samba {img.get('samba', '')}.")
        else:
            helper = self.dev.helper_ready()
            work = _free_gb("/var/tmp")
            if self.preview:
                add("image", "info", "The directory server's system will be built once", "After you publish, the first build takes about 10 to 25 minutes and needs the Internet. You can leave the page; it carries on by itself.")
            elif not helper:
                add("image", "block", "The update helper is not installed", "It builds the directory server's system the first time. It is part of the standard install.",
                    "Run on the server:  cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan")
            elif work < 5:
                add("image", "block", "Not enough space to build the directory server's system", f"The build needs about 5 GB free in /var/tmp and {work:.1f} GB is free.", "Free some space and try again.")
            else:
                add("image", "info", "The directory server's system will be built once", "This takes about 10 to 25 minutes and needs the Internet. You can leave this page open or come back later; it carries on by itself.")
        if not self.preview and not img:
            net = self._internet()
            if not net["ok"]:
                m = net["mirror"]
                add("internet", "block", "The server cannot reach the Ubuntu software archive", (net["why"] or "Nothing answered.") + f" The first build downloads the directory server's programs from {m}.",
                    "To see what the server sees, run on it:  curl -sSI " + (f"-x {net['proxy']} " if net["proxy"] else "") + f"{m}/dists/noble/InRelease | head -5   Then fix the Internet connection, DNS, proxy or firewall, and press Check again.")
        return {"checks": out, "ok": not any(c["level"] == "block" for c in out), "preview": self.preview}

    def _internet(self) -> dict:
        """Whether the Ubuntu archive can be reached (the mirror this server's own apt uses, else archive.ubuntu.com, through apt's proxy if it has one), and if not, why in plain words.
        Remembered for a minute when it works and a few seconds when it does not, so that a page that asks again and again does not make a download each time."""
        with self._net_mu:
            t, r = self._net
            if r is not None and self.now() - t < (60 if r["ok"] else 5):
                return r
            try:
                r = aptnet.reach()
            except Exception as e:  # noqa: BLE001 (a check must never break the page)
                r = {"ok": False, "mirror": aptnet.DEFAULT, "proxy": "", "why": f"The check could not run ({type(e).__name__}).", "tried": []}
            self._net = (self.now(), r)
            return r

    # ---- the system disc -----------------------------------------------------------------------------------------------------------------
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
                st = p.stat()
                man = self._manifest(n)
                out.append({"name": n, "bytes": st.st_size, "built": str(man.get("built") or ""), "suite": str(man.get("suite") or ""), "samba": str(man.get("samba") or ""),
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
            raise DirError("The directory server's system disc is missing. Open the Directory page and press “Build a new system disc”.")
        got = D.build_hash(p)
        sibling = ""
        try:
            sibling = (self.images_dir / (name + ".sha256")).read_text().split()[0].lower()
        except (OSError, IndexError):
            pass
        if (expect and got != expect) or (sibling and got != sibling):
            self._set_alerts("image", [D.alert("image", "critical", "The directory server's system disc was changed",
                                               "Its fingerprint no longer matches the one recorded when it was built. Something other than Yado One wrote to it.",
                                               "Yado One will not start it. Build a new system disc from the Directory page, and look into who can write to the server's folders.")])
            raise DirError("The directory server's system disc does not match its fingerprint, so Yado One will not start it. Build a new system disc from the Directory page.")
        self._set_alerts("image", [])
        return got

    # ---- the build (the root helper does it; we only ask and watch) ---------------------------------------------------------------------------
    def build_status(self) -> dict:
        try:
            st = json.loads((Path(self.cfg.devops_dir) / "dirbuild" / "status.json").read_text())
        except (OSError, ValueError):
            st = {}
        if not isinstance(st, dict):
            st = {}
        out = {"state": str(st.get("state") or "idle")[:12], "step": str(st.get("step") or "")[:120], "message": str(st.get("message") or "")[:400],
               "started": st.get("started"), "updated": st.get("updated"), "iso": str(st.get("iso") or "")[:200], "tail": str(st.get("tail") or "")[-1200:]}
        if out["state"] == "running" and self.now() - float(out["updated"] or 0) > BUILD_STALE_S:
            out.update(state="failed", message="The build stopped answering. Look at:  journalctl -u vmos-dirbuild  and  /var/lib/vmos-devops/dirbuild/build.log")
        return out

    def start_build(self) -> bool:
        """Asks the root helper to build a new system disc (about 10 to 25 minutes, in the background). False: one is already being built."""
        if self.build_status()["state"] == "running":
            return False
        from .dev import DevError
        try:
            self.dev._request("dir-build")
        except DevError as e:
            raise DirError(str(e)) from None
        self.last["build"] = self.now()
        return True

    # ---- alerts ---------------------------------------------------------------------------------------------------------------------------
    def _set_alerts(self, source: str, items: list[dict]):
        with self.mu:
            if items:
                self.alerts[source] = [dict(a, source=source) for a in items if a]
            else:
                self.alerts.pop(source, None)

    def _acks(self) -> dict:
        """{alert id: severity it had when the administrator read it}, for the alerts read in the last ACK_DAYS days."""
        d = self._doc_get("ack", {})
        if not isinstance(d, dict):
            return {}
        cut = self.now() - ACK_DAYS * 86400
        out = {}
        for k, v in d.items():
            when, lvl = (v if isinstance(v, list) and len(v) == 2 else (v, "critical"))        # an older record (a time only) counts as read at the highest level
            if isinstance(when, (int, float)) and not isinstance(when, bool) and when > cut:
                out[k] = (when, str(lvl))
        return out

    def _old_helper(self) -> dict | None:
        """The directory server runs a system disc from before it could check a password for the portal: say so, with the way out. Only a server that answered and said which version it is."""
        hl = self.guest.get("hello") or {}
        v = hl.get("agent")
        if hl.get("phase") != "running" or isinstance(v, bool) or not isinstance(v, int) or v >= D.AGENT_VERIFY:
            return None
        return dict(D.alert("agent-old", "warn", "Domain users cannot sign in to the portal yet",
                            "The directory server is running a system disc from before Yado One could check a person's password for the portal. Everything else works.",
                            "Press “Build a newer system disc” (10 to 25 minutes, nothing is interrupted), then “Switch to the newer system”."), source="agent")

    def all_alerts(self) -> list[dict]:
        acks = self._acks()
        with self.mu:
            flat = [a for lst in self.alerts.values() for a in lst]
        old = self._old_helper()
        if old:
            flat.append(old)
        # read means read at this severity: an alert that gets worse after it was read asks for attention again
        out = [{**a, "ack": a["id"] in acks and D.SEVERITY.get(a["level"], 0) <= D.SEVERITY.get(acks[a["id"]][1], 0)} for a in flat]
        out.sort(key=lambda a: (a["ack"], -D.SEVERITY.get(a["level"], 0), a["title"]))
        return out

    def ack(self, aid: str):
        aid = str(aid or "")[:120]
        cur = next((a for a in self.all_alerts() if a["id"] == aid), None)
        if cur is None:
            raise DirError("That alert is no longer there.")
        acks = {k: [w, lv] for k, (w, lv) in self._acks().items()}
        acks[aid] = [self.now(), cur["level"]]
        self._doc_set("ack", acks)
        self.audit("alert.read", alert=aid)

    def level(self) -> str:
        return _worst([a for a in self.all_alerts() if not a["ack"]])

    # ---- the network: its own zone, who may reach it, and where the domain's names are answered ------------------------------------------
    def zones(self) -> list[dict]:
        pol = self.fw.policy()
        return [{"id": z["id"], "name": z["name"], "subnet": z["subnet"], "gateway": M.zone_gateway(z)} for z in M.bridge_zones(pol) if z["id"] != DIR_ZONE]

    def _taken_subnets(self, pol) -> list[str]:
        out = [z["subnet"] for z in M.bridge_zones(pol)]
        for extra in (self.cfg.vm_subnet, (pol.get("vpn") or {}).get("subnet")):
            if extra:
                out.append(str(extra))
        return out

    def plan_network(self, conf: dict) -> tuple[dict, str, list[dict]]:
        """(the zone the directory server sits in, its fixed address, the zones that may use it). Nothing is changed."""
        pol = self.fw.policy()
        if conf["zone_new"]:
            zone = M.by_id(pol["zones"], DIR_ZONE) or {"id": DIR_ZONE, "name": "Directory", "kind": "bridge", "subnet": D.pick_subnet(self._taken_subnets(pol)), "dhcp": True, "intra": "allow", "lock": True,
                                                       "host": {"dhcp": True, "dns": False, "ping": True},
                                                       "note": "The directory server (Active Directory) lives here, alone. Only the computers you chose can reach it, and it cannot reach the Internet."}
            used: set = set()
        else:
            zone = M.by_id(pol["zones"], conf["zone"])
            if not zone or zone.get("kind") != "bridge":
                raise DirError("The zone you chose for the directory server does not exist.")
            used = {a["ip"] for vid, a in self.fw._assignments().items() if vid != DIR_VID and a.get("zone") == zone["id"]}
        ip = C.free_ip(zone, used)
        if not ip:
            raise DirError("That zone has no free address left. Choose another zone, or a bigger network for it.")
        clients = []
        for zid in conf["clients"]:
            z = M.by_id(pol["zones"], zid)
            if z and z.get("kind") == "bridge" and z["id"] != zone["id"]:
                clients.append(z)
        return zone, ip, clients

    def apply_network(self, conf: dict, admin_pw: str) -> str:
        """Makes the zone (if it is new), the rules that let the chosen zones reach the directory server, and the name forwarding, as ONE change of the firewall: it either all works or nothing changes."""
        zone, ip, clients = self.plan_network(conf)
        domain, zid = conf["domain"], zone["id"]

        def fn(p):
            if not M.by_id(p["zones"], zid):
                p["zones"].append(zone)
            p["rules"] = [r for r in p["rules"] if not str(r.get("id", "")).startswith(RULE_PREFIX)]
            for z in clients:
                p["rules"].append({"id": RULE_PREFIX + z["id"], "name": f"{z['name']} may sign in to the directory", "enabled": not conf["paused"], "src_zone": z["id"], "dst_zone": zid, "src": "any",
                                   "dst": f"machine:{DIR_VID}", "service": "ad", "action": "allow", "log": False, "schedule": "",
                                   "comment": "Made by the Directory page. Change who may use the directory there.", "origin": "system", "pin": False})
            p["names_forward"] = [f for f in p.get("names_forward", []) if f.get("id") != FORWARD_ID] + [
                {"id": FORWARD_ID, "domain": domain, "server": ip, "note": "The directory server answers for this domain. Made by the Directory page."}]
        fw = self.fw
        with fw.mu:
            fw.ix.kv_set(f"net:{DIR_VID}", json.dumps({"zone": zid, "ip": ip, "mac": C.mac_for(DIR_VID), "pin": True, "fixed": True}))
            try:
                fw.change(fn, admin_pw, "directory.on", zone=zid)
            except Exception:
                fw.ix.kv_del(f"net:{DIR_VID}")
                raise
        return ip

    def remove_network(self, conf: dict, admin_pw: str):
        zid = conf["zone"]

        def fn(p):
            p["rules"] = [r for r in p["rules"] if not str(r.get("id", "")).startswith(RULE_PREFIX)]
            p["names_forward"] = [f for f in p.get("names_forward", []) if f.get("id") != FORWARD_ID]
            if conf["zone_new"] and M.by_id(p["zones"], zid) and len(p["zones"]) > 1:
                p["rules"] = [r for r in p["rules"] if not (r.get("origin") == "system" and zid in (r.get("src_zone"), r.get("dst_zone")))]
                p["nat"] = [n for n in p.get("nat", []) if not (n.get("origin") == "system" and n.get("src_zone") == zid)]
                p["zones"] = [z for z in p["zones"] if z["id"] != zid]
        self.fw.change(fn, admin_pw, "directory.off", zone=zid)

    def set_access(self, paused: bool, admin_pw: str):
        def fn(p):
            for r in p["rules"]:
                if str(r.get("id", "")).startswith(RULE_PREFIX):
                    r["enabled"] = not paused
        self.fw.change(fn, admin_pw, "directory.pause" if paused else "directory.resume")

    # ---- the machine: start, talk, stop ------------------------------------------------------------------------------
    def _port_exists(self, ifname: str) -> bool:
        return os.path.exists(f"/sys/class/net/{ifname}")

    def _netdev(self) -> dict:
        """The machine's network port. While VMOS is unlocked the firewall makes it (and it is remembered); while VMOS is locked the port that is still there from the last start is used."""
        if self.vault_up() and self.fw is not None:
            net, note = self.fw.attach(DIR_VID)
            if not net:
                raise DirError("The directory server could not be connected to its network. " + (note or "")[:200])
            self._doc_set("net", {"ifname": str(net.get("ifname") or ""), "mac": str(net["mac"])})
            return net
        net = self._doc_get("net") or {}
        if not net.get("mac") or (net.get("ifname") and not self._port_exists(net["ifname"])):
            raise DirError("The directory server's network port is not there and Yado One is locked, so it cannot be made now. The directory starts by itself as soon as Yado One is unlocked.")
        return net

    def boot(self):
        """Starts the directory server and waits until it answers. Raises DirError with something a person can act on."""
        with self.mu:
            if self.alive():
                return
            conf = self.conf()
            img = self.current_image() or self.newest_image()                 # an old disc that was cleared away: the newest one takes its place
            if not img:
                raise DirError("The directory server's system disc is missing. Open the Directory page and press “Build a new system disc”.")
            sha = self.verify_image(img["name"], conf["image_sha"] if img["name"] == conf["image"] else "")
            if conf["image"] != img["name"] or conf["image_sha"] != sha:
                conf = self.update_conf(image=img["name"], image_sha=sha)
            self._give_key()
            net = self._netdev()
            self.run("vm.start", {"mem": conf["mem"], "cpus": conf["cpus"], "iso": img["name"], "ifname": net.get("ifname") or "", "mac": net["mac"]})
            self.since = self.now()
            self.chan = self.mkchan(self.p("ctl"))
        try:
            self._wait_guest()
        except Exception:
            self.stop_vm(graceful=False)
            raise

    def _adopt_channel(self):
        """The machine is running but this program has no channel to it (VMOS was restarted while it ran): connect again."""
        with self.mu:
            if self.chan is None:
                self.chan = self.mkchan(self.p("ctl"))
                self.since = float(self.vmst.get("since") or self.now())
        if not self.chan.connect(3):
            raise DirError("The directory server is running but did not take the connection yet.")

    def _wait_guest(self):
        end = self.now() + BOOT_WAIT_S
        connected = False
        while self.now() < end:
            if self._stop.is_set():
                raise DirError("Yado One is shutting down.")
            if not self.alive():
                raise DirError("The directory server stopped while starting. " + (_tail(self.p("err"), 300) or _tail(self.p("serial"), 300)).strip()[-300:])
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
        raise DirError("The directory server started but did not answer in time. " + _tail(self.p("serial"), 300).strip()[-300:])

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
        """One request to the guest. Raises DirError with words for a person."""
        chan = self.chan
        if chan is None or not self.alive():
            raise DirError("The directory server is not running right now.")
        fast = cmd in ("hello", "time.set")
        if not fast and not self.gmu.acquire(timeout=wait):
            raise DirError("The directory server is busy with a check or an update. Try again in a minute.")
        try:
            return chan.request(cmd, args or {}, timeout=timeout, on_event=on_event)
        except ChanError as e:
            msg = str(e)
            if e.code == "down":
                msg = "The directory server is not answering."
            elif e.code == "timeout":
                msg = "The directory server took too long to answer."
            elif e.code == "busy":
                msg = "The directory server is busy with another job. Try again in a minute."
            raise DirError(msg) from None
        finally:
            if not fast:
                self.gmu.release()

    # ---- jobs: create, resume, update, restore ---------------------------------------------------------------------------------------------
    CREATE_STEPS = [("network", "Setting up its private network"), ("image", "Getting the directory server's system ready"), ("disk", "Creating its encrypted disk"),
                    ("start", "Starting the directory server"), ("domain", "Creating your domain"), ("test", "Testing security and sign-in"), ("ready", "Finishing up")]
    RESUME_STEPS = [("network", "Setting up its private network"), ("start", "Starting the directory server"), ("test", "Testing security and sign-in"), ("ready", "Finishing up")]
    UPDATE_STEPS = [("snapshot", "Saving a restore point of the directory's data"), ("stop", "Stopping the old system"), ("swap", "Switching to the new system"),
                    ("start", "Starting the new system"), ("test", "Testing security and sign-in"), ("ready", "Finishing up")]
    RESTORE_STEPS = [("stop", "Stopping the directory server"), ("restore", "Putting the data back"), ("start", "Starting the directory server"), ("test", "Testing security and sign-in"), ("ready", "Finishing up")]

    def busy(self) -> bool:
        return bool(self.job and self.job["state"] == "running")

    def clean_form(self, form: dict) -> dict:
        form = form or {}
        names = D.check_names(form.get("domain"), form.get("netbios"), form.get("host"))
        pol = self.fw.policy()
        zones = [z["id"] for z in M.bridge_zones(pol) if z["id"] != DIR_ZONE]
        zone_new = str(form.get("zone_mode") or "new") != "existing"
        zone = DIR_ZONE if zone_new else str(form.get("zone") or "")
        if not zone_new and zone not in zones:
            raise DirError("Choose which of your zones the directory server should sit in.")
        clients = []
        for z in form.get("clients") or []:
            if isinstance(z, str) and z in zones and z != zone and z not in clients:
                clients.append(z)
        if zone_new and not clients:
            raise DirError("Choose at least one zone whose computers will sign in to the directory.")
        try:
            mem, cpus = int(form.get("mem") or self.cfg.dir_mem), int(form.get("cpus") or 2)
            hours = int(form.get("checks_hours") or 6)
        except (TypeError, ValueError):
            raise DirError("Memory, processors and the check interval must be numbers.") from None
        if not 1024 <= mem <= 8192 or not 1 <= cpus <= 4 or not 1 <= hours <= 24:
            raise DirError("Memory is 1024 to 8192 MB, processors 1 to 4, and the security check runs every 1 to 24 hours.")
        window = str(form.get("window") or "03:30")
        if not WINDOW_RE.match(window):
            raise DirError("The update time is a clock time such as 03:30.")
        return {**DEFAULTS, "domain": names["domain"], "netbios": names["netbios"], "host": names["host"], "kind": names["kind"], "zone": zone, "zone_new": zone_new, "clients": clients,
                "mem": mem, "cpus": cpus, "legacy": bool(form.get("legacy", False)), "policy": D.clean_policy(form.get("policy")), "auto_update": bool(form.get("auto_update", True)),
                "window": window, "checks_hours": hours}

    def create(self, form: dict, admin_pw: str, dc_pw: str) -> dict:
        """Creates the directory: checks, the network (done here, while the administrator's password is at hand) and then a background job for the rest."""
        with self.mu:
            if self.sealed:
                raise DirError("A directory already exists, but Yado One cannot open its records right now" + (f" ({self.sealed_error})" if self.sealed_error else "") + ". Nothing was changed.")
            if self.conf()["enabled"] or self.conf()["kept"] or self.busy():
                raise DirError("A directory already exists. Switch it off first if you want to make a different one.")
            conf = self.clean_form(form)
            problems = D.password_problems(dc_pw, conf["policy"], "administrator")
            if problems:
                raise DirError("The Administrator password: " + " ".join(problems))
            pf = self.preflight()
            if not pf["ok"]:
                bad = next(c for c in pf["checks"] if c["level"] == "block")
                raise DirError(f"{bad['title']}. {bad['detail']} {bad['fix']}".strip())
            self.c.admin(admin_pw, "directory.create", domain=conf["domain"])
            conf.update(enabled=True, created=int(self.now()), demo=self.preview)
            self._new_key()                                          # the directory's own key: it is what keeps the directory running through locks and restarts of VMOS
            self.save(conf)
            try:
                if self.preview:
                    conf["ip"] = "10.247.0.2"
                else:
                    conf["ip"] = self.apply_network(conf, admin_pw)
                self.save(conf)
            except Exception:
                self.wipe()
                shutil.rmtree(self.vm_dir, ignore_errors=True)
                raise
            self.audit("create", domain=conf["domain"], zone=conf["zone"], clients=",".join(conf["clients"]), legacy=conf["legacy"])
            self._start_job("create", dc_pw=dc_pw)
        return self.status()

    def retry(self, dc_pw: str, admin_pw: str = "") -> dict:
        with self.mu:
            c = self.conf()
            if not c["enabled"] or c["ready"] or self.busy():
                raise DirError("There is nothing to try again.")
            if self.preview or c["demo"]:
                raise DirError("This is only a preview.")
            self.c.admin(admin_pw, "directory.retry")
            problems = D.password_problems(dc_pw, c["policy"], "administrator")
            if problems:
                raise DirError("The Administrator password: " + " ".join(problems))
            self._start_job("create", dc_pw=dc_pw)
        return self.status()

    def _start_job(self, kind: str, dc_pw: str | None = None, target: str = ""):
        steps = {"create": self.CREATE_STEPS, "resume": self.RESUME_STEPS, "update": self.UPDATE_STEPS, "restore": self.RESTORE_STEPS}[kind]
        job = {"id": secrets.token_hex(4), "kind": kind, "state": "running", "error": "", "step": "", "detail": "", "tail": "", "started": self.now(), "finished": 0, "target": target,
               "steps": [{"id": i, "title": t, "state": "todo"} for i, t in steps]}
        if kind in ("create", "resume"):
            job["steps"][0]["state"] = "done"                      # the network was set up in the request itself
        self.job = job
        self._set_alerts("job", [])
        threading.Thread(target=self._run_job, args=(job, dc_pw), daemon=True, name="dir-job").start()

    def _mark(self, job, sid, state, detail=""):
        for s in job["steps"]:
            if s["id"] == sid:
                s["state"] = state
        job["step"] = sid if state == "doing" else job["step"]
        if detail != "":
            job["detail"] = detail

    def _run_job(self, job, dc_pw):
        kind = job["kind"]
        fns = {"image": self._s_image, "disk": self._s_disk, "start": self._s_start, "domain": self._s_domain, "test": self._s_test, "ready": self._s_ready, "snapshot": self._s_snapshot,
               "stop": self._s_stop, "swap": self._s_swap, "restore": self._s_restore}
        try:
            for st in job["steps"]:
                if st["state"] == "done":
                    continue
                self._mark(job, st["id"], "doing", "")
                if self._stop.is_set():
                    raise DirError("Yado One is locking, so this stopped. It carries on when Yado One is unlocked: press Try again.")
                if self.preview or self.conf()["demo"]:
                    self.sleep(0.7)
                else:
                    fns[st["id"]](job, dc_pw)
                self._mark(job, st["id"], "done", "")
            job["state"] = "done"
        except DirError as e:
            job["error"] = str(e)
            self._mark(job, job["step"], "failed")
            self.audit("job.failed", kind=kind, step=job["step"], error=str(e)[:200])
            if kind == "update":                                             # still "running" while the old system is put back: nothing else may start, VMOS may not lock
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
            dc_pw = None
            job["finished"] = self.now()
            if job["state"] == "done" and (self.preview or self.conf()["demo"]):
                self.update_conf(ready=True)
                self.guest["at"] = self.now()

    def _job_alert(self, kind, error):
        what = {"resume": "Starting the directory again did not finish", "restore": "Putting the data back did not finish", "update": "The update did not finish"}.get(kind, "A directory job did not finish")
        self._set_alerts("job", [D.alert("job-failed", "high", what, error[:400], "The watch tries to start the directory again by itself. Look at the self-test and the restore points on this page.")])

    def _s_image(self, job, _):
        c = self.conf()
        img = self.current_image()
        if img:
            if not c["image"]:
                self.update_conf(image=img["name"])
            return
        t0 = self.now()
        if self.build_status()["state"] != "running":
            self.start_build()
        self._wait_build(job, t0)
        img = self.newest_image()
        if not img:
            raise DirError("The build finished but no system disc was found. Look at /var/lib/vmos-devops/dirbuild/build.log")
        self.update_conf(image=img["name"], image_sha="")

    def _wait_build(self, job, t0, limit=3600):
        end = self.now() + limit
        seen = False
        while self.now() < end:
            if self._stop.is_set():
                raise DirError("Yado One is locking. The build carries on by itself; press Try again after unlocking.")
            st = self.build_status()
            if st["state"] == "running" or (st["started"] or 0) >= t0 - 2:
                seen = True
            if seen and st["state"] == "done":
                return
            if seen and st["state"] == "failed":
                raise DirError("Building the directory server's system failed: " + (st["message"] or "see /var/lib/vmos-devops/dirbuild/build.log"))
            if not seen and self.now() - t0 > 120:
                raise DirError("The update helper did not start the build. Look at:  systemctl status vmos-devops")
            job["detail"] = st["step"] or "Waiting for the build to start"
            job["tail"] = st["tail"]
            self.sleep(4)
        raise DirError("The build is taking far too long. Look at /var/lib/vmos-devops/dirbuild/build.log")

    def _s_disk(self, job, _):
        self._give_key()
        self.run("store.create", {"size_gb": int(self.cfg.dir_disk_gb)})

    def _s_start(self, job, _):
        self.boot()
        self._wait_domain(job)

    def _wait_domain(self, job=None, limit=900):
        """The machine answers a minute or two before Samba is up. The steps after this one (tests, users) need the domain, so a job waits for it; a brand new machine has no domain yet ("empty")."""
        end = self.now() + limit
        while self.now() < end:
            if self._stop.is_set():
                raise DirError("Yado One is locking, so this stopped. It carries on when Yado One is unlocked.")
            if not self.alive():
                raise DirError("The directory server stopped while starting. " + (_tail(self.p("err"), 300) or _tail(self.p("serial"), 300)).strip()[-300:])
            try:
                h = self.chan.request("hello", {}, timeout=6)
            except ChanError:
                self.sleep(2)
                continue
            self.guest["hello"], self.guest["at"] = h, self.now()
            ph = h.get("phase")
            if ph in ("running", "empty"):
                return
            if ph == "error":
                raise DirError("The domain did not start: " + str(h.get("detail") or "no details") + " Open the self-test on this page, or press Try again.")
            if job is not None:
                job["detail"] = str(h.get("detail") or "Starting the domain.")[:160]
            self.sleep(3)
        raise DirError("The domain took too long to start. Press Try again; if it keeps happening, restore the data from a restore point.")

    def _s_domain(self, job, dc_pw):
        c = self.conf()
        st = self.call("status")
        if st.get("provisioned") and st.get("phase") == "running" and st.get("realm") == c["domain"]:
            return                                              # a retry after the domain was already made
        if not dc_pw:
            raise DirError("The Administrator password is needed to create the domain. Press Try again and type it.")

        def ev(step, msg):
            job["detail"] = str(msg)[:160]
        self.call("provision", {"realm": c["domain"], "domain": c["netbios"], "host": c["host"], "admin_password": dc_pw, "legacy": c["legacy"], "policy": c["policy"]}, timeout=1800, wait=60, on_event=ev)

    def _s_test(self, job, _):
        res = self.run_selftest()
        bad = [x for x in res["checks"] if not x["ok"] and x["level"] == "critical"]
        if bad:
            raise DirError("The security test failed: " + "; ".join(f"{x['title']}" + (f" ({x['detail']})" if x["detail"] else "") for x in bad[:3]) + ". Your data is kept; press Try again, or Start over.")

    def _s_ready(self, job, _):
        c = self.conf()
        self.guest["hello"], self.guest["at"] = self.call("hello"), self.now()               # the domain exists now: the page should say so, not wait for the next check-in
        integ = self.call("integrity", timeout=120)
        self.guest["integrity"] = integ
        self._doc_set("base", integ.get("groups") or {})
        self._set_alerts("integrity", D.judge_integrity(integ))
        if job["kind"] == "create":
            self.update_conf(ready=True, ip=self.guest["hello"].get("ip") or c["ip"])
            self.audit("ready", domain=c["domain"])
        elif job["kind"] == "update":
            self.mon.updates = {**self.mon.updates, "urgent": []}           # what was urgent is now installed: look again straight away instead of building the same thing twice
            self.last["checks"] = 0.0
        self.refresh_guest(force=True)

    def _s_snapshot(self, job, _):
        snap = self.run("store.snapshot", {"kind": "pre-patch", "overflow": True})
        if not snap.get("id"):
            raise DirError("The restore point could not be made, so the update was not started.")
        self.update["snapshot"] = snap["id"]
        job["snap"] = snap["id"]

    def _s_stop(self, job, _):
        self.stop_vm(graceful=True)

    def _s_swap(self, job, _):
        c = self.conf()
        name = job["target"]
        job["old"] = c["image"]
        sha = self.verify_image(name, "")
        self.update_conf(image=name, image_sha=sha, prev_image=c["image"])

    def _s_restore(self, job, _):
        self.run("store.restore", {"id": job["target"]})
        self._wait_op(job)

    def _wait_op(self, job, limit=3600):
        """The runner puts the data back in the background; this follows it."""
        end = self.now() + limit
        while self.now() < end:
            op = self.runner_state().get("op") or {}
            if op.get("name") != "restore":
                raise DirError("The directory service was restarted while the data was being put back. Press Try again.")
            if op.get("state") == "done":
                return
            if op.get("state") == "failed":
                raise DirError("Putting the data back failed: " + str(op.get("error") or "no details"))
            job["detail"] = str(op.get("detail") or job.get("detail") or "")
            self.sleep(1)
        raise DirError("Putting the data back is taking far too long.")

    def _rollback_update(self, job):
        """A new system that does not pass its tests is undone: the data goes back to the restore point made just before, and the old system starts again."""
        old, snap = job.get("old"), job.get("snap")
        job["detail"] = "Putting the old system and its data back"
        try:
            if not old:                                                   # it failed before anything was switched: nothing to undo, just make sure it is running
                if not self.alive():
                    self.boot()
                return
            self.stop_vm(graceful=True, timeout=30)
            if old:
                self.update_conf(image=old, image_sha="", prev_image="")
            if snap:
                self.run("store.restore", {"id": snap})
                self._wait_op(job)
            self.boot()
            job["error"] += " The old system and the data from before the update were put back, and the directory is running again."
            self._set_alerts("update", [D.alert("update-failed", "warn", "The last update did not pass its tests and was undone", job["error"][:400], "Look at the self-test on this page, then try again later.")])
        except Exception as e:  # noqa: BLE001
            job["error"] += f" Putting the old system back also failed ({str(e)[:120]}). Open the Directory page and press Start the directory server."
            self._set_alerts("update", [D.alert("update-failed", "critical", "An update failed and the directory is down", job["error"][:400], "Press Try again on the Directory page, or restore from a restore point.")])

    def run_selftest(self) -> dict:
        res = self.call("selftest", timeout=900, wait=120)
        checks = [{"id": str(x.get("id") or "")[:40], "title": str(x.get("title") or x.get("id") or "")[:120], "level": str(x.get("level") or "warn"), "ok": bool(x.get("ok")),
                   "detail": str(x.get("detail") or "")[:240], "fix": str(x.get("fix") or "")[:300]} for x in (res.get("checks") or [])[:60] if isinstance(x, dict)]
        out = {"at": int(self.now()), "ok": all(x["ok"] for x in checks) and bool(checks), "checks": checks}
        self.guest["selftest"] = out
        self._set_alerts("selftest", [D.alert(f"selftest:{x['id']}", "high" if x["level"] == "critical" else "warn", x["title"], x["detail"], x["fix"]) for x in checks if not x["ok"]])
        self.last["selftest"] = self.now()
        return out

    # ---- the watch: starts the machine, keeps its clock right, reads its health, looks for flaws ------------------------------------------------
    def start(self):
        """Called once when the program starts, locked or not. If the directory is already running (VMOS was restarted, or locked), this picks it up where it is; otherwise it
        brings the directory up by itself. Either way it keeps it up."""
        if self.thread and self.thread.is_alive():
            return
        self._stop.clear()
        self._try_adopt()
        self.thread = threading.Thread(target=self._loop, daemon=True, name="dir-watch")
        self.thread.start()

    def stop(self):
        """The program is ending (this is NOT what a lock does). A separate runner keeps the directory server going on its own. A runner that lives inside this program
        (tests, preview) powers the machine off cleanly first, so that the domain's database is written out."""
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
            self.guest = {"status": {}, "hello": {}, "selftest": None, "integrity": None, "computers": [], "events_at": "", "at": 0}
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
                self._set_alerts("runner", [D.alert("runner", "info", "The directory service has a newer version waiting", "The directory server keeps running with the version it started with.",
                                                    "Restart it at a quiet time (the domain is unavailable for a minute or two):  sudo systemctl restart vmos-directory")])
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
            except DirError:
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
        if due("events", 120):
            self._read_events()
        if due("integrity", 300):
            self._read_integrity()
        if due("selftest", 6 * 3600):
            self._bg(self.run_selftest)
            self.last["selftest"] = self.now()
        if due("snapshot", 3600):
            self._daily_snapshot()
        if due("checks", c["checks_hours"] * 3600):
            self._start_checks(c)
        self._maybe_update(c)

    def _bg(self, fn, *a):
        """A job of the watch: if the guest is busy with something else, it is skipped quietly and tried again at the next turn."""
        try:
            return fn(*a)
        except DirError as e:
            if "busy" not in str(e):
                self.guest["error"] = str(e)[:200]
        return None

    def _ensure_running(self, c):
        if self.starting or self._stop.is_set() or self.now() < self.next_try:
            return
        if self.key is None:
            return                                          # the whole server restarted and nobody has unlocked VMOS yet: the key arrives with the first unlock
        self.starting = True
        was_up = bool(self.since)
        try:
            self.boot()
            self.fails = 0
            n = self.now()
            self.last.update(ping=n, time=0.0, status=0.0, events=n - 100, integrity=n - 280, selftest=n, snapshot=n, checks=0.0)
            if was_up:
                self.restarts += 1
                self._set_alerts("vm", [D.alert("vm", "warn", "The directory server stopped by itself and was started again", f"It has restarted {self.restarts} time(s) since Yado One was unlocked.",
                                                "If this keeps happening, look at the self-test on this page and consider building a new system disc.")])
            else:
                self._set_alerts("vm", [])
        except DirError as e:
            self.fails += 1
            self.next_try = self.now() + min(600, 15 * 2 ** min(self.fails, 6))
            self._set_alerts("vm", [D.alert("vm-down", "high", "The directory server cannot start", str(e)[:400], "Yado One tries again by itself. If the message mentions the system disc, press “Build a new system disc”.")])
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
            if self.fails_ping >= 4:                                   # two minutes without an answer: it is stuck, not slow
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
        wait = 20 if force else 0.05
        try:
            st = self.call("status", wait=wait)
            self.guest["status"] = st
            self.guest["at"] = self.now()
            if st.get("provisioned"):
                self.guest["computers"] = self.call("computers.list", wait=wait).get("computers", [])
                try:
                    self.c.domacc.sync(self.guest["computers"])                    # a machine whose name is a joined computer's is that computer; one that left the domain is not bound any more
                except Exception:  # noqa: BLE001
                    pass
            self.guest.pop("error", None)
        except DirError as e:
            if "busy" not in str(e):
                self.guest["error"] = str(e)[:200]

    def _read_events(self):
        self.last["events"] = self.now()
        try:
            auth = self.call("logs", {"kind": "auth", "n": 300}, wait=0.05).get("events", [])
            chg = self.call("logs", {"kind": "change", "n": 300}, wait=0.05).get("events", [])
        except DirError:
            return
        since = self.guest.get("events_at") or ""
        new = self.mon.judge_events(auth, chg, since)
        top = max([str(e.get("t", "")) for e in auth + chg] or [since])
        store = self.guest.setdefault("event_alerts", {})
        for a in new:
            store[a["id"]] = {**a, "seen": self.now()}
        for k in [k for k, v in store.items() if self.now() - v["seen"] > 86400]:
            store.pop(k)
        self.guest["events_at"] = max(since, top)
        self.guest["recent_auth"] = auth[-30:]
        self._set_alerts("events", [{k: v for k, v in a.items() if k != "seen"} for a in store.values()])

    def _read_integrity(self):
        self.last["integrity"] = self.now()
        try:
            integ = self.call("integrity", wait=0.05, timeout=120)
        except DirError:
            return
        self.guest["integrity"] = integ
        base = self._doc_get("base")
        alerts = D.judge_integrity(integ)
        if isinstance(base, dict):
            alerts += D.diff_privileged(base, integ.get("groups") or {})
        self._set_alerts("integrity", alerts)

    def accept_groups(self, admin_pw: str):
        """The administrator confirms that who is in the powerful groups now is right (after changing them with the Windows tools, say)."""
        self._live()
        self.c.admin(admin_pw, "directory.accept-groups")
        integ = self.call("integrity", timeout=120)
        self._doc_set("base", integ.get("groups") or {})
        self._read_integrity()

    def _daily_snapshot(self):
        self.last["snapshot"] = self.now()
        if not self.alive():
            return
        try:
            newest = max([x["at"] for x in self.snapshots()] or [0])
            if self.now() - newest >= 86400:
                self.run("store.snapshot", {"kind": "auto"})
        except DirError as e:                                             # e.g. the oldest restore point is protected: nothing to do
            self.guest["snap_note"] = str(e)[:120]

    def _start_checks(self, c):
        self.last["checks"] = self.now()
        threading.Thread(target=self._checks, args=(c,), daemon=True, name="dir-checks").start()

    def _checks(self, c):
        man = self._manifest(c["image"]) if c["image"] else {}
        if not man:
            return
        upd, exp = self.mon.check_updates(man), self.mon.check_exposure(man)
        items = []
        if upd.get("urgent"):
            u = upd["urgent"][0]
            items.append(D.alert("upd-urgent", "high", "A security update for Samba is available", ", ".join(f"{x['name']} {x['have']} → {x['new']}" for x in upd["urgent"][:3]),
                                 "Yado One installs it by itself" + (" now." if c["auto_update"] else " when you press Update.") if u else ""))
        elif upd.get("count"):
            items.append(D.alert("upd", "info", f"{upd['count']} system update(s) are available", "Ordinary updates; none is marked urgent for the domain server's own programs.", "They are installed at the update time you chose."))
        if upd.get("error"):
            items.append(D.alert("upd-error", "warn", "Yado One could not check for updates", upd["error"], "Check the server's Internet connection."))
        self._set_alerts("updates", items)
        ex = [{k: v for k, v in a.items() if k in ("id", "level", "title", "detail", "fix", "cve")} for a in exp.get("items", [])]
        if exp.get("error"):
            ex.append(D.alert("exp-error", "warn", "Yado One could not read Ubuntu's security list", exp["error"], "Check the server's Internet connection."))
        self._set_alerts("exposure", ex)

    def _in_window(self, window: str) -> bool:
        t = time.localtime(self.now())
        mins = t.tm_hour * 60 + t.tm_min
        h, m = (int(x) for x in window.split(":"))
        return 0 <= (mins - (h * 60 + m)) % 1440 < 60

    def _maybe_update(self, c):
        if not c["auto_update"] or self.busy() or not self.alive() or self._stop.is_set():
            return
        urgent = bool(self.mon.updates.get("urgent"))
        newer = self.newest_image()
        failed = self.update.setdefault("failed", {})
        if newer and c["image"] and newer["name"] > c["image"]:
            if failed.get(newer["name"], 0) > self.now() - 86400:
                return
            if urgent or self._in_window(c["window"]):
                failed[newer["name"]] = self.now()                    # recorded first: if this update is undone it is not tried again for a day
                self.audit("update.auto", image=newer["name"], urgent=urgent)
                self._start_job("update", target=newer["name"])
            return
        wanted = urgent or (self.mon.updates.get("count", 0) > 0 and self._in_window(c["window"]))
        if wanted and self.vault_up() and self.build_status()["state"] != "running" and self.now() - self.last["build"] > (3 * 3600 if urgent else 20 * 3600):
            self.last["build"] = self.now()
            try:
                self.start_build()
                self.audit("build.auto", urgent=urgent)
            except DirError as e:
                self._set_alerts("build", [D.alert("build", "warn", "Yado One could not start the build of a newer system disc", str(e)[:300], "Open the Directory page and press “Build a new system disc”.")])

    # ---- what the administrator can do ----------------------------------------------------------------------------------------------------
    def _live(self) -> dict:
        c = self.conf()
        if not c["enabled"] or not c["ready"]:
            raise DirError("There is no directory yet.")
        if self.preview or c["demo"]:
            raise DirError("This is only a preview. Changes like this work after you publish.")
        if self.busy():
            raise DirError("The directory server is busy with a set-up or an update. Wait for it to finish.")
        if not self.alive():
            raise DirError("The directory server is not running right now.")
        return c

    def build_now(self, admin_pw: str) -> dict:
        self.c.admin(admin_pw, "directory.build")
        if self.preview:
            raise DirError("This is only a preview.")
        started = self.start_build()
        self.audit("build", started=started)
        return {"started": started}

    def update_now(self, admin_pw: str) -> dict:
        c = self._live()
        newer = self.newest_image()
        if not newer or not c["image"] or newer["name"] <= c["image"]:
            raise DirError("There is no newer system disc. Press “Build a new system disc” first; it takes about 10 to 25 minutes.")
        self.c.admin(admin_pw, "directory.update", image=newer["name"])
        self.audit("update", image=newer["name"])
        self._start_job("update", target=newer["name"])
        return self.status()

    def pause(self, paused: bool, admin_pw: str) -> dict:
        c = self._live()
        self.set_access(bool(paused), admin_pw)
        self.update_conf(paused=bool(paused))
        self.audit("pause" if paused else "resume", domain=c["domain"])
        return self.status()

    def set_options(self, admin_pw: str, auto_update=None, window=None, checks_hours=None) -> dict:
        c = self.conf()
        if not c["enabled"]:
            raise DirError("There is no directory yet.")
        ch = {}
        if auto_update is not None:
            ch["auto_update"] = bool(auto_update)
        if window is not None:
            if not WINDOW_RE.match(str(window)):
                raise DirError("The update time is a clock time such as 03:30.")
            ch["window"] = str(window)
        if checks_hours is not None:
            try:
                h = int(checks_hours)
            except (TypeError, ValueError):
                raise DirError("The check interval is a number of hours.") from None
            if not 1 <= h <= 24:
                raise DirError("The security check runs every 1 to 24 hours.")
            ch["checks_hours"] = h
        self.c.admin(admin_pw, "directory.options", **{k: v for k, v in ch.items()})
        self.update_conf(**ch)
        return self.status()

    def set_policy(self, admin_pw: str, policy: dict) -> dict:
        self._live()
        pol = D.clean_policy(policy)
        self.c.admin(admin_pw, "directory.policy")
        self.call("policy.set", {"policy": pol}, timeout=120)
        self.update_conf(policy=pol)
        self.audit("policy", **{k: v for k, v in pol.items()})
        self._bg(self.run_selftest)
        return self.status()

    def disable(self, admin_pw: str, delete_data=False, confirm="") -> dict:
        with self.mu:
            c = self.conf()
            if not c["enabled"] and not c["kept"]:
                raise DirError("There is no directory to switch off.")
            if self.busy():
                raise DirError("It is being set up or updated right now. Wait for it to finish, or for it to stop with an error.")
            if delete_data and c["ready"] and not c["demo"] and str(confirm or "").strip().lower() != c["domain"].lower():
                raise DirError("To delete the directory's data, type the domain name exactly.")
            self.c.admin(admin_pw, "directory.off", domain=c["domain"], delete=bool(delete_data))
            deadline = self.now() + 30
            while self.starting and self.now() < deadline:
                self.sleep(0.5)
            self.update_conf(enabled=False)                            # first: the watch must not start it again
            if not self.preview and not c["demo"]:
                self.stop_vm(graceful=True)
                try:
                    self.fw.forget(DIR_VID)
                    self.remove_network(c, admin_pw)
                except Exception:
                    self.update_conf(kept=True)                        # nothing is lost: the data stays, and switching off can be tried again
                    raise
            if delete_data or c["demo"] or not c["ready"]:
                self.wipe()                                                # the key (here and in the runner) and the records first, then the data disk's files
                shutil.rmtree(self.vm_dir, ignore_errors=True)
                self.audit("deleted", domain=c["domain"])
            else:
                self.update_conf(kept=True, paused=False)
                if not self.preview and not c["demo"]:
                    try:
                        self.run("key.drop")                              # nothing runs, so the runner has no need of the key (it is given again when the directory is switched on)
                    except DirError:
                        pass
                self.audit("switched-off", domain=c["domain"])
            self.job, self.alerts = None, {}
            self.guest = {"status": {}, "hello": {}, "selftest": None, "integrity": None, "computers": [], "events_at": "", "at": 0}
        return self.status()

    def switch_on(self, admin_pw: str) -> dict:
        """Turns a directory that was switched off with its data kept back on: the network again, then the machine."""
        with self.mu:
            c = self.conf()
            if c["enabled"] or not c["kept"]:
                raise DirError("There is no switched-off directory to turn on.")
            if self.busy():
                raise DirError("Something is running right now.")
            self.c.admin(admin_pw, "directory.on", domain=c["domain"])
            if not self.preview and not c["demo"]:
                pf = self.preflight()
                if not pf["ok"]:
                    bad = next(x for x in pf["checks"] if x["level"] == "block")
                    raise DirError(f"{bad['title']}. {bad['detail']} {bad['fix']}".strip())
            self.update_conf(enabled=True, kept=False, paused=False)
            try:
                if not self.preview and not c["demo"]:
                    ip = self.apply_network({**c, "enabled": True, "paused": False}, admin_pw)
                    self.update_conf(ip=ip)
            except Exception:
                self.update_conf(enabled=False, kept=True)
                raise
            self.audit("switched-on", domain=c["domain"])
            self._start_job("resume")
        return self.status()

    # users, groups and computers: the page asks, the guest does it, the administrator's password and the audit log guard every change
    def _demo(self) -> bool:
        """A directory that was made in a preview is only a picture: its lists are made-up, so the pages that show people and computers have something to show.
        A Public Preview visitor always sees this made-up directory, never the real one -- so they can look through every tab on a live server without seeing real names."""
        from .previewer import PREVIEW_CTX
        return bool(self.conf()["demo"]) or bool(PREVIEW_CTX.get())

    DEMO_USERS = [{"name": "Administrator", "display": "", "disabled": False, "created": "20261101090000", "locked": False, "description": "Built-in account for administering the domain"},
                  {"name": "alice", "display": "Alice Smith", "disabled": False, "created": "20261102101500", "locked": False, "description": ""},
                  {"name": "bob", "display": "Bob Jones", "disabled": False, "created": "20261102101800", "locked": False, "description": ""},
                  {"name": "carol", "display": "Carol White", "disabled": True, "created": "20261103084500", "locked": False, "description": ""}]
    DEMO_GROUPS = [{"name": "Domain Admins", "description": "Designated administrators of the domain", "members": 1, "builtin": False},
                   {"name": "Domain Users", "description": "All domain users", "members": 4, "builtin": False}]
    DEMO_COMPUTERS = [{"name": "DC1", "dns": "", "os": "Samba", "created": "20261101090000", "last": "", "controller": True, "disabled": False},
                      {"name": "ACCOUNTS-PC", "dns": "", "os": "Windows 11 Pro 10.0 (22631)", "created": "20261104120000", "last": "", "controller": False, "disabled": False},
                      {"name": "DESIGN-PC", "dns": "", "os": "Windows 11 Pro 10.0 (22631)", "created": "20261105150000", "last": "", "controller": False, "disabled": False},
                      {"name": "LAB-LINUX", "dns": "", "os": "Ubuntu 22.04", "created": "20261106090000", "last": "", "controller": False, "disabled": False}]

    def joined(self) -> list[dict]:
        """The computers that have joined, as last read from the directory (made-up ones in a preview)."""
        if self._demo():
            return [dict(x) for x in self.DEMO_COMPUTERS if not x["controller"]]
        return [x for x in (self.guest.get("computers") or []) if not x.get("controller")]

    def users(self) -> list[dict]:
        if self._demo():
            return [dict(x) for x in self.DEMO_USERS]
        self._live()
        return self.call("users.list").get("users", [])

    def groups(self) -> list[dict]:
        if self._demo():
            return [dict(x) for x in self.DEMO_GROUPS]
        self._live()
        return self.call("groups.list").get("groups", [])

    def verify_user(self, name: str, password: str) -> dict:
        """Does this domain account open with this password? For the VMOS portal. Returns {ok, name, display} or {ok: False, reason}.
        Raises DirError when the directory cannot answer, and says in words when it is too old to be asked."""
        self._live()
        try:
            return self.call("users.verify", {"name": name, "password": password}, timeout=25, wait=10)
        except DirError as e:
            if "Unknown request" in str(e):
                raise DirError("The directory server needs its update before domain accounts can sign in here. Ask the person who runs the system to update it.") from None
            raise

    def group_members(self, group: str) -> list[str]:
        if self._demo():
            return ["alice", "bob"] if group.lower() == "domain users" else ["Administrator"]
        self._live()
        return self.call("groups.members", {"group": group}).get("members", [])

    def computers(self) -> list[dict]:
        self._live()
        out = self.call("computers.list").get("computers", [])
        self.guest["computers"] = out
        return out

    def logs(self, kind: str) -> list[dict]:
        self._live()
        return self.call("logs", {"kind": kind, "n": 200}).get("events", [])

    def _change(self, admin_pw, action, cmd, args, **detail):
        self._live()
        self.c.admin(admin_pw, "directory." + action, **detail)
        out = self.call(cmd, args, timeout=120)
        self.audit(action, **detail)
        self.last["status"] = 0.0                                      # the counts on the page refresh at the next turn
        return out

    def user_create(self, admin_pw, name, password, given="", surname="", must_change=False):
        return self._change(admin_pw, "user.create", "users.create", {"name": name, "password": password, "given": given, "surname": surname, "must_change": bool(must_change)}, user=str(name)[:30])

    def user_password(self, admin_pw, name, password, must_change=False):
        return self._change(admin_pw, "user.password", "users.setpassword", {"name": name, "password": password, "must_change": bool(must_change)}, user=str(name)[:30])

    def user_state(self, admin_pw, name, enable):
        out = self._change(admin_pw, "user.enable" if enable else "user.disable", "users.state", {"name": name, "enable": bool(enable)}, user=str(name)[:30])
        if not enable and self.c.domacc:
            self.c.domacc.user_gone(name)                              # a switched-off account is out of the portal at once
        return out

    def user_delete(self, admin_pw, name):
        if str(name).lower() == "administrator":
            raise DirError("The Administrator account cannot be deleted.")
        out = self._change(admin_pw, "user.delete", "users.delete", {"name": name}, user=str(name)[:30])
        if self.c.domacc:
            self.c.domacc.user_gone(name)
        return out

    def group_create(self, admin_pw, group, description=""):
        return self._change(admin_pw, "group.create", "groups.create", {"group": group, "description": description}, group=str(group)[:40])

    def group_change(self, admin_pw, group, member, add):
        out = self._change(admin_pw, "group.add" if add else "group.remove", "groups.change", {"group": group, "member": member, "add": bool(add)}, group=str(group)[:40], member=str(member)[:30])
        if group.lower() in ("domain admins", "enterprise admins", "schema admins", "administrators"):
            self.accept_groups(admin_pw)                               # the administrator just did this on purpose: it is not an alarm
        return out

    def computer_delete(self, admin_pw, name):
        return self._change(admin_pw, "computer.delete", "computers.delete", {"name": name}, computer=str(name)[:30])

    def renew_krbtgt(self, admin_pw):
        return self._change(admin_pw, "krbtgt.renew", "krbtgt.renew", {}, note="ticket-signing key")

    def reset_admin_password(self, admin_pw, new_pw):
        c = self.conf()
        problems = D.password_problems(new_pw, c["policy"], "administrator")
        if problems:
            raise DirError("The new password: " + " ".join(problems))
        return self._change(admin_pw, "admin.password", "users.setpassword", {"name": "Administrator", "password": new_pw, "must_change": False}, user="Administrator")

    def selftest_now(self, admin_pw: str = "") -> dict:
        self._live()
        return self.run_selftest()

    # ---- restore points of the data disk ------------------------------------------------------------------------------------------------------
    def snapshots(self) -> list[dict]:
        try:
            snaps = self.run("store.snaps").get("snaps", [])
        except DirError:
            return []
        return [{"id": x["id"], "at": int(x["created"]), "kind": x.get("kind", "auto")} for x in reversed(snaps)]

    def snapshot_now(self, admin_pw: str) -> dict:
        self._live()
        self.c.admin(admin_pw, "directory.snapshot")
        s = self.run("store.snapshot", {"kind": "manual"})
        self.audit("snapshot")
        return {"id": s.get("id", "")}

    def restore_snapshot(self, admin_pw: str, sid: str) -> dict:
        self._live()
        if not any(s["id"] == sid for s in self.snapshots()):
            raise DirError("That restore point no longer exists.")
        self.c.admin(admin_pw, "directory.restore", restore_point=str(sid)[:20])
        self.audit("restore", restore_point=str(sid)[:20])
        self._start_job("restore", target=sid)
        return self.status()

    # ---- what the page shows -------------------------------------------------------------------------------------------------------------------------
    def service_machines(self) -> dict:
        if self.sealed:                                             # a directory exists but its records cannot be read right now: the firewall must not forget its machine
            return {DIR_VID: "Directory server"}
        c = self.conf()
        return {DIR_VID: "Directory server"} if c["enabled"] and not c["demo"] else {}

    def _phase(self, c: dict) -> str:
        j = self.job
        if j and j["state"] == "running":
            return "working"
        if j and j["state"] == "failed" and c["enabled"] and not c["ready"]:
            return "error"                                              # the first set-up stopped: the page offers Try again / Start over. A failed update, restore or restart leaves a working directory and an alert instead.
        if not c["enabled"]:
            return "kept" if c["kept"] else "off"
        if not c["ready"]:
            return "error"                                              # the set-up was interrupted (VMOS restarted): the page offers Try again / Start over
        if c["demo"]:
            return "ready"
        h = self.guest["hello"]
        if self.alive() and h and self.now() - self.guest["at"] < 120:
            gp = h.get("phase")
            if gp == "running":
                return "paused" if c["paused"] else "ready"
            return "down" if gp == "error" else "starting"                  # the machine answers before the domain has finished starting: not ready until Samba is up
        return "starting" if (self.starting or self.alive()) else "down"

    def summary(self) -> dict:
        c = self.conf()
        ph = self._phase(c)
        return {"phase": ph, "level": self.level() if c["enabled"] else "ok", "domain": c["domain"] if c["enabled"] else "", "preview": self.preview}

    def status(self) -> dict:
        c = self.conf()
        ph = self._phase(c)
        out = {"preview": self.preview, "phase": ph, "demo": bool(c["demo"]), "level": self.level() if c["enabled"] else "ok", "now": int(self.now())}
        j = self.job
        if j:
            out["job"] = {k: j[k] for k in ("id", "kind", "state", "error", "step", "detail", "tail", "started", "finished", "steps")}
        if ph in ("off", "kept"):
            out["preflight"] = self.preflight()
            out["zones"] = self.zones()
            out["suggest"] = {"policy": D.POLICY_DEFAULT, "mem": self.cfg.dir_mem, "window": "03:30", "checks_hours": 6, "host": "dc1"}
        if ph == "kept":
            out["kept"] = {"domain": c["domain"], "netbios": c["netbios"]}
        if c["enabled"] or ph == "error":
            names = {"domain": c["domain"], "netbios": c["netbios"], "host": c["host"], "fqdn": f"{c['host']}.{c['domain']}", "kind": c["kind"]}
            out["conf"] = {**names, "zone": c["zone"], "zone_new": c["zone_new"], "clients": c["clients"], "mem": c["mem"], "cpus": c["cpus"], "legacy": c["legacy"], "policy": c["policy"],
                           "auto_update": c["auto_update"], "window": c["window"], "checks_hours": c["checks_hours"], "paused": c["paused"], "created": c["created"], "ip": c["ip"]}
            gw = ""
            try:
                zs = {z["id"]: z for z in self.zones()}
                first = next((zs[z] for z in c["clients"] if z in zs), None) or zs.get(c["zone"])
                gw = first["gateway"] if first else ""
                out["conf"]["client_zones"] = [{"id": z, "name": zs[z]["name"], "gateway": zs[z]["gateway"]} for z in c["clients"] if z in zs]
            except Exception:  # noqa: BLE001
                pass
            if c["domain"]:
                out["join"] = D.join_info(c["domain"], c["netbios"], names["fqdn"], c["ip"], gw, c["kind"])
            img = self.current_image()
            newer = self.newest_image()
            out["image"] = {"name": c["image"], "built": (img or {}).get("built", ""), "samba": (img or {}).get("samba", ""), "suite": (img or {}).get("suite", ""),
                            "newer": bool(newer and c["image"] and newer["name"] > c["image"]), "newer_built": (newer or {}).get("built", "") if newer and c["image"] and newer["name"] > c["image"] else ""}
            out["build"] = self.build_status()
            hl = self.guest.get("hello") or {}
            err = "" if hl.get("phase") == "running" else (self.guest.get("error", "") or (hl.get("detail", "") if hl.get("phase") in ("error", "starting") else ""))     # an old complaint is not shown once the domain is up
            rs = self.runner_state()
            out["vm"] = {"up": self.alive(), "ip": hl.get("ip", ""), "uptime": hl.get("uptime", 0), "restarts": self.restarts, "error": err, "guest_phase": hl.get("phase", "")}
            out["service"] = {"mode": "service" if isinstance(self.rn, RunnerClient) else "local", "down": bool(rs.get("down")), "key": bool(rs.get("key")),
                              "proto_ok": rs.get("proto", PROTO) == PROTO, "vault_locked": not self.vault_up(), "keeps_running": True}
            st = self.guest.get("status") or {}
            out["guest"] = {"samba": (st.get("samba") or {}).get("version", ""), "counts": st.get("counts") or {}, "at": int(self.guest.get("at") or 0)}
            out["selftest"] = self.guest.get("selftest")
            out["security"] = {"level": out["level"], "alerts": self.all_alerts(), "updates": {k: self.mon.updates.get(k) for k in ("checked", "count", "security_count", "error")},
                               "exposure_checked": self.mon.exposures.get("checked", 0), "recent_sign_ins": (self.guest.get("recent_auth") or [])[-15:]}
            out["joined"] = self.joined()
            out["snapshots"] = self.snapshots()
        return out
