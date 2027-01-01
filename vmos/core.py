import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from pathlib import Path
from . import backuparchive as _archive, backups as _backups, catalog as _catalog, drivers as _drivers, drop as _drop, drrunbook as _drrunbook, fetcher, gateway, \
    kiosk as _kiosk, prefetch, unattend as _unattend, vmbackup as _vmbackup
from .stor import cmds as _storcmds
from .accounts import Accounts, make_password
from .previewer import MAX_CPUS as PREVIEW_CPUS, MAX_MEM as PREVIEW_MEM, OWN_MEM as PREVIEW_OWN_MEM, NOT_ALLOWED, PREVIEW_CTX, Previewer
from .pvqueue import PreviewQueue
from .adminwin import Windows
from .audit import Audit
from .blockstore import SECTOR, DiskStore, IntegrityError, RotationBlocked
from .config import Config
from .crypto import PolicyError, hkdf, unwrap, wrap
from .index import Index
from .maint import MaintError, Maintenance
from .mailer import MailError, Mailer
from .nbd import Export, NbdServer
from .perf import MCORES_PER_CORE, Perf
from .storage import Storage
from .selftest import NAME as SELFTEST_NAME
from .runtime import Pool, find_ovmf, vnc_h264_opts
from . import capacity as _cap
from .vault import AuthError, Vault


PREVIEW_ACTIONS = frozenset({"vm.delete", "vm.assign", "snapshot.override", "file.upload"})      # all the Preview sign-in may do that asks for the admin password
DISK_WARN_PCT = 85      # the console shows a warning once the drive Yado One lives on is this full
DISK_BLOCK_PCT = 92     # above this, space-growing operations (a backup, a download, a new machine) are refused, so none of them can fill the last of the disk and take things down; reading, deleting and shutting down are never blocked

class VMOSError(Exception):
    pass


class NoRoom(VMOSError):
    """There is not enough memory or processor left on the server to turn on one more machine (see capacity.py)."""


class VMLocked(VMOSError):
    """The machine has its own key and nobody who holds it is signed in."""


class VMOS:
    def __init__(self, cfg: Config = None, runtime=None):
        self.cfg = cfg or Config()
        self.vault = Vault(self.cfg)
        self.windows = Windows(on_start=lambda k, m: self._log("admin.window.start", kind=k, minutes=m), on_end=lambda k, m, why: self._log("admin.window.end", kind=k, minutes=m, why=why))
        self.mu = threading.RLock()
        self.runtime = runtime or Pool(self.cfg)           # a Pool: several machines may be awake at once (a single Runtime, as some tests give, keeps the older one-at-a-time way)
        self.nbd = self.stores = self.index = self.audit = self.accounts = self.fw = self.stor = self.vuln = self.phone = self.desktop = self.hub = self.directory = self.database = self.domacc = self.health = self.smart = self.portal = self.vmbk = self.jobs = self.vmcare = None
        self.previewer = Previewer(self)               # the Public Preview person and its comments (vmos/previewer.py)
        self.pvqueue = PreviewQueue(self)              # Public Preview: how many visitors at once, the waiting queue, and the idle kick (vmos/pvqueue.py)
        self.open_steps: dict[str, float] = {}        # how long each step of the last opening took (seconds)
        self.approvals = None                         # fingerprint approval from a paired phone (approvals.py): made by the web app, and it works while the vault is locked
        self.bay_hold = None                          # set while the vulnerability check is using the machine bay: {vid, name, what}
        self.vmkeys: dict[str, bytearray] = {}        # per-machine keys, only while an owner is signed in and the machine is awake
        self.provisions: dict[str, dict] = {}         # person id -> progress of building their machine from a template
        self._cloning: set[str] = set()               # templates being copied right now: they must not start meanwhile
        self.tpl_jobs: dict[str, dict] = {}           # the Templates page's copies in progress or just finished: a machine into a template, a template into a machine
        self._assigning: dict[str, dict] = {}         # machines handed to a person (running, or just finished: progress, result, the recovery code until it has been read)
        self._rolling: dict[str, dict] = {}           # machines being rolled back to a restore point (running, or just finished: so the progress can still be read)
        self._prov_mu = threading.Lock()              # one copy at a time: two at once would only make both slower
        self.buffers = prefetch.Buffers()
        self.maint = Maintenance(self)                 # changes to a machine that is switched off (updates, files), made from the host
        self.perf = Perf()                             # how busy the processor cores and the memory are, and a short history of both (the Performance page)
        self._tidy_mu = threading.Lock()                # one folding of old backup sets at a time; also held while an archive is being made (both touch backup_dir)
        self._archive_job = {"status": "idle", "error": "", "name": "", "started": 0.0, "finished": 0.0, "_progress": None}   # "Archive now": not persisted, just for the page to poll
        self._prune_mu = threading.Lock()               # one cleanup of the file index's own leftovers at a time
        self.storage = Storage(self)                   # how full the disk is, what is using it, and what can be cleared (the Performance page)
        self._waiting_mu = threading.Lock()            # one write of waiting files at a time
        self.consoles: dict[str, dict] = {}            # machine id -> how to reach its screen, for every machine that is awake
        self._cap_probe: dict = {}                    # replacements for what capacity.py reads from the server (tests)
        self.selftest_job = None
        self._stop = threading.Event()
        self.catalog = _catalog.Catalog(self.cfg.cache_dir / "catalog.json", self.cfg.catalog_extra)
        self.downloads = fetcher.Downloads(self)
        self.drivers = _drivers.Drivers(self.cfg)       # the Windows drivers disc (virtio-win): fetched once, attached to every Windows machine
        self.mail = Mailer(self)                        # the mail settings saved from the Developers page (jobs.py and signup.py each still keep their own; this is core.py's own, e.g. for email_dr_runbook)

    # ---- lifecycle ------------------------------------------------------------------------------------------------
    def initialised(self):
        return self.vault.exists()

    def init(self, vol_pw, admin_pw, totp_secret=None, recovery_hashes=None):
        self.vault.init(vol_pw, admin_pw)
        if totp_secret:                                                      # enroll the authenticator during first set-up, if the new deployment chose to
            self.vault.totp_enroll(totp_secret, recovery_hashes or [])
        self._open()
        self.audit.log("vault.init", totp=bool(totp_secret))

    def unlock(self, vol_pw, code=None):
        t0 = time.monotonic()
        self.vault.unlock(vol_pw, code)
        t1 = time.monotonic()
        self._open()
        self.audit.log("vault.unlock", **self._times(t1 - t0, time.monotonic() - t1))

    # ---- TOTP two-factor passthroughs (the vault holds the secret; see vault.py) ----
    def totp_enrolled(self) -> bool:
        return self.vault.totp_enrolled()

    def totp_verify(self, code: str) -> bool:
        return self.vault.totp_verify(code)

    def totp_enroll(self, admin_pw: str, secret: str, recovery_hashes) -> None:
        self.admin(admin_pw, "totp.enroll", strict=True)                     # enrolling or replacing the authenticator always needs the real admin password
        self.vault.totp_enroll(secret, recovery_hashes)

    def totp_disable(self, admin_pw: str) -> None:
        self.admin(admin_pw, "totp.disable", strict=True)
        self.vault.totp_disable()

    def unlock_phone(self, did, s_vol):
        """Open the vault with a paired phone's volume secret (released by its fingerprint) instead of the volume password. Another console signing in to an open vault only has the secret checked."""
        if self.vault.unlocked:
            self.vault.check_phone_volume(did, s_vol)
            return
        t0 = time.monotonic()
        self.vault.unlock_phone(did, s_vol)
        t1 = time.monotonic()
        self._open()
        self.audit.log("vault.unlock", via="phone", phone=did, **self._times(t1 - t0, time.monotonic() - t1))

    def admin_phone(self, did, s_adm, action, **detail):
        """The admin signing key from a paired phone's admin secret, with the approval written to the audit log, as `admin` does for the password."""
        key = self.vault.admin_key_phone(did, s_adm)
        self.audit.log("admin.ok", action=action, via="phone", phone=did, **detail)
        return key

    def _times(self, key_s: float, open_s: float) -> dict:
        """What the activity log says about how long an unlock took: the password check, the opening, and (when the opening took a second or more) the slowest step of it."""
        slow = max(self.open_steps, key=self.open_steps.get) if self.open_steps and open_s >= 1 else ""
        return {"key_s": round(key_s, 1), "open_s": round(open_s, 1), "step": slow}

    def _open(self):
        c, v = self.cfg, self.vault
        steps, last = {}, [time.monotonic()]

        def lap(name):                                     # how long each step of opening took, so that a slow unlock can be explained instead of guessed at
            now = time.monotonic()
            steps[name] = round(now - last[0], 3)
            last[0] = now
        for d in (c.run_dir, c.ram_dir, c.backup_dir):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(c.run_dir, 0o700)
        from .runtime import kill_stale_qemu
        kill_stale_qemu(c.run_dir)
        lap("start")
        self.index = Index(c.vault_dir / "index.enc", v.subkey("index"))
        self._apply_vnc_h264()                         # honour a stored screen-encoding setting from the moment the vault is open
        lap("index")
        self.audit = Audit(c.vault_dir / "audit.log", v.subkey("audit"))
        lap("audit")
        self.accounts = Accounts(self.index, c)
        from .domainacc import DomainAccess
        self.domacc = DomainAccess(self)                       # which machines are computers of the domain, and which domain user may reach which (the portal and the Directory page)
        from .phoneapp.service import PhoneApp
        self.phone = None if c.staging else PhoneApp(self)    # before the firewall, so that its very first plan already includes the paired phones (the Hot Staging Zone never talks to Tailscale)
        lap("phone")
        # The Windows and Ubuntu desktop apps are retired for now (parked under R&D, likely to return as a web app). The builder is not
        # started -- nothing is built or downloaded -- and the space any earlier build left is reclaimed. The code (vmos/desktop.py) stays.
        self.desktop = None
        try:
            import shutil
            shutil.rmtree(c.desktop_dir, ignore_errors=True)
        except Exception:  # noqa: BLE001
            pass
        from .hub import Hub
        self.hub = None if c.staging else Hub(self)           # the cloud hub (the Hot Staging Zone never connects to it)
        lap("hub")
        if self.directory is None:
            from .directory import Directory
            self.directory = Directory(self)               # the directory service (Active Directory). It belongs to the program, not to the vault: a lock does not stop it and does not make it forget its key
        self.directory.unlocked()                          # before the firewall: a restarted server gets the directory's key from the vault now, so the firewall knows the directory server's machine from its first plan
        lap("directory key")
        if self.database is None:
            from .database import Database
            self.database = Database(self)                 # the database service (PostgreSQL, MariaDB, Redis). Like the directory it belongs to the program, not to the vault: a lock does not stop it
        self.database.unlocked()                           # before the firewall too: the firewall must know the database server's machine from its first plan
        lap("database key")
        from .health import Health
        self.health = Health(self)                             # before the firewall: its very first plan already includes the computers that are cut off (the Hot Staging Zone's firewall is never live, so nothing is cut off there)
        lap("health check")
        from .smartsec.service import Smart
        try:
            self.smart = Smart(self)                           # SmartSecurity (vmos/smartsec/): before the firewall too, so machines it has quarantined stay cut off from the firewall's very first plan
        except Exception as e:                                 # it must never be the reason Yado One cannot be unlocked. The machines it had quarantined stay cut off without it (fw/store.py _secluded_plan)
            self.smart = None
            self.audit.log("smart.start_failed", error=f"{type(e).__name__}: {e}"[:200])
        lap("smartsecurity")
        from .fw.store import Firewall
        self.fw = Firewall(self)
        lap("firewall")
        from .vuln.service import VulnService
        self.vuln = VulnService(self)
        lap("vulnerabilities")
        from .vmcare.service import VmCare
        self.vmcare = VmCare(self)                              # agentless VM health monitoring + alerting (reads the vulnerability scan and SmartSecurity); after vuln because it reads it
        self.vmkeys = {}
        self.stores = {}
        from .stor.manager import StorageManager
        self.stor = StorageManager(self)                   # drives, pools and the volumes machines can be given (vmos/stor/); the Hot Staging Zone gets made-up drives
        from .vmbackupsvc import VMBackupManager
        self.vmbk = VMBackupManager(self)                   # VM Backup & Disaster Recovery: full/incremental/differential backups of machines to Storage (vmos/vmbackup.py)
        from .jobs import Jobs
        self.jobs = Jobs(self)                              # scheduled maintenance jobs (vmos/jobs.py): each one's own settings live in the index, like the Developers Terminal's own
        self._assigning = {}
        self._finish_handovers()
        if c.staging:
            from . import stagemode
            stagemode.after_open(self)                     # the first time after the live site was copied in: empty disks, nothing private, nothing that belongs to the live site only
        lap("machines")
        self.nbd = NbdServer(c.run_dir / "nbd.sock")
        self.nbd.start()
        lap("disk server")
        self.open_steps = steps
        for vm in self.index.vms():                       # a crash may have left 'active' behind: everything starts dormant
            self.index.set_state(vm["id"], "dormant")
        self._stop.clear()
        threading.Thread(target=self._scheduler, daemon=True).start()
        threading.Thread(target=self._visitor_machines, daemon=True).start()
        if not c.staging:
            self.directory.start()                         # (does nothing if the watch is already running, which it is after a lock)
            self.database.start()
        lap("directory")

    def directory_boot(self):
        """At program start (locked or not): the directory service object exists and its watch runs, so a directory that is already running is picked up where it is."""
        if self.directory is None:
            from .directory import Directory
            self.directory = Directory(self)
        self.directory.start()

    def directory_end(self):
        """The program is ending. A separate runner carries on by itself; a directory server that runs inside this program is powered off cleanly."""
        if self.directory is not None:
            self.directory.stop()

    def database_boot(self):
        """At program start (locked or not): the database service object exists and its watch runs, so a database server that is already running is picked up where it is."""
        if self.database is None:
            from .database import Database
            self.database = Database(self)
        self.database.start()

    def database_end(self):
        if self.database is not None:
            self.database.stop()

    def lock(self):
        if any(j["status"] == "copying" for j in self._assigning.values()):
            raise VMOSError("A machine is being handed over to a person right now. Locking now would lose it halfway. Wait for it to finish.")
        if any(j["status"] in ("queued", "copying") for j in self.tpl_jobs.values()):
            raise VMOSError("A template is being copied right now. Locking now would lose the copy halfway. Wait for it to finish.")
        if self.maint.busy:
            raise VMOSError("Files are being written into a switched-off machine. Locking now could leave one half written. Try again in a minute.")
        v = self.vuln
        if v and v.patching():
            raise VMOSError("Patches are being installed right now. Locking now would freeze a machine halfway through. Wait for it to finish, or cancel it from Security and Vulnerabilities.")
        if self.jobs and self.jobs._running:
            raise VMOSError("A job is running right now. Locking now could leave it halfway, or shut Kali down mid-scan. Wait for it to finish.")
        self.vuln = None
        self.vmcare = None
        self.health = None
        if self.smart:
            self.smart.close()                                 # writes the behaviour engine's pictures down
        self.smart = None
        self.domacc = None
        self.phone = None                                  # no phone gets in while the vault is locked
        self.desktop = None
        self.hub = None
        if v:
            v.stop()                                       # before taking the lock: the check may be waiting for it
        if self.database:
            self.database.on_lock()                        # NOT stopped either: the databases keep running through a lock; only what needed the vault is let go
        if self.directory:
            self.directory.on_lock()                       # NOT stopped: the Active Directory keeps running through a lock (its own key, its own runner); only what needed the vault is let go
        with self.mu:
            for vid in self.running_ids():
                self.suspend_active(vid)
            self.consoles.clear()
            self._stop.set()
            for s in (self.stores or {}).values():
                s.close()
            if self.vmbk:
                self.vmbk.close_all_browse()
            for vid in list(self.vmkeys):
                self._forget_key(vid)
            if self.nbd:
                self.nbd.stop()
            if self.index:
                self.index.save()
            self.windows.clear("locked")                   # windows end with the lock, and their key is forgotten
            self.vault.lock()
            self.stores = self.index = self.nbd = self.accounts = self.stor = self.vmbk = self.jobs = None

    # ---- helpers ----------------------------------------------------------------------------------------------------
    def _vmdir(self, vid):
        return self.cfg.vault_dir / "vms" / vid

    def _vsub(self, vid, label, n=32):
        """A key for one purpose on one machine. A machine with its own key never uses the vault's master key, so the person running the
        server cannot open it; an older machine (made before accounts existed) still derives from the master key."""
        dek = self.vmkeys.get(vid)
        if dek is not None:
            return hkdf(bytes(dek), label, n)
        if self.accounts.keyed(vid):
            raise VMLocked("This machine is locked. Only the person it belongs to can open it, by signing in.")
        return self.vault.subkey(label, n)

    def _store(self, vid, disk="disk0"):
        key = (vid, disk)
        if key not in self.stores:
            self.stores[key] = DiskStore.open(self._vmdir(vid), vid, self._vsub(vid, f"disk:{vid}:{disk}", 64), self._vsub(vid, f"mac:{vid}"),
                                              self._vsub(vid, f"meta:{vid}"), self.vault.admin_pub, max_snaps=self.cfg.max_snapshots, name=disk)
        return self.stores[key]

    def _new_store(self, vid, size, disk="disk0"):
        s = DiskStore.create(self._vmdir(vid), vid, size, self._vsub(vid, f"disk:{vid}:{disk}", 64), self._vsub(vid, f"mac:{vid}"),
                             self._vsub(vid, f"meta:{vid}"), self.vault.admin_pub, name=disk, max_snaps=self.cfg.max_snapshots)
        self.stores[(vid, disk)] = s
        return s

    def _forget_key(self, vid):
        """Close the machine's stores and wipe its key from memory (best effort: Python cannot promise every copy is gone)."""
        for k in [k for k in self.stores if k[0] == vid]:
            try:
                self.stores.pop(k).close()
            except Exception:
                pass
        dek = self.vmkeys.pop(vid, None)
        if dek is not None:
            for i in range(len(dek)):
                dek[i] = 0

    def _not_private(self, vid, actor=None):
        """Things the person running the server may do to a machine nobody has handed them: nothing that reads or rewrites its contents."""
        if actor is None and self.accounts.keyed(vid):
            raise VMLocked("This machine belongs to a person. Only they can do that, from the user portal.")

    # ---- people (the operator's side; people sign in through the portal) ------------------------------------------------
    def create_user(self, name, password, role, admin_pw):
        with self.mu:
            self.admin(admin_pw, "user.create", user=name, role=role)
            u = self.accounts.create(name, password, role)
            self.index.save()
            return u

    def users(self):
        names = {v["id"]: v["name"] for v in self.index.vms()}
        out = self.accounts.list()
        for u in out:
            u["machines"] = [{"id": m, "name": names.get(m, "?")} for m in u["machines"]]
            u["provision"] = self.provisions.get(u["id"])
        return out

    # ---- inviting people, roles, templates ---------------------------------------------------------------------------------
    def invite_person(self, name, role, password, display, recovery, admin_pw, sites=None):
        """The first password is made here when none is given. It is shown once, and it can only prove who the person is.
        sites: for a browser-only role, the bookmarks this person gets (default: the role's whole list)."""
        with self.mu:
            self.admin(admin_pw, "person.invite", user=name, role=role, recovery=bool(recovery))
            password = password or make_password()
            u, code = self.accounts.invite(name, role, password, display, recovery, sites=sites)
            self.index.save()
            return {"user": u, "initial_password": password, "recovery_code": code}

    def reinvite(self, uid, password, admin_pw):
        with self.mu:
            u = self.accounts.get(uid, visible=True)
            self.admin(admin_pw, "person.reinvite", user=u["name"])
            password = password or make_password()
            self.accounts.reinvite(uid, password)
            self.index.save()
            return {"user": self.accounts.get(uid), "initial_password": password}

    def roles(self):
        labels = {t["vm_id"]: t["label"] for t in self.templates()}
        out = self.accounts.roles()
        for r in out:
            r["template_label"] = labels.get(r["template"], "")
        return out

    def save_role(self, name, fields, admin_pw, create):
        with self.mu:
            self.admin(admin_pw, "role.create" if create else "role.change", role=name)
            if not create and fields.get("kind", "user") != "user" and (name or "").strip().lower() == self.previewer.role():
                raise PolicyError("The Public Preview sign-in has this role, so it has to stay an ordinary role. Change what Preview gets on the Developers page first.")
            if "net" in fields:
                from .fw import model as fwm
                fields = {**fields, "net": fwm.clean_role_net(fields["net"], self.fw.policy())}
            r = self.accounts.save_role(name, fields, create)
            self.index.save()
        if "net" in fields and self.fw:
            self.fw.refresh()
        return r

    def delete_role(self, name, admin_pw):
        with self.mu:
            self.admin(admin_pw, "role.delete", role=name)
            if (name or "").strip().lower() == self.previewer.role():
                raise PolicyError("The Public Preview sign-in has this role. Change what Preview gets on the Developers page first.")
            self.accounts.delete_role(name)
            self.index.save()
        if self.fw:
            self.fw.refresh()

    def templates(self):
        rows = self.index.q("SELECT t.vm_id, t.label, t.note, t.created, v.name AS vm_name, v.size, v.mem, v.cpus, v.profile FROM templates t JOIN vms v ON v.id=t.vm_id ORDER BY t.created")
        for r in rows:
            r["roles"] = [x["name"] for x in self.index.q("SELECT name FROM roles WHERE template=?", r["vm_id"])]
            r["busy"] = r["vm_id"] in self._cloning or self.is_running(r["vm_id"])
            info = self._tplcopy(r["vm_id"])
            r["copy"] = info is not None                       # a copy made on the Templates page (kept out of Machines); an older template is an ordinary machine that was flagged
            r["from_name"] = (info or {}).get("from_name", "")
            r["windows"] = r["profile"] == "compat" or bool(self.index.kv_get(f"drivers:{r['vm_id']}"))   # a Windows template (the compat profile every Windows machine gets, or the drivers-disc flag): auto-offered to Public Preview visitors
        return rows

    def _tplcopy(self, vid):
        """What is known about a template that is a copy of a machine: {"from": the machine's id, "from_name": its name}. None for anything else."""
        raw = self.index.kv_get(f"tplcopy:{vid}")
        if raw is None:
            return None
        try:
            v = json.loads(raw)
            return v if isinstance(v, dict) else {}
        except ValueError:
            return {}

    def is_template_copy(self, vid):
        return self.index.kv_get(f"tplcopy:{vid}") is not None

    def template_jobs(self):
        """The copies the Templates page has started: running now, or finished within the last hour (so the page can say what happened)."""
        now = time.time()
        for k in [k for k, j in self.tpl_jobs.items() if j["status"] in ("done", "error") and now - j["finished"] > 3600]:
            self.tpl_jobs.pop(k, None)
        return [{k: v for k, v in j.items() if k not in ("admin", "run")} for j in sorted(self.tpl_jobs.values(), key=lambda j: j["started"])]

    def dismiss_template_job(self, jid):
        j = self.tpl_jobs.get(jid)
        if j and j["status"] in ("done", "error"):
            self.tpl_jobs.pop(jid, None)

    @staticmethod
    def _clean_name(name, what, limit=60):
        name = re.sub(r"[\x00-\x1f]", "", name or "").strip()[:limit]
        if not name:
            raise VMOSError(f"Give the {what} a name.")
        return name

    def make_template(self, vid, label, note, admin_pw, wait=True):
        """Copy a finished, switched-off machine into a new template. The machine itself is left exactly as it was; the template is a separate, sealed
        copy that is kept out of the Machines list. New machines (and new people, through a role) are made from it.
        wait=False: validate now, copy in the background and return the job (watch it with template_jobs()). wait=True: return {"vm_id", "label", "source"} when done."""
        with self.mu:
            vm = self.index.vm(vid)
            if self.accounts.keyed(vid):
                raise VMOSError("A private machine cannot be copied into a template: its files would be copied to other people.")
            self._not_busy(vid)
            self._template_source_ok(vm)
            label = self._clean_name(label or vm["name"], "template")
            if any(r["label"].casefold() == label.casefold() for r in self.index.q("SELECT label FROM templates")):
                raise VMOSError(f"There is already a template called “{label}”. Choose another name.")
            self._check_room(vid)
            self.admin(admin_pw, "template.create", vm=vid, label=label)
            note = re.sub(r"[\x00-\x1f]", " ", note or "").strip()[:200]
            job = self._tpl_job("template", vid, vm["name"], label)

            def run():
                return self._copy_machine(vid, label, mem_mb=0, cpus=0, what="machine", progress=lambda f: job.__setitem__("pct", int(f * 100)),
                                          check=self._template_source_ok, register=lambda nv: self._register_template(nv, vid, vm["name"], label, note))
            job["run"] = run
        return self._tpl_go(job, wait, lambda out: {"vm_id": out["id"], "label": label, "source": vid})

    def _template_source_ok(self, vm):
        vid = vm["id"]
        if self.index.q("SELECT 1 FROM templates WHERE vm_id=?", vid):
            raise VMOSError("That is already a template. To change one, make a machine from it, change that machine, then copy the machine into a new template.")
        if vm["has_cdrom"]:
            raise VMOSError("Finish the installation first: press “Installation finished” on the machine, so its install disc is removed.")
        if self.is_running(vid) or vm["state"] == "suspended" or (self._vmdir(vid) / "ram.state.enc").exists():
            raise VMOSError("Shut the machine down first. It must be switched off to be copied: a frozen machine keeps its memory, which must not be copied to anyone.")
        if self.domacc and self.domacc.is_bound(vid):
            raise VMOSError("This machine is a computer of the domain. Every copy would claim the same place in the domain. Copy a machine that has not joined it, and join each new machine after it is made.")
        if vm["name"] == SELFTEST_NAME or vid in ((self.bay_hold or {}).get("vids") or ()) or (self.bay_hold or {}).get("vid") == vid:
            raise VMOSError("This machine is in use by Yado One right now. Try again in a moment.")

    def _register_template(self, vid, src_vid, src_name, label, note):
        self.index.x("INSERT INTO templates(vm_id,label,note,created) VALUES(?,?,?,?)", vid, label, note, time.time())
        self.index.kv_set(f"tplcopy:{vid}", json.dumps({"from": src_vid, "from_name": src_name}))
        self.audit.log("template.create", vm=vid, source=src_vid, label=label)

    def make_machine(self, tpl_vid, name, mem_mb, cpus, admin_pw, wait=True):
        """A new, named, switched-off machine copied from a template. It is an ordinary machine of the server (not yet anyone's): it appears in Machines,
        where it can be given to a person or, for a domain computer, to a domain user. wait=False: as for make_template()."""
        with self.mu:
            tpl = self.index.q("SELECT label FROM templates WHERE vm_id=?", tpl_vid)
            if not tpl:
                raise VMOSError("That is not a template.")
            if self.is_running(tpl_vid):
                raise VMOSError("The template is awake right now. Shut it down first, then try again.")
            name = self._clean_name(name, "new machine", 80)
            hidden = {r["id"] for r in self.index.vms() if self.is_template_copy(r["id"])}
            if any(v["name"].casefold() == name.casefold() for v in self.index.vms() if v["id"] not in hidden):
                raise VMOSError(f"There is already a machine called “{name}”. Choose another name.")
            if any(j["status"] in ("queued", "copying") and j["kind"] == "machine" and j["name"].casefold() == name.casefold() for j in self.tpl_jobs.values()):
                raise VMOSError(f"A machine called “{name}” is being made right now. Choose another name.")
            self._check_room(tpl_vid)
            self.admin(admin_pw, "template.use", vm=tpl_vid, name=name)
            job = self._tpl_job("machine", tpl_vid, tpl[0]["label"], name)

            def run():
                return self._copy_machine(tpl_vid, name, mem_mb=mem_mb or 0, cpus=cpus or 0, what="template", progress=lambda f: job.__setitem__("pct", int(f * 100)),
                                          check=lambda v: self._still_a_template(tpl_vid), register=lambda nv: self._register_machine(nv, tpl_vid, tpl[0]["label"], name))
            job["run"] = run
        return self._tpl_go(job, wait, lambda out: {"vm_id": out["id"], "name": name, "template": tpl_vid})

    def make_machine_for_visitor(self, uid, tpl_vid, name):
        """A Public Preview visitor's own machine, copied from a template (e.g. the Windows template). The copy runs in the background (like the admin's make_machine): this returns the
        job at once and the visitor watches its progress on the Templates page. When ready the machine is theirs for previewer.MADE_MINUTES and auto-deletes (previewer.expire_made).
        No admin password -- the preview checks stand in, and it is clamped to a visitor's size."""
        pv = self.previewer
        if not pv.enabled() or uid not in pv.members():
            raise PolicyError(NOT_ALLOWED)
        with self.mu:
            tpl = self.index.q("SELECT label FROM templates WHERE vm_id=?", tpl_vid)
            if not tpl:
                raise VMOSError("That is not a template.")
            if self.is_running(tpl_vid):
                raise VMOSError("That template is busy right now. Please try again in a moment.")
            src = self.index.vm(tpl_vid)
            _, mem, cpus = pv.limit_new((src["size"] >> 30) or 1, src["mem"], src["cpus"], None)   # a visitor's memory and processors, whatever the template was set to
            pv.room_for_one_more(uid)
            self._check_room(tpl_vid)
            pv.check_rate(uid)
            name = self._clean_name(name, "machine", 80)
            job = self._tpl_job("machine", tpl_vid, tpl[0]["label"], name)
            job["by"] = uid                                  # so the Templates page shows this copy's progress to its own visitor and to nobody else

            def run():
                return self._copy_machine(tpl_vid, name, mem_mb=mem, cpus=cpus, what="template",
                                          progress=lambda f: job.__setitem__("pct", int(f * 100)),
                                          check=lambda v: self._still_a_template(tpl_vid),
                                          register=lambda nv: (self._register_machine(nv, tpl_vid, tpl[0]["label"], name), pv.mark_made(nv, uid)))
            job["run"] = run
        self.audit.log("preview.make_started", actor=uid, src=tpl_vid)
        return self._tpl_go(job, False, None)                # async: the copy runs in the background and the machine appears when it is ready (mark_made starts its 30-minute clock then)

    def _still_a_template(self, vid):
        if not self.index.q("SELECT 1 FROM templates WHERE vm_id=?", vid):
            raise VMOSError("That is not a template any more.")

    def _register_machine(self, vid, tpl_vid, label, name):
        self.index.kv_set(f"madefrom:{vid}", label)
        self.audit.log("vm.from_template", vm=vid, template=tpl_vid, name=name)

    def _check_room(self, src_vid):
        src = self._store(src_vid)
        need = sum(b - a for a, b in src.data_extents())
        if self._free_bytes() < need + (1 << 30):
            raise VMOSError("There isn't enough free space on the vault drive for another copy of this disk. Free some space, or remove machines you no longer need.")

    def _tpl_job(self, kind, src, src_name, name):
        if any(j["status"] in ("queued", "copying") and j["src"] == src and j["kind"] == kind and j["name"] == name for j in self.tpl_jobs.values()):
            raise VMOSError("That copy is already being made.")
        jid = uuid.uuid4().hex[:8]
        j = {"id": jid, "kind": kind, "src": src, "src_name": src_name, "name": name, "status": "queued", "pct": 0, "vm": None, "error": "",
             "started": time.time(), "finished": 0}
        self.tpl_jobs[jid] = j
        return j

    def _tpl_go(self, job, wait, shape):
        if not wait:
            threading.Thread(target=self._tpl_run, args=(job,), daemon=True, name="vmos-template").start()
            return {k: v for k, v in job.items() if k != "run"}
        self._tpl_run(job)
        if job["status"] == "error":
            raise VMOSError(job["error"])
        return shape(self.index.vm(job["vm"]))

    def _tpl_run(self, job):
        with self._prov_mu:                                  # one copy at a time, together with the machines being built for people
            job["status"] = "copying"
            try:
                vm = job["run"]()
                job.update(status="done", pct=100, vm=vm["id"])
            except Exception as e:
                job.update(status="error", error=str(e) if isinstance(e, VMOSError) else "The copy could not be made. Nothing was kept; please try again.")
                try:
                    self.audit.log("template.copy_failed", kind=job["kind"], src=job["src"], err=str(e)[:200])
                except Exception:
                    pass
            finally:
                job["finished"] = time.time()
                job.pop("run", None)

    def drop_template(self, vid, admin_pw):
        """Take a template away. One that is a copy is deleted (it is nobody's machine); an older one, which is an ordinary machine that was flagged, just stops being a template."""
        with self.mu:
            if not self.index.q("SELECT 1 FROM templates WHERE vm_id=?", vid):
                raise VMOSError("That is not a template.")
            used = [r["name"] for r in self.index.q("SELECT name FROM roles WHERE template=?", vid)]
            if used:
                raise VMOSError(f"The role {', '.join(used)} still uses this template. Change the role first.")
            if vid in self._cloning or any(j["status"] in ("queued", "copying") and j["src"] == vid for j in self.tpl_jobs.values()):
                raise VMOSError("This template is being copied right now. Try again when it has finished.")
            self.admin(admin_pw, "template.remove", vm=vid)
            if self.is_template_copy(vid):
                self._purge_vm(vid)
                self.index.x("DELETE FROM kv WHERE k=?", f"tplcopy:{vid}")
            else:
                self.index.x("DELETE FROM templates WHERE vm_id=?", vid)
            self.audit.log("template.remove", vm=vid)
            self.index.save()

    def audit_view(self, n=300):
        ok, bad = self.audit.verify()
        names = {u["id"]: u["name"] for u in self.accounts.list(hidden=True)}
        events = self.audit.read(n)
        for e in events:
            for k in ("actor", "owner", "to"):
                if e.get(k) in names:
                    e[f"{k}_name"] = names[e[k]]
        return {"chain_ok": ok, "bad_line": bad, "events": events}

    # ---- building a person's machine from a template ----------------------------------------------------------------------
    @staticmethod
    def _copy_sparse(src, dst, progress=None):
        """Re-encrypt the template's disk into the new machine's store, skipping everything that was never written."""
        total = sum(b - a for a, b in src.data_extents()) or 1
        done = 0
        for a, b in src.data_extents():
            off, b = a, min(b, src.size)
            while off < b:
                n = min(1 << 20, b - off)
                chunk = src.read(off, n)
                if chunk.count(0) != len(chunk):
                    dst.write(off, chunk)
                off, done = off + n, done + n
                if progress:
                    progress(min(1.0, done / total))
        dst.flush()

    @staticmethod
    def _verify_clone(src, dst):
        import random
        spots = []
        for a, b in src.data_extents():
            spots += [a, max(a, min(b, src.size) - 4096)]
        rnd = random.Random(src.size)
        spots = spots[:8] + [rnd.choice(spots) // 4096 * 4096 + rnd.randrange(0, 64) * 4096 for _ in range(64)] if spots else []
        for pos in spots:
            if pos + 4096 <= src.size and src.read(pos, 4096) != dst.read(pos, 4096):
                raise VMOSError(f"The copy does not match the template at byte {pos}. Nothing was kept; please try again.")

    def clone_vm(self, src_vid, name, owner, mem_mb=0, cpus=0, recpub="", progress=None):
        """A private machine for `owner`, copied from a template and sealed under a brand-new key that only they hold."""
        def check(_):
            if not self.index.q("SELECT 1 FROM templates WHERE vm_id=?", src_vid):
                raise VMOSError("That machine is not a template.")
            self.accounts.get(owner)
        return self._copy_machine(src_vid, name, owner=owner, mem_mb=mem_mb, cpus=cpus, recpub=recpub, progress=progress, check=check,
                                  register=lambda nv: self.audit.log("vm.cloned", vm=nv, template=src_vid, owner=owner, recovery=bool(recpub)))

    def _copy_machine(self, src_vid, name, owner=None, mem_mb=0, cpus=0, recpub="", progress=None, check=None, register=None, what="template"):
        """The copying behind templates and people's machines: the written parts of `src_vid`'s disk are re-encrypted into a brand-new machine.
        owner: a person, who gets a brand-new key that only they hold (a private machine). None: sealed under the vault's keys like any other machine.
        check(src): refuses what this kind of copy must not do, under the lock, first. register(new id): records what the copy is, under the lock, once it is verified."""
        with self.mu:
            src_vm = self.index.vm(src_vid)
            if check:
                check(src_vm)
            if self.is_running(src_vid):
                raise VMOSError(f"The {what} is awake right now. Shut it down first, then try again.")
            if src_vid in self._cloning:
                raise VMOSError(f"That {what} is being copied right now.")
            src = self._store(src_vid)
            need = sum(b - a for a, b in src.data_extents())
            if self._free_bytes() < need + (1 << 30):
                raise VMOSError("There isn't enough free space on the vault drive to copy this disk. Free some space, or remove machines you no longer need.")
            vid = uuid.uuid4().hex[:10]
            dek = os.urandom(32) if owner else None
            self._cloning.add(src_vid)
        try:
            with self.mu:
                if owner:
                    self.vmkeys[vid] = bytearray(dek)
                    self.accounts.give(vid, owner, dek)           # recorded first, so the machine is private from its very first byte
                    if recpub:
                        self.accounts.give_recovery(vid, recpub, dek)
                dst = self._new_store(vid, src.size)
            self._copy_sparse(src, dst, progress)
            with self.mu:
                self._verify_clone(src, dst)
                if self.index.kv_get(f"uefi:{src_vid}"):
                    ns = self._store(src_vid, "nvram")
                    nv = self._new_store(vid, ns.size, "nvram")
                    nv.write(0, ns.read(0, ns.size))
                    nv.flush()
                    self.index.kv_set(f"uefi:{vid}", 1)
                for k in ("display", "offline", "drivers"):          # the copy has the same Windows inside, set up for the same display, drivers disc and network
                    if self.index.kv_get(f"{k}:{src_vid}"):
                        self.index.kv_set(f"{k}:{vid}", self.index.kv_get(f"{k}:{src_vid}"))
                self.index.add_vm(vid, name, src_vm["size"], mem_mb or src_vm["mem"], cpus or src_vm["cpus"], False, profile=src_vm["profile"])
                if register:
                    register(vid)
                self.index.save()
                return self.index.vm(vid)
        except BaseException:
            try:
                self._purge_vm(vid)                               # never leave half a machine behind
            except Exception:
                pass
            raise
        finally:
            try:
                with self.mu:
                    self._cloning.discard(src_vid)
                    self._forget_key(vid)
            except Exception:
                pass

    def provision(self, uid):
        """Build a person's machine from their role's template, in the background. It needs only their public key, never their password."""
        with self.mu:
            u = self.accounts.get(uid)
            if u["state"] != "active":
                raise VMOSError(f"{u['name']} has not chosen their own password yet. Their machine is built right after they do.")
            role = self.accounts.role(u["role"])
            if role["machine"] == "kiosk":
                self.kiosk_ready()
            elif not role["template"]:
                raise VMOSError("This person's role has no template, so there is nothing to build. Pick one on the Roles screen.")
            cur = self.provisions.get(uid)
            if cur and cur["status"] in ("queued", "copying"):
                return cur
            job = {"status": "queued", "pct": 0, "vm": None, "error": "", "started": time.time()}
            self.provisions[uid] = job
        threading.Thread(target=self._provision_run, args=(uid, role, job), daemon=True, name="vmos-provision").start()
        return job

    def _provision_run(self, uid, role, job):
        with self._prov_mu:
            job["status"] = "copying"
            try:
                with self.mu:
                    u = self.accounts.get(uid)
                    recpub = self.accounts.recpub(uid)
                    if role["machine"] != "kiosk":
                        label = (self.index.q("SELECT label FROM templates WHERE vm_id=?", role["template"]) or [{"label": "machine"}])[0]["label"]
                if role["machine"] == "kiosk":
                    vm = self.create_kiosk(f"{u['display'] or u['name']}'s browser", uid, role["mem"], role["cpus"], recpub,
                                           progress=lambda f: job.__setitem__("pct", int(f * 100)))
                else:
                    vm = self.clone_vm(role["template"], f"{u['display'] or u['name']}'s {label}", uid, role["mem"], role["cpus"], recpub,
                                       progress=lambda f: job.__setitem__("pct", int(f * 100)))
                job.update(status="done", pct=100, vm=vm["id"])
                self.audit.log("person.provisioned", user=uid, vm=vm["id"])
            except Exception as e:
                job.update(status="error", error=str(e) if isinstance(e, VMOSError) else "The machine could not be prepared. Ask your administrator to try again.")
                try:
                    self.audit.log("person.provision_failed", user=uid, err=str(e)[:200])
                except Exception:
                    pass

    # ---- browser-only (kiosk) machines -------------------------------------------------------------------------------------
    def kiosk_status(self):
        """Is the kiosk disc in the image library, and is it usable? (Shown on the Roles screen and in the library.)"""
        p = self.cfg.images_dir / _kiosk.IMAGE
        if not p.is_file():
            return {"ready": False, "name": _kiosk.IMAGE, "why": "not built yet", "build": "sudo ./tools/kiosk/build.sh"}
        why = fetcher.disc_problem(p)
        return {"ready": not why, "name": _kiosk.IMAGE, "why": why, "size": p.stat().st_size, "build": "sudo ./tools/kiosk/build.sh"}

    def kiosk_ready(self):
        st = self.kiosk_status()
        if not st["ready"]:
            if st["why"] == "not built yet":
                raise VMOSError("The kiosk browser disc has not been built yet. On the server, run:  sudo ./tools/kiosk/build.sh   "
                                "(it adds “" + _kiosk.IMAGE + "” to the Image library), then try again.")
            raise VMOSError(f"The kiosk browser disc in the Image library can't be used: {st['why']}")
        return self.cfg.images_dir / _kiosk.IMAGE

    def kiosk_config(self, uid):
        """What this person's browser machine should show: their name, their own list of sites, and whether anything else is refused."""
        u = self.accounts.get(uid)
        role = self.accounts.role(u["role"])
        return _kiosk.config(u["display"] or u["name"], role["label"], u["sites"], role["restrict"], role["allow"])

    def _write_disc(self, vid, disc, data):
        """(Re)make one of a machine's small extra discs from bytes. The machine's key must be loaded."""
        st = self.stores.pop((vid, disc), None)
        if st:
            st.close()
        shutil.rmtree(self._vmdir(vid) / disc, ignore_errors=True)
        st = self._new_store(vid, -(-len(data) // (1 << 20)) * (1 << 20), disc)
        for off in range(0, len(data), 4 << 20):
            st.write(off, data[off:off + (4 << 20)])
        st.flush()

    def create_kiosk(self, name, owner, mem_mb=0, cpus=0, recpub="", progress=None):
        """A private browser-only machine for `owner`: a tiny blank disk, the kiosk disc (sealed copy) and the configuration disc with their bookmarks."""
        img = self.kiosk_ready()
        cfg = self.kiosk_config(owner)
        size, mem_mb, cpus = 512 << 20, mem_mb or 1024, cpus or 2
        with self.mu:
            if self._free_bytes() < os.path.getsize(img) + (512 << 20):
                raise VMOSError("There isn't enough free space on the vault drive to make this machine. Free some space and try again.")
            vid, dek = uuid.uuid4().hex[:10], os.urandom(32)
            self.vmkeys[vid] = bytearray(dek)
        try:
            with self.mu:
                self.accounts.give(vid, owner, dek)               # recorded first, so the machine is private from its very first byte
                if recpub:
                    self.accounts.give_recovery(vid, recpub, dek)
                self._new_store(vid, size)
                disc = self._new_store(vid, os.path.getsize(img), "cdrom")
            self._copy_raw(disc, img, progress)
            with self.mu:
                self._write_disc(vid, "unattend", _kiosk.config_iso(cfg))
                self.index.kv_set(f"unattend:{vid}", 1)
                self.index.kv_set(f"kiosk:{vid}", _kiosk.digest(cfg))
                self.index.add_vm(vid, name, size, mem_mb, cpus, True, profile="virtio")
                self.audit.log("vm.kiosk", vm=vid, owner=owner, sites=len(cfg["bookmarks"]), recovery=bool(recpub))
                self.index.save()
                return self.index.vm(vid)
        except BaseException:
            try:
                self._purge_vm(vid)                               # never leave half a machine behind
            except Exception:
                pass
            raise
        finally:
            try:
                with self.mu:
                    self._forget_key(vid)
            except Exception:
                pass

    def kiosk_sync(self, vid, uid):
        """Called with the machine's key loaded, just before it wakes: if the person's sites changed since the configuration disc was written,
        write it again. The browser reads it only at start-up, so a machine frozen with the old list is started fresh instead of resumed."""
        with self.mu:
            want = self.index.kv_get(f"kiosk:{vid}")
            if want is None or vid not in self.vmkeys or self.is_running(vid):
                return False
            cfg = self.kiosk_config(uid)
            if _kiosk.digest(cfg) == want:
                return False
            self._write_disc(vid, "unattend", _kiosk.config_iso(cfg))
            self.index.kv_set(f"kiosk:{vid}", _kiosk.digest(cfg))
            ram = self._vmdir(vid) / "ram.state.enc"
            if ram.exists():
                ram.unlink()
                self.index.set_state(vid, "dormant")
            self.audit.log("vm.kiosk_sync", vm=vid, actor=uid, sites=len(cfg["bookmarks"]))
            self.index.save()
            return True

    def set_sites(self, uid, sites, admin_pw):
        with self.mu:
            u = self.accounts.get(uid, visible=True)
            self.admin(admin_pw, "person.sites", user=u["name"])
            mine = self.accounts.set_sites(uid, sites)
            self.audit.log("person.sites", user=uid, sites=len(mine))
            self.index.save()
            return self.accounts.get(uid)

    def set_user(self, uid, admin_pw, disabled=None, role=None):
        with self.mu:
            u = self.accounts.get(uid, visible=True)
            self.admin(admin_pw, "user.change", user=u["name"], disabled=disabled, role=role)
            if disabled is not None:
                self.accounts.set_disabled(uid, disabled)
            if role is not None:
                self.accounts.set_role(uid, role)
            self.index.save()
            u = self.accounts.get(uid)
        if role is not None and self.fw:
            self.fw.refresh()
        return u

    def delete_user(self, uid, admin_pw):
        with self.mu:
            u = self.accounts.get(uid, visible=True)
            names = {v["id"]: v["name"] for v in self.index.vms()}
            stuck = [names.get(m, m) for m in self.accounts.sole_machines(uid)]
            if stuck:
                raise VMOSError(f"{u['name']} is the only one who can open: {', '.join(stuck)}. Those machines would be unreadable for ever. "
                                "Delete them first, or give them a recovery code when you create machines.")
            self.admin(admin_pw, "user.delete", user=u["name"])
            self.accounts.delete(uid)
            self.provisions.pop(uid, None)
            self.index.save()

    def recover_vm(self, vid, code, uid, admin_pw):
        """Break glass: a recovery code opens a machine's key, which is then given to a person. Logged, and needs the admin password."""
        with self.mu:
            self.index.vm(vid)
            self.accounts.get(uid, visible=True)
            self.admin(admin_pw, "vm.recover", vm=vid, to=uid)
            dek = self.accounts.open_recovery(vid, code)
            if dek is None:
                self.audit.log("vm.recover_failed", vm=vid)
                raise VMOSError("That recovery code does not open this machine.")
            self.accounts.give(vid, uid, dek)
            self.index.save()
            self.audit.log("vm.recovered", vm=vid, to=uid)

    # ---- handing an existing machine to a person ---------------------------------------------------------------------------
    def assign_vm(self, vid, owner, recovery, admin_pw):
        """Make a machine the private machine of one person. The operator builds and configures it first, as an ordinary machine; this seals
        its disk, restore points and waiting files under a brand-new key that only that person holds, and from then on the operator cannot
        open, watch, search or back it up. It is copied beside the old one and swapped in, so a power cut never leaves it half done.
        Returns at once; progress is read with assign_status()."""
        self._not_given(vid)
        with self.mu:
            vm = self.index.vm(vid)
            who = self.accounts.get(owner, visible=not (PREVIEW_CTX.get() and self.previewer.is_preview(owner)))       # the operator never sees the Public Preview person; it may give a machine to itself
            if self.previewer.until(vid):
                raise VMOSError("A Public Preview visitor made this machine, and it is deleted by itself shortly.")
            if self.accounts.keyed(vid):
                raise VMOSError("This machine already belongs to a person. Only they can open it, and a machine cannot be moved from one person to another from here.")
            if self.domacc and self.domacc.is_bound(vid):
                raise VMOSError("This machine is a computer of the domain. Only domain users can be given it: choose Directory, then Users and groups, and assign a domain user there.")
            if self.index.q("SELECT 1 FROM templates WHERE vm_id=?", vid):
                raise VMOSError("This machine is a template for new people. Take it off the template list first (a template is shared by design).")
            if self.is_running(vid) or vm["state"] == "suspended" or (self._vmdir(vid) / "ram.state.enc").exists():
                raise VMOSError("Switch the machine off completely first. A frozen machine keeps its memory, which the operator could still read.")
            if vm["name"] == SELFTEST_NAME or self.maint.busy_with(vid) or vid in self._cloning or vid in ((self.bay_hold or {}).get("vids") or ()) or (self.bay_hold or {}).get("vid") == vid:
                raise VMOSError("This machine is in use by Yado One right now. Try again in a moment.")
            if self.vuln and self.vuln.patching():
                raise VMOSError("Patches are being installed right now. Wait for them to finish, then hand the machine over.")
            if any(o["status"] in ("pending", "error", "unmapped") for o in self.index.overlay_latest(vid)):
                raise VMOSError("Files are still waiting to be written into this machine. Let them finish first, or discard them in File transfer.")
            for k in [k for k, j in self._assigning.items() if j["status"] != "copying" and time.time() - j["started"] > 3600]:
                self._assigning.pop(k)
            if sum(1 for j in self._assigning.values() if j["status"] == "copying"):
                raise VMOSError("Another machine is being handed over. Wait for it to finish; two at once would only make both slower.")
            need = 0
            for d in sorted((self._vmdir(vid)).iterdir()):
                if (d / "disk.xts").exists():
                    need += self._store(vid, d.name)._extent_bytes()
            if self._free_bytes() < need + (1 << 30):
                raise VMOSError("There isn't enough free space on the vault drive to seal a second copy of this machine while the first still exists. Free some space, or remove machines you no longer need.")
            self.admin(admin_pw, "vm.assign", vm=vid, to=who["name"], recovery=bool(recovery))
            dek = os.urandom(32)
            code, rblob = self.accounts.make_recovery(vid, dek) if recovery else (None, None)
            job = {"status": "copying", "pct": 0, "vm": vid, "to": owner, "to_name": who["name"], "error": "", "recovery_code": code, "started": time.time()}
            self._assigning[vid] = job
        threading.Thread(target=self._assign_run, args=(vid, owner, dek, rblob, job), daemon=True, name="vmos-assign").start()
        return self.assign_status(vid)

    def assign_status(self, vid, take_code=False):
        """Progress of a hand-over. The recovery code is given out once, to whoever asks for it after it is done."""
        j = self._assigning.get(vid)
        if not j:
            return None
        out = {k: v for k, v in j.items() if k != "recovery_code"}
        if j["status"] == "done" and j.get("recovery_code") and take_code:
            out["recovery_code"] = j.pop("recovery_code")
        elif j["status"] == "done":
            out["has_code"] = bool(j.get("recovery_code"))
        return out

    def assign_clear(self, vid):
        """Forget a finished (or failed) hand-over's result; a running one stays."""
        j = self._assigning.get(vid)
        if j and j["status"] != "copying":
            self._assigning.pop(vid, None)

    def _assign_run(self, vid, owner, dek, rblob, job):
        d = self._vmdir(vid)
        new, old = d.with_name(vid + ".rekey"), d.with_name(vid + ".old")
        given = False
        try:
            shutil.rmtree(new, ignore_errors=True)
            new.mkdir(parents=True)
            stores = [self._store(vid, x.name) for x in sorted(d.iterdir()) if (x / "disk.xts").exists()]
            weight = [max(1, st._extent_bytes()) for st in stores]
            tot, base = float(sum(weight)), 0.0
            for st, wt in zip(stores, weight):
                st.rekey_into(new, hkdf(dek, f"disk:{vid}:{st.name}", 64), hkdf(dek, f"mac:{vid}"), hkdf(dek, f"meta:{vid}"),
                              progress=lambda f, b=base, w=wt: job.__setitem__("pct", min(97, int((b + f * w) / tot * 100))))
                base += wt
            okey, nkey = self._vsub(vid, f"overlay:{vid}"), hkdf(dek, f"overlay:{vid}")
            if (d / "overlay").is_dir():
                (new / "overlay").mkdir()
                for o in self.index.q("SELECT path, blob FROM overlay WHERE vm_id=?", vid):
                    f = d / "overlay" / o["blob"]
                    if f.exists():
                        (new / "overlay" / o["blob"]).write_bytes(wrap(nkey, unwrap(okey, f.read_bytes(), o["path"].encode()), o["path"].encode()))
            (new / "READY").write_text(vid)
            with self.mu:
                if self.is_running(vid) or (d / "ram.state.enc").exists():
                    raise VMOSError("The machine was started while it was being sealed. Nothing was changed; switch it off and try again.")
                self.accounts.give(vid, owner, dek)                # recorded and saved first: from here on a restart finishes the swap instead of undoing it
                given = True
                if rblob:
                    self.index.x("INSERT OR REPLACE INTO keywraps(vm_id,subject,blob,created) VALUES(?,?,?,?)", vid, "recovery", rblob, time.time())
                self.index.save()
                for k in [k for k in self.stores if k[0] == vid]:
                    self.stores.pop(k).close()
                self._swap_in(vid)
                given = False                                      # done: nothing below can undo it
                self._sealed(vid)
                self.audit.log("vm.assigned", vm=vid, owner=owner, recovery=bool(rblob))
                self.index.save()
            job.update(status="done", pct=100)
        except Exception as e:
            try:
                with self.mu:
                    if given:                                      # sealed copy not in place: take the person's key back, so the machine is as it was
                        self.accounts.take_back(vid, owner)
                        self.index.x("DELETE FROM keywraps WHERE vm_id=? AND subject='recovery'", vid)
                        if not d.exists() and old.exists():
                            os.replace(old, d)
                        self.index.save()
                    if not self.accounts.keyed(vid):
                        shutil.rmtree(new, ignore_errors=True)
            except Exception:
                pass
            job.update(status="error", recovery_code=None,
                       error=str(e) if isinstance(e, VMOSError) else "The machine could not be sealed for that person. Nothing was changed. Ask your administrator to try again.")
            try:
                self.audit.log("vm.assign_failed", vm=vid, err=str(e)[:200])
            except Exception:
                pass

    def _sealed(self, vid):
        """What the operator's own records hold about a machine that has just become private: nothing."""
        for step in (lambda: self.index.replace_files(vid, []), lambda: self.index.x("DELETE FROM favorites WHERE vm_id=?", vid),
                     lambda: self.vuln and self.vuln.forget(vid)):
            try:
                step()
            except Exception:
                pass

    def _swap_in(self, vid):
        """The sealed copy replaces the machine's folder. Two renames: after the first, the old folder is parked and a restart finishes the job."""
        d = self._vmdir(vid)
        new, old = d.with_name(vid + ".rekey"), d.with_name(vid + ".old")
        shutil.rmtree(old, ignore_errors=True)
        if d.exists():
            os.replace(d, old)
        os.replace(new, d)
        (d / "READY").unlink(missing_ok=True)
        shutil.rmtree(old, ignore_errors=True)

    def _finish_handovers(self):
        """After a crash or a power cut: a hand-over whose key was saved is completed, one whose key was not is undone. Runs when the vault opens."""
        vms = self.cfg.vault_dir / "vms"
        if not vms.is_dir():
            return
        for new in sorted(vms.glob("*.rekey")):
            vid = new.name[:-6]
            try:
                if self.accounts.keyed(vid) and (new / "READY").exists():
                    self._swap_in(vid)                             # the person's key was saved, so the sealed copy is the right one
                    self._sealed(vid)
                    self.audit.log("vm.assign_finished_after_restart", vm=vid)
                else:
                    shutil.rmtree(new, ignore_errors=True)         # never recorded: the old folder is still the machine
            except Exception as e:
                self.audit.log("vm.assign_recovery_failed", vm=vid, err=str(e)[:160])
        for old in sorted(vms.glob("*.old")):
            vid = old.name[:-4]
            if (vms / vid).exists():
                shutil.rmtree(old, ignore_errors=True)
            elif not self.accounts.keyed(vid):
                os.replace(old, vms / vid)                         # parked but never replaced, and not recorded: put it back

    def key_is_loaded(self, vid):
        return vid in self.vmkeys or not self.accounts.keyed(vid)

    def unlock_vm(self, vid, uid, priv):
        """Open a machine's key for a signed-in person. Raises if the machine was never given to them."""
        with self.mu:
            dek = self.accounts.open(vid, uid, priv)
            if dek is None:
                raise VMLocked("You do not have access to this machine.")
            self.vmkeys[vid] = bytearray(dek)

    def lock_vm(self, vid):
        """Freeze the machine if it is awake, then forget its key."""
        with self.mu:
            if self.is_running(vid):
                self.suspend_active(vid)
            self._forget_key(vid)

    def _log(self, event, **detail):
        a = self.audit
        if a is not None:
            a.log(event, **detail)

    def admin(self, admin_pw, action, strict=False, **detail):
        """Check the admin password (or, with none given, this console's open admin window) and write the approval to the audit log.
        The Public Preview's console has neither: it is let through for the few actions on its own machines and phone that PREVIEW_ACTIONS names, and refused everything else."""
        if PREVIEW_CTX.get():
            if action not in PREVIEW_ACTIONS:
                self.audit.log("preview.denied", action=action)
                raise PolicyError(NOT_ALLOWED)
            self.audit.log("admin.ok", action=action, via="preview", **detail)
            return None
        try:
            key = self.vault.admin_key(admin_pw, strict=strict)
        except AuthError:
            if admin_pw:                                   # nothing typed is not a wrong guess: it only means there is no open window
                self.audit.log("admin.denied", action=action)
            raise
        self.audit.log("admin.ok", action=action, **({"via": "window"} if not admin_pw else {}), **detail)
        return key

    def _free_bytes(self):
        return shutil.disk_usage(self.cfg.vault_dir).free

    def disk_status(self):
        """How full the drive Yado One lives on is. Read-only; surfaced in /api/system/info so the console can warn before the drive fills up
        and takes things down -- which is how a runaway cloud-backup cache once filled the disk and locked the administrator out of everything."""
        u = shutil.disk_usage(self.cfg.vault_dir)
        used_pct = round(100 * u.used / u.total, 1) if u.total else 0.0
        return {"total": u.total, "free": u.free, "used_pct": used_pct,
                "warn": used_pct >= DISK_WARN_PCT, "block": used_pct >= DISK_BLOCK_PCT}

    def _guard_disk(self, what="This", need=0):
        """Refuse a space-growing operation when the drive is already near full (or would not fit `need` bytes), so a backup, a download or a new
        machine can never be the thing that fills the last of the disk. Never used to block reading, deleting or shutting anything down -- only
        operations that would make the problem worse. The console itself stays up regardless (see audit.py), so a refusal here is a clear message,
        not a lock-out."""
        s = self.disk_status()
        if s["block"] or (need and s["free"] - need < 0):
            raise VMOSError(f"{what} needs disk space, but the drive is {s['used_pct']}% full. Free some space first — old backups or unused "
                            f"installation discs are usually safe — then try again.")

    # ---- create / import / convert ---------------------------------------------------------------------------------
    def create_vm(self, name, size_gb=20, mem_mb=2048, cpus=2, iso_path=None, profile="virtio", bypass=False, firmware=None, owner=None, recovery=False, internet=True):
        """firmware: None/"auto" picks UEFI only for discs that cannot start with BIOS (newer Windows discs); "bios" or "uefi" force it."""
        with self.mu:
            if iso_path and (why := fetcher.not_installer(iso_path)):
                raise VMOSError(why)
            fw = firmware if firmware in ("bios", "uefi") else (fetcher.firmware_for(iso_path) if iso_path else "bios")
            adjusted = []
            windows = bool(iso_path and fetcher.is_windows_disc(iso_path))
            if windows:
                # A Windows installer needs a machine built for it, whatever was chosen on the screen: Windows 11 only supports UEFI firmware and wants 4 GB, 2 processors and 64 GB, and the
                # classic devices (the profile) that its installer has drivers for. The setup disc skips the TPM and Secure Boot checks, which VMOS machines cannot meet.
                if profile != "compat":
                    profile = "compat"
                    adjusted.append("the Windows device set (classic SATA disk, Intel network, standard graphics)")
                if fw != "uefi":
                    fw = "uefi"
                    adjusted.append("UEFI firmware")
                if mem_mb < 4096:
                    mem_mb = 4096
                    adjusted.append("4 GB of memory")
                if cpus < 2:
                    cpus = 2
                    adjusted.append("2 processors")
                if size_gb < 64:
                    size_gb = 64
                    adjusted.append("a 64 GB disk")
                if not bypass:
                    bypass = True
                    adjusted.append("the setup disc that skips the TPM and Secure Boot checks")
            if fw == "uefi" and not find_ovmf():
                raise VMOSError("This installer can only start with UEFI firmware, and it is not installed on this server. Run: sudo apt install ovmf   then try again.")
            size = int(size_gb * (1 << 30))
            if iso_path:
                size_needed = size + os.path.getsize(iso_path)
            else:
                size_needed = size
            if self._free_bytes() <= size_needed * 0.02:   # disks are sparse; require headroom for metadata + snapshots
                raise VMOSError("not enough free space on the vault drive")
            vid = uuid.uuid4().hex[:10]
            if not owner:
                return {**self._create_vm_body(vid, name, size, size_gb, mem_mb, cpus, iso_path, profile, bypass, fw, windows, internet), **({"adjusted": adjusted} if adjusted else {}), **({"drivers": True} if windows else {})}
            self.accounts.get(owner)                               # a machine for a person: its own random key, given to them alone
            dek = os.urandom(32)
            self.vmkeys[vid] = bytearray(dek)
            try:
                self.accounts.give(vid, owner, dek)                # recorded first, so the machine is private from its very first byte
                code = self.accounts.add_recovery(vid, dek) if recovery else None
                vm = self._create_vm_body(vid, name, size, size_gb, mem_mb, cpus, iso_path, profile, bypass, fw, windows, internet)
                self.audit.log("vm.private", vm=vid, owner=owner, recovery=bool(recovery))
                self.index.save()
                return {**vm, **({"recovery_code": code} if code else {}), **({"adjusted": adjusted} if adjusted else {}), **({"drivers": True} if windows else {})}
            except Exception:
                self._purge_vm(vid)                                # never leave a half-made private machine behind
                raise
            finally:
                self._forget_key(vid)

    def create_for_visitor(self, uid, name, size_gb, mem_mb, cpus, iso_path=None, profile="virtio", downloaded=False):
        """A machine a Public Preview visitor makes for themselves: small, with no network at all, and deleted previewer.MADE_MINUTES after it is ready (previewer.expire_made). The installer disc is
        copied in without holding the core's lock, so a visitor making a machine does not make everybody else wait. downloaded: it comes from previewer.start_download, which has already counted it."""
        pv = self.previewer
        if not pv.enabled() or uid not in pv.members():
            raise PolicyError(NOT_ALLOWED)
        size_gb, mem_mb, cpus = pv.limit_new(size_gb, mem_mb, cpus, iso_path)
        if iso_path and (why := fetcher.not_installer(iso_path)):
            raise VMOSError(why)
        with self.mu:                                          # from the count to the entry in the list in one go: two requests at once still make one machine
            if not downloaded:
                pv.room_for_one_more(uid)
            self._guard_disk("A new machine", int(size_gb * (1 << 30)) + (os.path.getsize(iso_path) if iso_path else 0))
            if not downloaded:
                pv.check_rate(uid)
            vm = self.create_vm(name.strip() or "My machine", size_gb, mem_mb, cpus, None, profile, firmware=fetcher.firmware_for(iso_path) if iso_path else None, internet=False)
            vid = vm["id"]
            pv.mark_made(vid, uid)
            if iso_path:
                self._cloning.add(vid)                         # nobody can start or delete it while its disc is copied in
        if iso_path:
            try:
                self._copy_raw(self._new_store(vid, os.path.getsize(iso_path), "cdrom"), iso_path)
                with self.mu:
                    self.index.x("UPDATE vms SET has_cdrom=1 WHERE id=?", vid)
                    pv.mark_made(vid, uid)                     # its time starts now that it can be used
            except Exception:
                self._purge_vm(vid)
                raise
            finally:
                self._cloning.discard(vid)
        self.audit.log("preview.made", vm=vid, actor=uid)
        return {**self.index.vm(vid), "preview_until": pv.until(vid)}

    def _create_vm_body(self, vid, name, size, size_gb, mem_mb, cpus, iso_path, profile, bypass, fw, windows=False, internet=True):
        with self.mu:
            self._new_store(vid, size)
            if iso_path:
                self._copy_raw(self._new_store(vid, os.path.getsize(iso_path), "cdrom"), iso_path)
            self.index.add_vm(vid, name, size, mem_mb, cpus, bool(iso_path), profile=profile if profile in ("virtio", "compat") else "virtio")
            if fw == "uefi":
                self._make_nvram(vid)
            if bypass and iso_path:                             # a second, small disc for Windows: the setup answer file that skips the hardware checks and adds the drivers (see unattend.py)
                self._make_setup_disc(vid, windows)
            if windows:                                         # every Windows machine gets the drivers disc as one more CD drive; it is fetched now if this server has not got it yet
                self.index.kv_set(f"drivers:{vid}", 1)
                self.drivers.start()
            if not internet:
                self.index.kv_set(f"offline:{vid}", 1)
            self.audit.log("vm.create", vm=vid, name=name, iso=bool(iso_path))
            self.index.save()
            return self.index.vm(vid)

    def _make_nvram(self, vid):
        """The UEFI firmware's own settings (boot entries, variables): a small encrypted store seeded from the firmware's blank template."""
        data = Path(find_ovmf()[1]).read_bytes()
        st = self._new_store(vid, -(-len(data) // SECTOR) * SECTOR, "nvram")
        st.write(0, data)
        st.flush()
        self.index.kv_set(f"uefi:{vid}", 1)

    def _make_setup_disc(self, vid, drivers=True):
        data = _unattend.build_iso(drivers)
        st = self._new_store(vid, -(-len(data) // (1 << 20)) * (1 << 20), "unattend")
        for off in range(0, len(data), 4 << 20):
            st.write(off, data[off:off + (4 << 20)])
        st.flush()
        self.index.kv_set(f"unattend:{vid}", 1)

    def _copy_raw(self, store, src, progress=None):
        h, off, total = hashlib.sha256(), 0, max(1, os.path.getsize(src))
        with open(src, "rb") as f:
            while chunk := f.read(4 << 20):
                h.update(chunk)
                if chunk.count(0) != len(chunk):
                    store.write(off, chunk)
                off += len(chunk)
                if progress:
                    progress(min(1.0, off / total))
        store.flush()
        self._verify_copy(store, src, off)
        return h.hexdigest()

    @staticmethod
    def _verify_copy(store, src, size):
        """Read the sealed copy back through the same path the machine will use and compare it with the source at the start, the end and 64 spots in between.
        A copy that does not match is worse than no copy: the machine would just say 'no bootable device'."""
        import random
        spots = list(range(0, min(size, 1 << 20), 4096)) + [max(0, size - 8192)]
        rnd = random.Random(size)
        spots += [rnd.randrange(0, max(1, size - 4096)) // 4096 * 4096 for _ in range(64)]
        with open(src, "rb") as f:
            for pos in spots:
                f.seek(pos)
                want = f.read(4096)
                if want and store.read(pos, len(want)) != want:
                    raise VMOSError(f"The sealed copy does not match the original at byte {pos}. Nothing was installed; please try again.")

    def import_image(self, src_path, name, mem_mb=2048, cpus=2, profile="virtio"):
        """Convert .img/.raw/.vmdk/.qcow2/.vhd(x)/.iso into an encrypted VMOS VM. ISOs become a read-only boot CD + blank disk."""
        src = Path(src_path)
        ext = src.suffix.lower()
        if not src.is_file():
            raise VMOSError("source image not found")
        if ext == ".iso":
            return self.create_vm(name, 20, mem_mb, cpus, iso_path=str(src), profile=profile)
        fmt = {".img": "raw", ".raw": "raw", ".vmdk": "vmdk", ".qcow2": "qcow2", ".vhd": "vpc", ".vhdx": "vhdx", ".vdi": "vdi"}.get(ext)
        if not fmt:
            raise VMOSError(f"unsupported image type {ext}")
        with self.mu:
            if fmt == "raw":
                vsize = src.stat().st_size
            else:
                info = json.loads(subprocess.run([self.cfg.qemu_img, "info", "--output=json", "-f", fmt, str(src)],
                                                 capture_output=True, text=True, check=True).stdout)
                vsize = info["virtual-size"]
            if self._free_bytes() <= vsize:               # spec: destination must exceed the uncompressed source size
                raise VMOSError("destination capacity must exceed the uncompressed source image size")
            vid = uuid.uuid4().hex[:10]
            st = self._new_store(vid, vsize)
            sha = None
            if fmt == "raw":
                sha = self._copy_raw(st, str(src))
            else:
                self.nbd.exports["import"] = Export(st)
                try:
                    subprocess.run([self.cfg.qemu_img, "convert", "-f", fmt, "-O", "raw", str(src),
                                    f"nbd+unix:///import?socket={self.nbd.path}"], check=True, capture_output=True)
                except subprocess.CalledProcessError as e:
                    self.nbd.exports.pop("import", None)
                    raise VMOSError(f"qemu-img failed: {e.stderr.decode()[:300]}")
                self.nbd.exports.pop("import", None)
                st.flush()
            self.index.add_vm(vid, name, vsize, mem_mb, cpus, profile=profile if profile in ("virtio", "compat") else "virtio")
            self.audit.log("vm.import", vm=vid, src=str(src), sha256=sha)
            self.reindex(vid)
            return self.index.vm(vid)

    def reindex(self, vid):
        if self.accounts.keyed(vid):
            return 0          # the shared search index is readable by whoever runs the server, so it never holds a private machine's files
        st = self._store(vid)
        entries = list(prefetch.scan(st)) if prefetch.available() else []
        self.index.replace_files(vid, entries)
        for o in self.index.overlay_latest(vid):             # edits the guest has not received yet must stay visible in search
            if o["kind"] == "edit" and o["status"] != "applied" and self.index.file(vid, o["path"]):
                self.index.update_file(vid, o["path"], o["size"], prefetch.extract_text(o["path"], self._read_overlay(vid, o)), o["version"])
        self.index.save()
        return len(entries)

    def _not_given(self, vid):
        """A machine the administrator gave to the Public Preview is the administrator's: the Preview sign-in may use it but never delete it, seal it to itself or rotate its restore points."""
        if PREVIEW_CTX.get() and self.previewer.is_given(vid):
            self.audit.log("preview.denied", vm=vid)
            raise PolicyError(NOT_ALLOWED)

    def give_to_preview(self, vid, admin_pw):
        """Share one of the administrator's machines with the Public Preview person: it appears in Preview's portal and console, and stays open to the administrator (it is not sealed under a key of Preview's own)."""
        with self.mu:
            vm = self.index.vm(vid)
            if self.accounts.keyed(vid):
                raise VMOSError("This machine already belongs to a person. Only they can open it, so it cannot also be given to Preview.")
            if self.previewer.until(vid):
                raise VMOSError("A Public Preview visitor made this machine, and it is deleted by itself shortly.")
            if self.domacc and self.domacc.is_bound(vid):
                raise VMOSError("This machine is a computer of the domain. Only domain users are given it.")
            if self.index.q("SELECT 1 FROM templates WHERE vm_id=?", vid):
                raise VMOSError("This machine is a template for new people. Preview would change a template everyone is built from. Make a machine from the template, and give that one.")
            if vm["name"] == SELFTEST_NAME or vid in self._cloning or vid in self._assigning:
                raise VMOSError("This machine is in use by Yado One right now. Try again in a moment.")
            if self.stor and any(a["vm"] == vid and not a.get("ro") for v in self.stor.volumes_raw() for a in v.get("attach", [])):
                raise VMOSError("This machine has an extra volume it can write to, and a volume is not put back when the machine is reset. Take the volume off it on the Storage page first.")
            self.admin(admin_pw, "vm.preview_give", vm=vid, to="Preview")
            self.previewer.give(vid)
            try:                                              # a restore point of right now, protected, so the machine can go back to it every RESET_HOURS. Without one it is not given at all
                s = self.snapshot(vid, kind="manual")
                self.protect(vid, s["id"], admin_pw, on=True)
                self.previewer.mark_given_baseline(vid, s["id"])
            except Exception as e:
                self.previewer.ungive(vid)
                self.audit.log("preview.given_no_baseline", vm=vid, why=str(e)[:160])
                raise VMOSError(f"It was not given to Preview, because the clean restore point it has to go back to could not be made: {e}") from e

    def take_from_preview(self, vid, admin_pw):
        """Take a machine back from the Public Preview. Whoever is signed in as Preview is signed out, which freezes the machine if it was awake."""
        self.admin(admin_pw, "vm.preview_take", vm=vid, to="Preview")
        return {"signed_out": self.previewer.take(vid)}

    def delete_vm(self, vid, admin_pw):
        self._not_given(vid)
        used = [r["name"] for r in self.index.q("SELECT name FROM roles WHERE template=?", vid)]
        if used:
            raise VMOSError(f"This machine is the template for the role {', '.join(used)}. Change the role first.")
        if vid in self._cloning:
            raise VMOSError("This machine is being copied right now. Try again in a few minutes.")
        self._not_busy(vid)
        self.admin(admin_pw, "vm.delete", vm=vid)
        self._purge_vm(vid)

    def _purge_vm(self, vid):
        with self.mu:
            if self.is_running(vid):
                self._halt(vid)
            for k in [k for k in self.stores if k[0] == vid]:
                self.stores.pop(k).close()
            self._forget_key(vid)
            shutil.rmtree(self._vmdir(vid), ignore_errors=True)
            self.index.delete_vm(vid)
            self.index.x("DELETE FROM kv WHERE k IN (?,?,?,?,?,?)", f"drivers:{vid}", f"display:{vid}", f"disk:{vid}", f"offline:{vid}", f"tplcopy:{vid}", f"madefrom:{vid}")
            self.index.save()
        if self.smart:
            self.smart.forget(vid)                         # no longer quarantined (its address is free for the next machine), its alerts close, what was learned about it goes
        if self.fw:
            self.fw.forget(vid)
        if self.domacc:
            self.domacc.forget_vm(vid)
        if self.database:
            self.database.vm_deleted(vid)                  # its databases are kept, closed to everyone, until they are given to another machine
        if self.stor:
            self.stor.machine_deleted(vid)                 # its volumes are kept; they are only no longer attached to it

    # ---- install disc (the installer ISO that a machine boots from the first time) ---------------------------------------
    def mark_install_disc(self, vid, title):
        with self.mu:
            self.index.kv_set(f"install:{vid}", title)
            self.index.save()

    def _eject(self, vid):
        """Remove the install disc from a machine that is powered off. The ISO's sealed copy is deleted from the vault."""
        with self.mu:
            vm = self.index.vm(vid)
            if not vm["has_cdrom"]:
                return False
            self._not_busy(vid)
            if self.is_running(vid) or vm["state"] == "suspended":
                raise VMOSError("Power the machine off first (a suspended machine cannot lose its disc). Use Shut down inside it, or Power off.")
            for disc in ("cdrom", "unattend"):                 # the installer disc and, if there is one, the Windows 11 setup disc
                st = self.stores.pop((vid, disc), None)
                if st:
                    st.close()
                shutil.rmtree(self._vmdir(vid) / disc, ignore_errors=True)
            self.index.x("UPDATE vms SET has_cdrom=0 WHERE id=?", vid)
            self.index.x("DELETE FROM kv WHERE k IN (?,?,?)", f"autoeject:{vid}", f"install:{vid}", f"unattend:{vid}")
            self.audit.log("disc.eject", vm=vid)
            self.index.save()
            return True

    def install_done(self, vid):
        """The user says the installation finished. Remove the disc now if the machine is off, otherwise the moment it powers off."""
        with self.mu:
            vm = self.index.vm(vid)
            if not vm["has_cdrom"]:
                return {"ejected": False, "pending": False}
            if self.is_running(vid) or vm["state"] == "suspended":
                self.index.kv_set(f"autoeject:{vid}", 1)
                self.index.save()
                return {"ejected": False, "pending": True}
            return {"ejected": self._eject(vid), "pending": False}

    # ---- foreground / switching ----------------------------------------------------------------------------------
    def _bay_yield(self, ok=False):
        """The security check only READS disks while it holds the machine bay for one machine. Someone who wants to start, stop or switch a machine is not made to wait for it:
        the reading stops where it is (it can be run again) and lets go, within a few seconds. Updates being installed are different: they hold the bay until they are done.
        Called before the core lock is taken, because the check may need that lock to finish."""
        h = self.bay_hold
        if ok or not h or not h.get("read"):
            return
        y = h.get("yield")
        if y:
            try:
                y(20)
            except Exception:
                pass

    def _bay_check(self, ok=False):
        h = self.bay_hold
        if h and not ok:
            if h.get("read"):
                raise VMOSError(f"The security check is still stopping what it was doing ({h['what']}). Try again in a moment.")
            raise VMOSError(f"The security check is using the machine bay right now ({h['what']}). Try again in a few minutes, when it has finished.")

    def open_vm(self, vid, actor=None, _hold_ok=False):
        """actor: the id of the signed-in person opening their own machine (from the user portal). The operator console passes none."""
        self._bay_yield(_hold_ok)
        self._write_before_start(vid, _hold_ok)
        with self.mu:
            self._bay_check(_hold_ok)
            self._not_busy(vid)
            vm = self.index.vm(vid)
            if vid in self._cloning:
                raise VMOSError("This machine is being copied right now. Try again in a few minutes.")
            if self.is_template_copy(vid):
                raise VMOSError("This is a template, not a machine to use. On the Templates page choose Make a machine, and start that.")
            if self.accounts.keyed(vid):
                if actor is None:
                    raise VMLocked(f"“{vm['name']}” belongs to a person. They open it themselves, by signing in to the user portal.")
                if actor not in self.accounts.holders(vid) or vid not in self.vmkeys:
                    raise VMLocked("You do not have access to this machine.")
            job = self.selftest_job
            if job and not job["done"] and vm["name"] != SELFTEST_NAME:      # the self-test needs the memory bay to itself
                raise VMOSError("The self-test is running. Wait a few seconds for it to finish, then open your machine.")
            if self.is_running(vid):
                self._to_front(vid)                        # it is awake already: bring it to the front
                return {"already": True}
            extra, drivers_note = self._machine_extras(vid, (self._vmdir(vid) / "ram.state.enc").exists())     # before another machine is put to sleep for this one
            vm = {**vm, **extra}
            if self.multi_on():
                self._make_room(vm)                        # several machines may be awake: is there room for this one? (it is not started, and nothing else is touched, when there is none)
            else:
                if actor is None and PREVIEW_CTX.get() and set(self.running_ids()) - self.previewer.own_ids(PREVIEW_CTX.get()):
                    raise VMOSError("Somebody else is using the server right now, and it runs one machine at a time. Please try again in a few minutes.")      # a visitor never freezes another's machine
                for other in self.running_ids():           # one at a time: the machine that is awake goes to sleep for this one
                    self.suspend_active(other, _hold_ok=True)
            xp = f"{vid}-" if self._pool else ""           # with a pool every machine has its own disks on the disk server
            exports = {f"{xp}disk0": Export(self._store(vid))}
            if vm["has_cdrom"]:
                exports[f"{xp}cdrom"] = Export(self._store(vid, "cdrom"), readonly=True)
                if self.index.kv_get(f"unattend:{vid}"):
                    exports[f"{xp}unattend"] = Export(self._store(vid, "unattend"), readonly=True)
                    vm = {**vm, "unattend": True}
            if self.index.kv_get(f"uefi:{vid}"):
                exports[f"{xp}nvram"] = Export(self._store(vid, "nvram"))
                vm = {**vm, "uefi": True}
            vols = self.stor.for_start(vid) if self.stor else []      # the volumes this machine has been given (raises, with nothing touched, if a pool is not there)
            for v in vols:
                exports[f"{xp}{v['export']}"] = Export(v["store"], readonly=v["ro"])
            if vols:
                vm = {**vm, "volumes": [{"export": v["export"], "serial": v["serial"], "ro": v["ro"]} for v in vols]}
            self._clear_exports(vid)
            self.nbd.exports.update(exports)
            ram = self._vmdir(vid) / "ram.state.enc"
            key = self._vsub(vid, f"ram:{vid}")
            kw = {}
            if self.cfg.net_mode == "tap" and self.fw and not vm.get("offline"):     # the machine's own port on its zone's network (see fw/store.py); an offline machine has none
                netdev, net_note = self.fw.attach(vid)
                kw = {"netdev": netdev, "net_note": net_note}
            try:
                info = self.runtime.start(vm, self.nbd.path, ram if ram.exists() else None, key, **kw)
            except Exception as e:
                if ram.exists():                           # a RAM image that will not resume must not brick the VM: set it aside (kept, not deleted) and cold boot
                    ram.replace(ram.with_name("ram.state.failed"))
                    try:
                        info = self.runtime.start(vm, self.nbd.path, **kw)
                        info["resume_note"] = "Its frozen memory couldn't be restored, so it started fresh from its disk. (The unreadable saved state was kept aside.)"
                    except Exception as e2:
                        self._clear_exports(vid)
                        raise self._friendly_start_error(e2, vm) from e2
                else:
                    self._clear_exports(vid)
                    raise self._friendly_start_error(e, vm) from e
            if ram.exists():
                ram.unlink()                               # single-use: resuming consumes the frozen state
            self.index.set_state(vid, "active")
            self.consoles[vid] = {"host": "127.0.0.1", "port": info.get("port") or int(str(info["vnc"]).rsplit(":", 1)[1]), "password": info["vnc_password"], "vm": vid}
            keyed = self.accounts.keyed(vid)
            if vm["name"] != SELFTEST_NAME and not keyed:    # the built-in self-test must leave no trace in the user's history
                self.index.kv_set("last_workspace", vid)
                self.index.kv_set("ever_opened", 1)
            self.audit.log("vm.open", vm=vid, resumed=info["resumed"], actor=actor or "operator")
            self.index.save()
            return {**info, "vm": vid, **({"drivers_note": drivers_note} if drivers_note else {})}

    def _machine_extras(self, vid, frozen):
        """What a machine has beyond the basics, as the runtime wants it: the Drivers Disk, the display, and whether it is cut off from every network.
        Raises (before anything else is touched) when the Drivers Disk is still being fetched or built, so a Windows installer is never started without it."""
        extra, note = {}, ""
        if self.index.kv_get(f"drivers:{vid}"):
            if self.drivers.installer_ready():
                extra["drivers"] = str(self.drivers.installer_path)
            elif self.drivers.ready():                                   # the raw download is here; the combined, self-installing disc still needs to be built from it
                if self.drivers.ibuild["state"] == "idle":
                    self.drivers.start_installer_build()
                ist = self.drivers.installer_status()
                if ist["state"] == "building":
                    raise VMOSError("Yado One is still putting together the Drivers Disk. Try again in a minute.")
                note = "The Drivers Disk could not be built (" + (ist.get("error") or "no reason given") + "), so this machine started without it. Open its settings to try again."
            elif frozen:
                raise VMOSError("This machine was frozen with the Drivers Disk attached, and the disc is missing from this server now. Download it again (Machine settings), then resume the machine.")
            else:
                if self.drivers.job["state"] == "idle":                  # never tried yet. After a failure it is not tried again here: the machine starts without it (a retry is in its settings)
                    self.drivers.start()
                st = self.drivers.status()
                if st["state"] in ("downloading", "verifying", "idle"):
                    pct = f" ({int(100 * st['got'] / st['total'])}%)" if st.get("total") else ""
                    raise VMOSError(f"Yado One is still fetching the Windows drivers{pct}. It is a one-time download of about 0.7 GB, and the machine starts as soon as the Drivers Disk is ready. Try again in a minute.")
                note = "The Windows drivers could not be downloaded (" + (st.get("error") or "no reason given") + "), so this machine started without them. Open its settings to try again."
        if self.index.kv_get(f"display:{vid}") == "virtio":
            extra["display"] = "virtio"
        if self.index.kv_get(f"disk:{vid}") == "virtio":
            extra["disk"] = "virtio"
        if self.index.kv_get(f"offline:{vid}"):
            extra["offline"] = True
        return extra, note

    def qemu_log_tail(self, vid, n=20000) -> str:
        """The end of this machine's own QEMU process output (its combined stdout and stderr), from whenever it last started. Useful when a machine
        starts and runs fine overall but something it was given -- a disc, a volume -- never actually showed up inside it: QEMU's own complaint about
        that one device lands here, not anywhere else VMOS surfaces. "" if the machine has never started, or its log cannot be read."""
        self.index.vm(vid)                                          # raises if the machine does not exist or is not visible to this account
        try:
            return (Path(self.cfg.ram_dir) / vid / "qemu.log").read_text(errors="replace")[-n:]
        except OSError:
            return ""

    def _clear_exports(self, vid=None):
        """Take a machine's disks off the disk server. With a pool each machine's disks are named after it ("<id>-disk0") and only that machine's go; otherwise all of them go.
        A disk lent to a maintenance job (names starting m-) stays: that job is changing a DIFFERENT machine."""
        mine = f"{vid}-" if vid and self._pool else None
        for k in [k for k in list(self.nbd.exports) if not k.startswith("m-") and (mine is None or k.startswith(mine))]:
            self.nbd.exports.pop(k, None)

    def _not_handing_over(self, vid):
        if (self._assigning.get(vid) or {}).get("status") == "copying":
            raise VMOSError("This machine is being handed over to a person right now. Try again when that has finished.")
        if (self._rolling.get(vid) or {}).get("status") == "running":
            raise VMOSError("This machine is being rolled back to a restore point right now. It can be started when that has finished (Restore points shows how far it has got).")

    def _not_busy(self, vid):
        self._not_handing_over(vid)
        if self.maint.busy_with(vid):
            raise VMOSError("Changes are being written into this machine's disk right now. It takes about half a minute. Try again in a moment.")

    def _friendly_start_error(self, e, vm):
        """QEMU's own messages are accurate but unreadable to most people. Say what happened and what to do."""
        m = str(e)
        if isinstance(e, FileNotFoundError):
            return VMOSError("QEMU is not installed on this server. Run:  sudo apt install qemu-system-x86")
        if "Cannot allocate memory" in m:
            _, avail = self._meminfo()
            return VMOSError(f"This server doesn't have enough free memory to start “{vm['name']}”: it needs {vm['mem'] / 1024:.1f} GB and only "
                             f"{avail / 2 ** 30:.1f} GB is free. Open the machine's settings and give it less memory (shut down other programs on the server to free more).")
        if re.search(r"/dev/kvm[^\n]*denied|denied[^\n]*/dev/kvm", m, re.I):
            return VMOSError("Yado One isn't allowed to use hardware virtualization. Run:  sudo usermod -aG kvm vmos && sudo systemctl restart vmos")
        noise = re.compile(r"falling back to tcg|Could not access KVM kernel module|failed to initialize kvm", re.I)
        detail = " ".join(l.strip() for l in m.splitlines() if l.strip() and not noise.search(l))
        return VMOSError(f"The machine could not start. {detail[:320]}")

    def suspend_active(self, vid=None, _hold_ok=False):
        """Freeze a machine's memory into the vault and switch it off. vid: which one; none means the machine in front."""
        self._bay_yield(_hold_ok)
        with self.mu:
            self._bay_check(_hold_ok)
            vid = vid or self.runtime.active
            if not vid or not self.is_running(vid):
                return None
            self._save_thumb(vid)
            self._rt(vid).freeze(self._vmdir(vid) / "ram.state.enc", self._vsub(vid, f"ram:{vid}"))
            self._after_stop(vid, "suspended")
            return vid

    def stop_active(self, vid=None, _hold_ok=False):
        """Pull the plug on a machine (what was not saved inside it is lost). vid: which one; none means the machine in front."""
        self._bay_yield(_hold_ok)
        with self.mu:
            self._bay_check(_hold_ok)
            vid = vid or self.runtime.active
            if vid and self.is_running(vid):
                self._save_thumb(vid)
                self._halt(vid)
                self._after_stop(vid, "dormant")
            return vid

    def shutdown_active(self, vid=None, timeout=45, _hold_ok=False):
        """Ask the guest to shut itself down (ACPI power button) and wait. Raises if it ignores us. vid: which one; none means the machine in front."""
        self._bay_yield(_hold_ok)
        with self.mu:
            self._bay_check(_hold_ok)
            vid = vid or self.runtime.active
            rt = self._rt(vid) if vid else None
            if rt is None:
                raise VMOSError("no machine is running")
            self._save_thumb(vid)
            rt.request_powerdown()
        end = time.time() + timeout
        while time.time() < end:
            if rt.exited():
                break
            time.sleep(0.4)
        else:
            raise VMOSError("The machine did not shut down in time. Save your work inside it and try again, or use Force power off.")
        self.reap()
        return vid

    def reap(self):
        """Notice when a guest powered itself off or crashed, and bring our state back in line."""
        with self.mu:
            if not self.index:
                return None
            dead = []
            if self._pool:
                dead = self._pool.exited_all()
            elif hasattr(self.runtime, "exited"):
                d = self.runtime.exited()
                if d:
                    dead = [(d, (getattr(self.runtime, "last_exit", None) or {}).get("code"))]
                    self.runtime.kill()
            for vid, code in dead:
                self._after_stop(vid, "dormant")
                if isinstance(code, int) and code < 0:
                    self.audit.log("vm.killed", vm=vid, signal=-code)          # not a shut down: the machine was killed from outside (usually the kernel, out of memory)
                if isinstance(code, int) and code != 0 and self.vmcare:        # a non-clean guest exit (crash, panic, OOM-kill) - a clean power-off is code 0; admin stops don't pass through reap
                    self.vmcare.note_crash(vid, code)
            for v in self.index.vms():
                if v["state"] == "active" and not self.is_running(v["id"]):
                    self.index.set_state(v["id"], "dormant")
            return dead[0][0] if dead else None

    def _after_stop(self, vid, state):
        for k, s in self.stores.items():
            if k[0] == vid:
                s.flush()
        if self._pool:
            self._pool.forget(vid)
        self._clear_exports(vid)
        self.consoles.pop(vid, None)
        self.index.set_state(vid, state)
        self.audit.log("vm.suspend" if state == "suspended" else "vm.stop", vm=vid)
        if state != "suspended":
            self._write_waiting_soon(vid)
        if state != "suspended" and self.index.kv_get(f"autoeject:{vid}"):
            try:
                self._eject(vid)
            except Exception as e:
                self.audit.log("disc.error", vm=vid, err=str(e))
        try:
            self.reindex(vid)
        except Exception as e:
            self.audit.log("index.error", vm=vid, err=str(e))
        if self.accounts.keyed(vid):
            self._forget_key(vid)                      # a private machine's key is held only while it is awake

    # ---- several machines awake at once ------------------------------------------------------------------------------
    @property
    def _pool(self):
        """The pool of running machines, or None when the runtime is a single Runtime (the older one-at-a-time way)."""
        return self.runtime if hasattr(self.runtime, "running") else None

    @property
    def console(self):
        """How to reach the screen of the machine in front."""
        return self.consoles.get(self.runtime.active)

    def running_ids(self):
        """The machines that are awake now, the one that has been awake longest first."""
        p = self._pool
        if p:
            return p.running()
        a = self.runtime.active
        return [a] if a else []

    def is_running(self, vid):
        return bool(vid) and vid in self.running_ids()

    def _rt(self, vid):
        """The Runtime of an awake machine (None when it is not awake)."""
        p = self._pool
        if p:
            return p.get(vid)
        return self.runtime if self.runtime.active == vid and vid else None

    def _halt(self, vid):
        """Pull the plug on a machine and let go of its disks and screen."""
        rt = self._rt(vid)
        if rt is not None:
            rt.stop()
        if self._pool:
            self._pool.forget(vid)
        self._clear_exports(vid)
        self.consoles.pop(vid, None)

    def _to_front(self, vid):
        if self._pool and self._pool.active != vid:
            self._pool.show(vid)

    def multi_on(self):
        """May more than one machine be awake? Yes while the server can do it (it has a pool) and the lab switch on the System page has not been turned off."""
        return bool(self._pool) and bool(self.index) and self.index.kv_get("multi:enabled", "1") != "0"

    def vnc_h264_supported(self):
        """Whether THIS server's QEMU build actually offers the Open H.264 VNC encoding. On a stock QEMU this is False,
        so the switch below is a safe no-op: machines keep the standard lossy screen path and nothing can fail to start."""
        return "h264" in vnc_h264_opts(self.cfg.qemu_bin)

    def vnc_h264_on(self):
        """Is the Open H.264 screen encoding switched on? (Off by default; only does anything where vnc_h264_supported() is True.)"""
        return bool(self.index) and self.index.kv_get("video:h264", "0") == "1"

    def _apply_vnc_h264(self):
        """Copy the stored 'video:h264' setting onto cfg, which is all build_cmd sees when it launches a machine."""
        if self.index:
            self.cfg.vnc_h264 = self.index.kv_get("video:h264", "0") == "1"
            self.cfg.vnc_h264_encoders = self.index.kv_get("video:h264_encoders", "") or ""

    def vnc_h264_status(self):
        """For the System/Developers page: whether the encoding is switched on, and whether this server's QEMU can actually do it."""
        return {"enabled": self.vnc_h264_on(), "supported": self.vnc_h264_supported(),
                "encoders": (self.index.kv_get("video:h264_encoders", "") or "") if self.index else ""}

    def set_vnc_h264(self, enabled, encoders=None):
        """Turn the Open H.264 screen encoding on or off (the Developers page, which has already authenticated the admin).
        Takes effect for machines started afterwards; a server whose QEMU does not have the encoding is unaffected either
        way (the option is only ever added when the qemu binary advertises it)."""
        with self.mu:
            self.index.kv_set("video:h264", "1" if enabled else "0")
            if encoders is not None:
                self.index.kv_set("video:h264_encoders", str(encoders).strip())
            self.index.save()
            self._apply_vnc_h264()
            return self.vnc_h264_status()

    def _awake_rows(self):
        rows = []
        for vid in self.running_ids():
            try:
                v = self.index.vm(vid)
            except KeyError:
                continue
            rt = self._rt(vid)
            rows.append({"vid": vid, "name": v["name"], "mem": int(v["mem"]), "cpus": int(v["cpus"]), "pid": getattr(getattr(rt, "proc", None), "pid", None)})
        return rows

    def _make_room(self, vm):
        """Raises NoRoom, in plain words, when the server cannot take one more machine as well (capacity.py says how that is worked out)."""
        r = _cap.check(self._awake_rows(), vm["mem"], vm["cpus"], vm["name"], self._cap_probe)
        if not r["ok"]:
            raise NoRoom(r["why"])

    def capacity(self):
        """What the System page shows about awake machines and room for more."""
        return _cap.status(self._awake_rows(), self.multi_on(), available=bool(self._pool), probe=self._cap_probe)

    def set_multi(self, enabled, admin_pw):
        """The lab switch: with it off only one machine is awake at a time, as before."""
        with self.mu:
            self.admin(admin_pw, "multi.set", enabled=bool(enabled))
            if not self._pool:
                raise VMOSError("This server cannot keep several machines awake.")
            if not enabled:
                n = len(self.running_ids())
                if n > 1:
                    raise VMOSError(f"{n} machines are awake. Suspend or turn off all but one of them first, then turn this off.")
            self.index.kv_set("multi:enabled", "1" if enabled else "0")
            self.index.save()
            return self.capacity()

    def restore_last_workspace(self):
        vid = self.index.kv_get("last_workspace")
        if not vid or self.accounts.keyed(vid):
            raise VMOSError("no previous workspace")
        return {"vm": vid, **self.open_vm(vid)}

    def cycle(self, direction=1):
        """Alt-Shift-Tab: swap foreground to the next VM."""
        vms = [v["id"] for v in self.index.vms() if not self.accounts.keyed(v["id"])]     # private machines are only opened by their owners
        if len(vms) < 2:
            raise VMOSError("need at least two VMs")
        cur = self.runtime.active
        up = [v for v in vms if self.is_running(v)]
        if self.multi_on() and len(up) >= 2:                  # several are awake: flip between those
            vms = up
        nxt = vms[(vms.index(cur) + direction) % len(vms)] if cur in vms else vms[0]
        return {"vm": nxt, **self.open_vm(nxt)}

    # ---- library, thumbnails, overview ---------------------------------------------------------------------------
    IMG_EXT = {".iso", ".img", ".raw", ".qcow2", ".vmdk", ".vhd", ".vhdx", ".vdi"}

    def image_name(self, name):
        n = os.path.basename(str(name))
        if n != name or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ \-]{0,150}", n) or Path(n).suffix.lower() not in self.IMG_EXT:
            raise VMOSError("File names may use letters, digits, spaces, dots, dashes and underscores, and must end in "
                            + ", ".join(sorted(self.IMG_EXT)))
        return n

    def lan_ip(self):
        """Best guess at this server's own address on the local network (what a nearby device would use to reach it directly, skipping any tunnel or
        reverse proxy) -- for the Image library's scp hint, where a browser upload can take a far slower path than a direct copy on the same network
        even when both ends are the same machine (e.g. a Cloudflare Tunnel's public address, looped back to its own host). Best effort: "" if it can't be read."""
        try:
            r = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            return ""
        m = re.search(r"\bsrc (\d+\.\d+\.\d+\.\d+)\b", r.stdout or "")
        return m.group(1) if m else ""

    def images_list(self):
        d = self.cfg.images_dir
        d.mkdir(parents=True, exist_ok=True)
        out = []
        for p in sorted(d.iterdir()):
            if p.is_file() and not p.name.startswith(".") and p.suffix.lower() in self.IMG_EXT:
                st = p.stat()
                row = {"name": p.name, "size": st.st_size, "mtime": st.st_mtime, "kind": "cd" if p.suffix.lower() == ".iso" else "disk"}
                if p.name == _kiosk.IMAGE:
                    row["note"] = "Yado One Kiosk Browser: a machine that shows one locked-down web browser with a fixed set of bookmarks. Give it to people with a browser-only role."
                if row["kind"] == "cd":
                    try:
                        row["warning"] = fetcher.disc_problem(p, st.st_size) or fetcher.disc_warning(p)
                    except OSError:
                        row["warning"] = ""
                out.append(row)
        return out

    def image_path(self, name):
        p = self.cfg.images_dir / self.image_name(name)
        if not p.is_file():
            raise VMOSError(f"“{name}” is not in the image library")
        return p

    def image_delete(self, name):
        self.image_path(name).unlink()
        self.audit.log("image.delete", name=name)

    def update_vm(self, vid, name=None, mem_mb=None, cpus=None, profile=None, drivers=None, display=None, internet=None, disk=None):
        """drivers: attach the Windows drivers disc (True/False). display: "std" or "virtio". disk: "std" or "virtio" -- switches a compat machine's own
        disk (and any volumes) to virtio-blk independently of its profile, so its NIC can stay put. Converting an already-installed Windows this way is
        unsafe unless the virtio-blk driver is already registered as boot-start (see the machine settings dialog for the safe order of steps) -- this
        only changes what the machine starts with, never anything inside it. internet: False cuts the machine off from every network."""
        with self.mu:
            self.index.vm(vid)
            if PREVIEW_CTX.get():
                self._visitor_limits(vid, mem_mb, cpus, {"profile": profile, "drivers": drivers, "display": display, "disk": disk, "internet": internet})
            if self.is_running(vid):
                raise VMOSError("Shut down or suspend the machine before changing its settings")
            if profile and profile not in ("virtio", "compat"):
                raise VMOSError("unknown profile")
            if display is not None and display not in ("std", "virtio"):
                raise VMOSError("unknown display")
            if disk is not None and disk not in ("std", "virtio"):
                raise VMOSError("unknown disk")
            if self.index.vm(vid)["state"] == "suspended" and (mem_mb or cpus or profile or drivers is not None or display is not None or disk is not None):
                raise VMOSError("This machine is suspended. Resume it and shut it down before changing memory, CPUs, drivers or hardware")
            self.index.update_vm(vid, name=name.strip() if name else None, mem=mem_mb, cpus=cpus, profile=profile)
            if drivers is not None:
                if drivers:
                    self.index.kv_set(f"drivers:{vid}", 1)
                    self.drivers.start()
                    self.drivers.start_installer_build()              # a head start: does nothing yet if the raw disc is not downloaded, but will be if it already is
                else:
                    self.index.kv_del(f"drivers:{vid}")
            if display is not None:
                if display == "virtio":
                    self.index.kv_set(f"display:{vid}", "virtio")
                else:
                    self.index.kv_del(f"display:{vid}")
            if disk is not None:
                if disk == "virtio":
                    self.index.kv_set(f"disk:{vid}", "virtio")
                else:
                    self.index.kv_del(f"disk:{vid}")
            if internet is not None:
                if internet:
                    self.index.kv_del(f"offline:{vid}")
                else:
                    self.index.kv_set(f"offline:{vid}", 1)
            self.audit.log("vm.update", vm=vid, name=name, mem=mem_mb, cpus=cpus, profile=profile, drivers=drivers, display=display, disk=disk, internet=internet)
            if not PREVIEW_CTX.get() and self.previewer.is_given(vid):          # the administrator's own change to a machine visitors use: a reset must not undo it
                now = self.vm_settings(vid)
                self.previewer.change_settings(vid, {k: now[k] for k, v in {"name": name, "mem": mem_mb, "cpus": cpus, "profile": profile, "drivers": drivers, "display": display, "disk": disk,
                                                                            "internet": internet}.items() if v is not None})
            self.index.save()
            return self.index.vm(vid)

    def _visitor_limits(self, vid, mem_mb, cpus, hardware):
        """A Public Preview visitor may rename the shared machine (or their own) and give it a little more or less memory and processors. The rest could stop it from starting for everybody, or open its network."""
        now, base = self.vm_settings(vid), self.previewer.settings(vid)
        if any(v is not None and v != now[k] for k, v in hardware.items()):
            raise PolicyError("In the Public Preview you can change this machine's name, memory and processors. Its hardware and network stay as they are.")
        top_mem, top_cpus = max(PREVIEW_OWN_MEM if self.previewer.until(vid) else PREVIEW_MEM, base.get("mem", 0)), max(PREVIEW_CPUS, base.get("cpus", 0))
        if (mem_mb or 0) > top_mem or (cpus or 0) > top_cpus:
            raise PolicyError(f"In the Public Preview this machine can have up to {top_mem / 1024:g} GB of memory and {top_cpus} processors.")

    def vm_settings(self, vid):
        vm = self.index.vm(vid)
        return {**{k: vm[k] for k in ("name", "mem", "cpus", "profile")}, "drivers": bool(self.index.kv_get(f"drivers:{vid}")), "display": self.index.kv_get(f"display:{vid}") or "std",
                "disk": self.index.kv_get(f"disk:{vid}") or "std", "internet": not self.index.kv_get(f"offline:{vid}")}

    def _put_settings(self, vid, s):
        self.index.update_vm(vid, **{k: s[k] for k in ("name", "mem", "cpus", "profile") if k in s})
        for k, key, on in (("drivers", "drivers", 1), ("display", "display", "virtio"), ("disk", "disk", "virtio"), ("internet", "offline", 1)):
            if k in s:
                if (not s[k]) if k == "internet" else s[k] in (True, "virtio"):
                    self.index.kv_set(f"{key}:{vid}", on)
                else:
                    self.index.kv_del(f"{key}:{vid}")

    def keep_nvram(self, vid):
        """A copy of the machine's start-up (firmware) memory, for reset_given to put back."""
        p = self._vmdir(vid) / "nvram.base.enc"
        p.unlink(missing_ok=True)
        if (self._vmdir(vid) / "nvram").is_dir():
            st = self._store(vid, "nvram")
            p.write_bytes(wrap(self._vsub(vid, f"nvram-base:{vid}"), st.read(0, st.size), b"nvram"))

    def reset_given(self, vid, sid, settings):
        """Put a machine the Public Preview shares back to exactly how it was given: disk, settings, start-up memory; and drop what visitors left around it (edits waiting to be written, files on
        their way in, the last picture of its screen, their restore points). Raises when it cannot; previewer.tick then keeps visitors out of it."""
        with self.mu:
            for o in self.index.q("SELECT blob FROM overlay WHERE vm_id=?", vid):       # before it stops: stopping is what would write them into the disk
                (self._vmdir(vid) / "overlay" / o["blob"]).unlink(missing_ok=True)
            self.index.x("DELETE FROM overlay WHERE vm_id=?", vid)
            if self.is_running(vid):
                self.stop_active(vid)
            self._can_restore(vid)
            if sid not in [s["id"] for s in self._store(vid).snaps]:
                raise VMOSError("The clean restore point it goes back to is gone.")
            now = time.time()
            job = self._rolling[vid] = {"status": "running", "vm": vid, "vm_name": self.index.vm(vid)["name"], "sid": sid, "step": "check", "done": 0, "total": 1, "pct": 0, "eta": None, "error": "",
                                        "started": now, "finished": 0, "seconds": 0, "marks": {"check": now}}        # nobody can start it meanwhile
        try:
            self._restore_now(vid, sid, lambda step, done, total: self._roll_note(job, step, done, total))
            self._store(vid).forget_after(sid)
            with self.mu:
                d = self._vmdir(vid)
                self._put_settings(vid, settings)
                self.index.kv_del(f"autoeject:{vid}")
                if (d / "nvram.base.enc").exists():
                    st, data = self._store(vid, "nvram"), unwrap(self._vsub(vid, f"nvram-base:{vid}"), (d / "nvram.base.enc").read_bytes(), b"nvram")
                    if st.read(0, st.size) != data:
                        st.write(0, data)
                        st.flush()
                (d / "thumb.enc").unlink(missing_ok=True)
                for p in (self._xfer_dir(vid), self._drop_dir(vid)):
                    shutil.rmtree(p, ignore_errors=True)
                self.index.save()
        finally:
            self._rolling.pop(vid, None)

    def _save_thumb(self, vid):
        try:
            png = self._rt(vid).screendump_png()
            (self._vmdir(vid) / "thumb.enc").write_bytes(wrap(self._vsub(vid, f"thumb:{vid}"), png, b"thumb"))
        except Exception:
            pass                                                   # a missing thumbnail must never block a suspend

    def thumbnail(self, vid, actor=None):
        if actor is None and self.accounts.keyed(vid):
            return None                                    # a private machine's picture is for its owner only
        rt = self._rt(vid)
        if rt is not None and hasattr(rt, "screendump_png"):
            try:
                return rt.screendump_png()
            except Exception:
                return None
        p = self._vmdir(vid) / "thumb.enc"
        return unwrap(self._vsub(vid, f"thumb:{vid}"), p.read_bytes(), b"thumb") if p.exists() else None

    def console_info(self, actor=None, vid=None):
        """How to reach a machine's screen: the one in front, or the one named."""
        c = self.consoles.get(vid) if vid else self.console
        if c and self.accounts.keyed(c["vm"]) and (actor is None or actor not in self.accounts.holders(c["vm"])):
            return None                                    # the screen of a private machine goes to its owner, not to the operator
        return c

    # ---- files from the person's own computer into the machine that is awake (drag and drop, or paste a copied file): see drop.py
    def _drop_dir(self, vid):
        return self.cfg.ram_dir / vid / "drop"

    def drop_target(self, actor=None, expect=None):
        """The id of the awake machine this person may send files to, or an error that says why not. expect: the machine this person woke (the portal checks it)."""
        vid = expect if (expect is not None and self.is_running(expect)) else self.runtime.active     # the machine this person woke; or, for the operator, the one in front
        if not vid or not self.is_running(vid):
            raise VMOSError("No machine is awake, so there is nowhere to send the files. Start one first.")
        info = self.console_info(actor=actor, vid=vid)
        if not info or info["vm"] != vid or (expect is not None and expect != vid):
            raise VMOSError("That machine belongs to someone else, so files cannot be sent to it from here.")
        if not hasattr(self._rt(vid), "drop_attach"):
            raise VMOSError("This server cannot plug a drive into the machine.")
        return vid

    def drop_path(self, batch, name, want=0, actor=None, expect=None):
        """Where to write one incoming file of a drop. Checks the person may, the name, how many files so far and that RAM can hold it."""
        if not re.fullmatch(r"[0-9a-f]{8,32}", batch or ""):
            raise VMOSError("That is not a valid transfer.")
        vid = self.drop_target(actor, expect)
        d = self._drop_dir(vid) / "in" / batch
        d.mkdir(parents=True, exist_ok=True)
        have = [f for f in d.iterdir() if f.is_file()]
        if len(have) >= _drop.MAX_FILES:
            raise VMOSError(f"A drop holds up to {_drop.MAX_FILES} files. Put the rest in a folder and send it as a zip file.")
        cap = self.cfg.max_drop_mb << 20
        used = sum(f.stat().st_size for f in d.iterdir() if f.is_file())
        if want and used + want > cap:
            raise VMOSError(f"That is more than the {self.cfg.max_drop_mb} MB Yado One sends into a machine at once. Send fewer files at a time, or put big ones in the image library instead.")
        total, avail = self._meminfo()
        if avail and (used + want) * 2 + (256 << 20) > avail:
            raise VMOSError("The server does not have enough free memory to hold those files while it makes the drive (they are kept in memory, never on disk).")
        return d / f"{len(have):03d}.part", cap - used

    def drop_finish(self, batch, names, actor=None, expect=None):
        """Puts what has arrived into the awake machine: the files are made into a disc and plugged in as a USB CD drive. names: the name each file should have, in the order it was sent."""
        if not re.fullmatch(r"[0-9a-f]{8,32}", batch or ""):
            raise VMOSError("That is not a valid transfer.")
        vid = self.drop_target(actor, expect)
        base = self._drop_dir(vid)
        d = base / "in" / batch
        parts = sorted(d.glob("*.part")) if d.is_dir() else []
        if not parts or len(parts) != len(names):
            shutil.rmtree(d, ignore_errors=True)
            raise VMOSError("The files did not all arrive. Try again.")
        shown = _drop.unique_names(names)
        try:
            digests = []
            for p in parts:
                h = hashlib.sha256()
                with open(p, "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        h.update(chunk)
                digests.append(h.hexdigest())
            iso = base / f"disc-{uuid.uuid4().hex[:8]}.iso"
            try:
                files = _drop.build_disc(list(zip(shown, parts)), iso)
            except Exception:
                iso.unlink(missing_ok=True)
                raise
        finally:
            shutil.rmtree(d, ignore_errors=True)               # the loose files are not needed any more: they are in the machine, or the disc holds them
        with self.mu:
            rt = self._rt(vid)
            if rt is None:
                iso.unlink(missing_ok=True)
                raise VMOSError("The machine stopped before the files could be plugged in.")
            try:
                rt.drop_attach(iso)
            except Exception as e:
                iso.unlink(missing_ok=True)
                raise VMOSError(f"The files could not be plugged into the machine: {e}")
        for p in base.glob("disc-*.iso"):
            if p != iso:
                p.unlink(missing_ok=True)
        self.audit.log("drop.files", vm=vid, actor=actor, count=len(files), bytes=sum(s for _, s in files),
                       files=[{"name": n, "bytes": s, "sha256": h} for (n, s), h in zip(files, digests)][:50])
        return {"vm": vid, "drive": _drop.LABEL, "files": [{"name": n, "size": s} for n, s in files]}

    def drop_cancel(self, batch, actor=None, expect=None):
        if re.fullmatch(r"[0-9a-f]{8,32}", batch or ""):
            vid = expect if expect is not None else self.runtime.active
            if vid:
                shutil.rmtree(self._drop_dir(vid) / "in" / batch, ignore_errors=True)

    # ---- File transfer: browse a machine's disk, upload into a folder, download a file. Nothing is installed in the machine --------------------------------
    def _disk(self, vid):
        self._not_private(vid)
        if not any(v["id"] == vid for v in self.index.vms()):
            raise VMOSError("There is no such machine.")
        if not prefetch.available():
            raise VMOSError("This server cannot read machine disks (the pytsk3 package is missing).")
        return self._store(vid)

    def fs_volumes(self, vid):
        try:
            vols = prefetch.volumes(self._disk(vid))
        except prefetch.DiskError as e:
            raise VMOSError(str(e))
        why = self.maint.problem()
        return {"volumes": vols, "state": self.maint.cold(vid) or "off", "can_write": not why, "why": why}

    def fs_list(self, vid, volume, path="/"):
        try:
            return prefetch.list_dir(self._disk(vid), volume, path)
        except prefetch.DiskError as e:
            raise VMOSError(str(e))

    def fs_open(self, vid, volume, path, actor=None):
        """(file name, size, chunks) of one file on the machine's disk, for downloading. The download is recorded."""
        try:
            size, chunks = prefetch.open_path(self._disk(vid), volume, path)
        except prefetch.DiskError as e:
            raise VMOSError(str(e))
        name = prefetch.clean_path(path).rsplit("/", 1)[-1] or "file"
        self.audit.log("file.download", vm=vid, volume=volume, path=prefetch.clean_path(path), bytes=size, actor=actor)
        return name, size, chunks

    def _xfer_dir(self, vid):
        return self.cfg.ram_dir / vid / "xfer" / "in"

    def xfer_path(self, vid, batch, want=0):
        """Where to write one incoming file of an upload. Checks the machine, how many files so far, the size, and that RAM can hold it."""
        if not re.fullmatch(r"[0-9a-f]{8,32}", batch or ""):
            raise VMOSError("That is not a valid transfer.")
        self._disk(vid)
        root = self._xfer_dir(vid)
        if root.is_dir():
            for old in root.iterdir():                          # an upload someone walked away from
                if old.is_dir() and time.time() - old.stat().st_mtime > 3600:
                    shutil.rmtree(old, ignore_errors=True)
        d = root / batch
        d.mkdir(parents=True, exist_ok=True)
        have = [f for f in d.iterdir() if f.is_file()]
        if len(have) >= _drop.MAX_FILES:
            raise VMOSError(f"One upload holds up to {_drop.MAX_FILES} files. Send the rest in a second upload, or as a zip file.")
        cap = self.cfg.max_upload_mb << 20
        used = sum(f.stat().st_size for f in have)
        if want and used + want > cap:
            raise VMOSError(f"That is more than the {self.cfg.max_upload_mb} MB Yado One puts into a machine at once. Upload fewer files at a time.")
        total, avail = self._meminfo()
        if avail and (used + want) * 3 + (256 << 20) > avail:
            raise VMOSError("The server does not have enough free memory to hold those files until they are written (they are kept in memory, never on the server's disk, while they wait).")
        return d / f"{len(have):03d}.part", cap - used

    def xfer_cancel(self, vid, batch):
        if re.fullmatch(r"[0-9a-f]{8,32}", batch or ""):
            shutil.rmtree(self._xfer_dir(vid) / batch, ignore_errors=True)

    def xfer_finish(self, vid, batch, volume, folder, names, replace, admin_pw, actor=None):
        """Queues what has arrived to be written into `folder` of the chosen volume, once the machine is switched off. names: one per file, in the order sent.
        A name that is already taken in the folder gets a number added, unless replace is set."""
        if not re.fullmatch(r"[0-9a-f]{8,32}", batch or ""):
            raise VMOSError("That is not a valid transfer.")
        store = self._disk(vid)
        d = self._xfer_dir(vid) / batch
        parts = sorted(d.glob("*.part")) if d.is_dir() else []
        if not parts or len(parts) != len(names):
            shutil.rmtree(d, ignore_errors=True)
            raise VMOSError("The files did not all arrive. Try again.")
        try:
            vol = next((v for v in prefetch.volumes(store) if v["id"] == str(volume)), None)
            if not vol:
                raise VMOSError("That volume is not on this machine's disk.")
            if not vol["writable"]:
                raise VMOSError(f"Yado One cannot write into this kind of volume ({vol['type'] or 'unknown'}), or cannot tell which volume it is.")
            folder = prefetch.clean_path(folder)
            taken = {e["name"].lower() for e in prefetch.list_dir(store, volume, folder)["entries"]}
        except prefetch.DiskError as e:
            shutil.rmtree(d, ignore_errors=True)
            raise VMOSError(str(e))
        self.admin(admin_pw, "file.upload", vm=vid, volume=str(volume), folder=folder, count=len(parts))
        waiting = {o["rel"] for o in self.index.overlay_latest(vid) if o["kind"] == "edit" and o["fsid"] == vol["fsid"] and o["status"] in ("pending", "error", "unmapped")}
        queued, shown = [], []
        try:
            for part, raw in zip(parts, names):
                name = _drop.clean_name(raw)
                if not replace:
                    n, final = 1, name
                    while final.lower() in taken or (folder.rstrip("/") + "/" + final) in waiting:
                        n += 1
                        final = _drop.numbered(name, n)
                    name = final
                taken.add(name.lower())
                rel = folder.rstrip("/") + "/" + name
                data = part.read_bytes()
                self._put_overlay(vid, vol["prefix"] + rel, data, kind="edit", base_sha="", fsid=vol["fsid"], rel=rel)
                queued.append((name, len(data), hashlib.sha256(data).hexdigest()))
                shown.append({"name": name, "size": len(data)})
        finally:
            shutil.rmtree(d, ignore_errors=True)              # the loose copies are not needed: what waits is sealed in the vault
        self.index.save()
        self.audit.log("file.upload", vm=vid, actor=actor, volume=str(volume), folder=folder, replace=bool(replace), count=len(queued), bytes=sum(s for _, s, _ in queued),
                       files=[{"name": n, "bytes": s, "sha256": h} for n, s, h in queued][:50])
        return {"files": shown, "folder": folder, "delivery": self._delivery_note(vid)}

    @staticmethod
    def _meminfo():
        try:
            m = {l.split(":")[0]: int(l.split()[1]) * 1024 for l in open("/proc/meminfo")}
            return m.get("MemTotal", 0), m.get("MemAvailable", 0)
        except OSError:
            return 0, 0

    def overview(self):
        total, avail = self._meminfo()
        du = shutil.disk_usage(self.cfg.vault_dir)
        vms = [v for v in self.index.vms() if not self.is_template_copy(v["id"])]
        return {"machines": len(vms), "active": self.runtime.active, "awake": self.running_ids(), "disk_free": du.free, "disk_total": du.total,
                "ram_total": total, "ram_available": avail, "library": len(self.images_list()),
                "last_backup": float(self.index.kv_get("last_backup", 0)) or None, "version": __import__("vmos").__version__,
                "pending_edits": len([o for o in self.index.overlay_all_latest() if o["status"] in ("pending", "conflict", "unmapped", "error")]),
                "kvm": os.path.exists("/dev/kvm"), "cpus": os.cpu_count() or 2}

    def _perf_machines(self):
        """The awake machines as the Performance page names them: {pid of a QEMU: {name, given, cpus}}."""
        out = {}
        if not self.index:
            return out
        for r in self._awake_rows():
            if r["pid"]:
                out[r["pid"]] = {"name": r["name"], "given": r["mem"] << 20, "cpus": r["cpus"]}
        return out

    def cpu_cores(self):
        """Each logical core's busy percent, read fresh right now (see Perf.cores_now), expanded into mCores -- a real logical core cannot be
        measured in anything finer than its own one number, so each of its MCORES_PER_CORE mCores is shown exactly as busy as the whole core is.
        For the Performance page's own fast poll of just its processor grid, separate from the slower, fuller /api/performance used for everything else."""
        return {"mcores": [v for v in self.perf.cores_now() for _ in range(MCORES_PER_CORE)]}

    def performance(self, since=0.0):
        """How busy the server is: each core, the memory and who holds it, and the readings since `since` (see perf.py). Yado One's own row
        there gets the file index's own footprint added, since that's the one thing /proc cannot say anything about on its own. cpu["mcores"] is
        cpu["cores"] (one real reading per logical core) expanded the same way as cpu_cores() above, for the processor grid, which draws in mCores
        now, not logical cores; cpu["cores"]/["count"] are kept as they were, in real logical-core terms, for the header line above the grid."""
        v = self.perf.view(os.getpid(), self._perf_machines(), since, index=self.index.stats() if self.index else None)
        v["cpu"]["mcores"] = [c for c in v["cpu"]["cores"] for _ in range(MCORES_PER_CORE)]
        return v

    def journey(self):
        vms = self.index.vms()
        manual = False
        for v in vms:
            try:
                manual = manual or any(s["kind"] == "manual" for s in self._store(v["id"]).snaps)
            except Exception:
                pass
        try:
            checked = bool(self.vuln and self.vuln.db.meta("last_check", 0))
        except Exception:
            checked = False
        return {"machine": bool(vms), "started": bool(self.index.kv_get("ever_opened")), "checked": checked,
                "restore_point": manual, "backup": bool(self.index.kv_get("last_backup"))}

    def delete_system_backup(self, admin_pw, name):
        """Delete one local system backup set by hand, keeping the rest restorable. Backups are incremental, so a set that is not the newest is
        depended on by the one just newer than it; deleting it merges it UP into that newer set first (the same fold the weekly tidy uses), so
        the chain stays whole. The newest set has nothing depending on it, so it is simply removed. The admin password is required, and the fold
        lock is held so this never races the weekly tidy or an archive."""
        self.admin(admin_pw, "backup.delete")
        with self._tidy_mu:
            sets = _backups.list_sets(self.cfg.backup_dir)              # oldest first
            i = next((k for k, s in enumerate(sets) if s["name"] == name), None)
            if i is None:
                raise VMOSError("That backup is no longer here.")
            target = sets[i]
            if i == len(sets) - 1:                                      # the newest: nothing is a diff on top of it, so just remove it
                freed = _backups.tree_bytes(target["path"])
                shutil.rmtree(target["path"])
            else:                                                       # an older set: merge it into the next-newer one, which depends on it, then it is gone
                r = _backups.fold(sets[i + 1], [target], free=self._free_bytes)
                if r.get("skipped"):
                    raise VMOSError(f"Couldn't delete that backup: {r['skipped']}. Free some disk space and try again.")
                freed = r.get("freed", 0)
            if self.audit:
                self.audit.log("backup.deleted", name=name, freed=freed)
            return {"freed": freed}

    def backups_list(self):
        """Newest first. "complete" is false for a set that was interrupted: it is no restore point, and it is folded into the next set the next timebackups are tidied."""
        out = []
        if self.cfg.backup_dir.exists():
            for b in reversed(_backups.list_sets(self.cfg.backup_dir, sizes=True)):
                out.append({"name": b["name"], "size": b["bytes"], "mtime": b["time"], "complete": b["complete"]})
        return out

    # deploy/preflight.sh's own documented minimums for this server are 8 GB of memory and 30 GB of free disk (on top of which
    # capacity.py always reserves at least 1.5 GiB, or 12% of memory, for the host itself before any machine runs). These numbers,
    # recommended to someone rebuilding from nothing in the DR runbook PDF below, are comfortably above that floor -- per "more
    # than is required is always better" -- rather than the bare minimum, which would leave no headroom for the machines rebuilt
    # on top of it.
    DR_MEM_GB, DR_DISK_GB, DR_CORES = 16, 100, 4

    def email_dr_runbook(self, admin_pw, to):
        """Builds the same disaster-recovery PDF as the "YadoOne System Backup and DR" card's "Email terminal command for DR use"
        button, from this server's own local backup chain right now, and e-mails it to `to` -- so whoever receives it has the
        exact commands to rebuild this server from a bare machine and restore it, even if they cannot sign in to it at all.
        Needs the admin password, the same as any action that sends something of this server's outside it."""
        self.admin(admin_pw, "backup.dr_runbook_emailed", to=to)
        sets = self.backups_list()                               # newest first
        chain = _backups.restore_chain(list(reversed(sets)))
        dest = next((d for d in self.archive_destinations() if d["selected"]), None)
        pdf = _drrunbook.build_pdf(chain, sets, dest, self.DR_MEM_GB, self.DR_DISK_GB, self.DR_CORES)
        try:
            self.mail.send(to, "Yado One disaster recovery runbook",
                            "Attached is the disaster recovery runbook for this Yado One server: step-by-step commands to "
                            "rebuild it from a bare machine and restore your most recent backup, for whenever you cannot "
                            "sign in to it directly. Keep it somewhere you can still reach if this server is unreachable.",
                            attachment=("Yado One disaster recovery runbook.pdf", "application/pdf", pdf))
        except MailError as e:
            raise VMOSError(str(e)) from None

    def tidy_backups(self, now=None):
        """Keep the last backup_keep_days days of backup sets: fold older ones (and interrupted ones) into the oldest set that stays. Only files in the backup folder are touched; nothing
        here needs the vault, so it can run while the site is in use. Returns what was done."""
        d = self.cfg.backup_dir
        if not d.exists():
            return {"removed": [], "folded": 0, "freed": 0, "skipped": ""}
        r = _backups.tidy(d, time.time() if now is None else now, self.cfg.backup_keep_days, _backups.backup_free(d))
        if r["removed"] or r["skipped"]:
            self.audit.log("backup.tidied", removed=len(r["removed"]), freed=r["freed"], skipped=r["skipped"], keep_days=self.cfg.backup_keep_days)
        return r

    def _tidy_in_background(self):
        """One tidy at a time, off the scheduler's thread: folding the oldest set into the next one reads and writes a whole disk's worth of data."""
        if not self._tidy_mu.acquire(blocking=False):
            return
        def run():
            try:
                self.tidy_backups()
            except Exception as e:
                if self.audit:
                    self.audit.log("backup.tidy_failed", err=str(e)[:300])
            finally:
                self._tidy_mu.release()
        threading.Thread(target=run, name="backup-tidy", daemon=True).start()

    # ---- Archive Backups: once a month, bundle the (now small, VM-free) weekly backup folder and move it off this server ------------------------
    def vmbk_uncovered_machines(self) -> list[str]:
        """Names of machines with no VM Backup & Disaster Recovery coverage at all -- enrolled in no plan, or a plan with no destination set.
        Since the weekly backup no longer copies any machine's disk, a machine listed here has no backup of its own anywhere. Shown as a banner
        on "Passwords & backups", not acted on automatically (the administrator chose "warn, don't block")."""
        plan = self.vmbk.plan_get() if self.vmbk else {}
        covered = set(plan.get("machines") or []) if plan.get("destination") else set()
        return [vm["name"] for vm in self.index.vms() if vm["id"] not in covered]

    def _archive_dest_root(self, dest_id: str) -> Path:
        """The folder an archive is written into for a given destination id, the same way vmbackupsvc resolves one (a pool, a connection, or
        "system" for this server's own vault folder -- offered mainly for a Hot Staging Zone / a server with no Storage set up yet)."""
        if dest_id == "system":
            return self.cfg.vault_dir / "backuparchives"
        for p in self.stor.pools(system=True):
            if p["id"] == dest_id and p.get("kind") != "network":
                return Path(_storcmds.mount_of(dest_id)) / "backuparchives"
        for c in self.stor.conns_raw():
            if c["id"] == dest_id:
                return Path(c["mount"]) / "backuparchives"
        raise VMOSError("That storage destination no longer exists.")

    def archive_destinations(self) -> list[dict]:
        """The same destination picker VM Backup & Disaster Recovery offers (a pool, a NAS connection, a cloud connection), but for Archive
        Backups' own single choice rather than vmbk's multi-destination opt-in list."""
        chosen = self.index.kv_get("archive:dest", "")
        pools = [p for p in self.stor.pools(system=True) if p.get("kind") != "network"]
        rows = _vmbackup.destination_list(pools, self.stor.conns_raw(), {chosen} if chosen else set())
        return [{**{k: v for k, v in r.items() if k != "allowed"}, "selected": r["id"] == chosen} for r in rows]

    def archive_destination_set(self, admin_pw, dest_id: str):
        if dest_id:
            row = next((d for d in self.archive_destinations() if d["id"] == dest_id), None)
            if row is None:
                raise VMOSError("That storage destination no longer exists.")
            if not row["eligible"]:
                raise VMOSError(row["why_not"] or "That destination cannot be used.")
        self.admin(admin_pw, "backuparchive.destination", destination=dest_id or "(none)")
        self.index.kv_set("archive:dest", dest_id)
        self.index.save()

    def archive_status(self) -> dict:
        now = time.time()
        last = float(self.index.kv_get("archive:last", 0))
        prompted = float(self.index.kv_get("archive:cleanup_prompt", 0))
        job = {k: v for k, v in self._archive_job.items() if k != "_progress"}
        progress = self._archive_job.get("_progress")
        if job["status"] in ("running", "cancelling") and progress is not None:
            done, total = progress.snapshot()
            job["bytes_done"], job["bytes_total"] = done, total
            job["pct"] = min(99, round(done * 100 / total)) if total else None
        else:
            job["pct"] = None
        job["running"] = job["status"] in ("running", "cancelling")       # kept for anything still reading the old shape
        return {
            "destination": self.index.kv_get("archive:dest", ""),
            "last": last,
            "due": _archive.due(last, now, _archive.DEFAULT_ARCHIVE_INTERVAL_DAYS),
            "cleanup_due": _archive.due(prompted or last, now, _archive.DEFAULT_REMINDER_INTERVAL_DAYS),
            "uncovered": self.vmbk_uncovered_machines(),
            "job": job,
        }

    def archive_cleanup_ack(self):
        """The administrator saw the "time to clean up old archives" reminder; don't show it again for another 3 months (or until the next archive, if that is sooner)."""
        self.index.kv_set("archive:cleanup_prompt", time.time())
        self.index.save()

    def archive_now(self, dest_id=None, source="manual", progress=None) -> dict:
        """The work itself: tar the (now VM-free) weekly backup folder, encrypt it with this vault's own fixed archive key, write it to the chosen
        destination as "YadoOne Backup_<when>.yobk", then clear the local sets that went into it -- freeing the space is the whole point. Shares
        _tidy_mu with tidy_backups() since both read and rewrite the same backup_dir; only one of either runs at a time.

        progress, if given, is a vmbackup.Progress: pack_archive sizes it from the built tar's own size, so the caller (archive_run) can show a
        percentage while this runs. If progress.cancel() is called meanwhile, pack_encrypted raises BackupCancelled from inside the chunk loop --
        the except BaseException just below discards the half-written file at the destination exactly as any other failure here would, so
        cancelling an archive already cleans up after itself with no extra code."""
        dest_id = dest_id or self.index.kv_get("archive:dest", "")
        if not dest_id:
            raise VMOSError("Choose a storage destination for archived backups first.")
        if not self._tidy_mu.acquire(blocking=False):
            raise VMOSError("Backups are being tidied right now; try again in a moment.")
        try:
            sets = [s for s in _backups.list_sets(self.cfg.backup_dir) if s["complete"]]
            if not sets:
                raise VMOSError("There is nothing finished to archive yet.")
            self._guard_disk("Archiving backups")   # a cloud archive is staged through this server's upload cache before the local copy is cleared, so it briefly grows the disk: don't start one with no room to stage it
            root = self._archive_dest_root(dest_id)
            root.mkdir(parents=True, exist_ok=True)
            name = _archive.archive_filename(time.time())
            key = self.vault.subkey("backup-archive")
            tmp = root / f".{name}.tmp"
            try:
                _archive.pack_archive(self.cfg.backup_dir, tmp, key, progress=progress)
                os.replace(tmp, root / name)
                # The archive is encrypted with a key derived from this server's master key, and the key's wrapped form lives in the vault header --
                # which is inside the archive, so the archive alone cannot be opened from nothing. Write that header (not secret: the master key in it
                # is wrapped by the volume password, and the same header already travels inside every backup set) in the clear beside the archive, so a
                # bare machine with only the cloud copy can rebuild from it (vmos restore-archive). See drrunbook.py's cloud DR steps.
                shutil.copy2(self.vault.hp, root / (name + ".header.json"))
            except BaseException:
                for p in (tmp, root / name, root / (name + ".header.json")):
                    try:
                        p.unlink(missing_ok=True)
                    except OSError:
                        pass
                raise
            for s in sets:
                shutil.rmtree(s["path"], ignore_errors=True)
        finally:
            self._tidy_mu.release()
        with self.mu:
            self.index.kv_set("archive:last", time.time())
            self.index.save()
        self.audit.log("backuparchive.done", name=name, destination=dest_id, sets=len(sets), source=source)
        return {"name": name, "sets": len(sets)}

    def archive_run(self, admin_pw) -> dict:
        """"Archive now": checked synchronously (so a wrong password fails right away), then run on its own thread, since copying to a NAS or the
        cloud can take a while. archive_status()["job"] is how the page watches it finish, and shows a percentage while it runs (see
        vmbackup.Progress). archive_cancel() stops it early."""
        dest_id = self.index.kv_get("archive:dest", "")
        if not dest_id:
            raise VMOSError("Choose a storage destination for archived backups first.")
        self.admin(admin_pw, "backuparchive.run", destination=dest_id)
        if self._archive_job["status"] in ("running", "cancelling"):
            raise VMOSError("An archive is already being made.")
        progress = _vmbackup.Progress()
        self._archive_job = {"status": "running", "error": "", "name": "", "started": time.time(), "finished": 0.0, "_progress": progress}
        def run():
            try:
                r = self.archive_now(dest_id, source="manual", progress=progress)
                self._archive_job.update(name=r["name"], status="done")
            except _vmbackup.BackupCancelled:
                self._archive_job["status"] = "cancelled"
                self.audit.log("backuparchive.cancelled", destination=dest_id)
            except Exception as e:
                self._archive_job["status"] = "error"
                self._archive_job["error"] = str(e)[:300]
                if self.audit:
                    self.audit.log("backuparchive.failed", destination=dest_id, err=str(e)[:300])
            finally:
                self._archive_job["finished"] = time.time()
        threading.Thread(target=run, name="backup-archive", daemon=True).start()
        return {k: v for k, v in self._archive_job.items() if k != "_progress"}

    def archive_cancel(self, admin_pw) -> None:
        """Stops an in-progress "Archive now" as soon as the chunk it is in the middle of finishes, and discards the partial archive at its
        destination (e.g. Dropbox) -- see Progress.update and archive_now's own cleanup, above. Nothing already archived is touched."""
        if self._archive_job["status"] != "running":
            raise VMOSError("No archive is running right now.")
        self.admin(admin_pw, "backuparchive.cancel")
        self._archive_job["status"] = "cancelling"
        self._archive_job["_progress"].cancel()

    def _scheduled_archive(self, now) -> bool:
        """Ticked from _scheduler() alongside _scheduled_backup(): the same "due once a month, and don't retry for six hours after a failed try"
        shape, not folded into the Jobs catalog (which is for day-of-week/time-of-day jobs, not a fixed interval tied to the vault's own records)."""
        with self.mu:
            dest_id = self.index.kv_get("archive:dest", "")
            if not dest_id:
                return False
            last = float(self.index.kv_get("archive:last", 0))
            tried = float(self.index.kv_get("archive:try", 0))
            if not _archive.due(last, now, _archive.DEFAULT_ARCHIVE_INTERVAL_DAYS) or (tried and now - tried <= 6 * 3600):
                return False
            self.index.kv_set("archive:try", now)
            self.index.save()
        try:
            self.archive_now(dest_id, source="schedule")
        except VMOSError as e:
            self.audit.log("backuparchive.skipped", why=str(e)[:300])
            return False
        return True

    def archive_list(self, admin_pw) -> list[dict]:
        """The archives sitting at the chosen destination right now -- only ones named the way we name them (is_archive_filename), so a folder
        that holds other things of its own is never touched."""
        dest_id = self.index.kv_get("archive:dest", "")
        if not dest_id:
            return []
        self.admin(admin_pw, "backuparchive.list", destination=dest_id)
        root = self._archive_dest_root(dest_id)
        out = []
        try:
            for e in os.scandir(root):
                if e.is_file(follow_symlinks=False) and _archive.is_archive_filename(e.name):
                    st = e.stat()
                    out.append({"name": e.name, "size": st.st_size, "mtime": st.st_mtime})
        except OSError:
            pass
        return sorted(out, key=lambda r: r["mtime"], reverse=True)

    def archive_delete(self, admin_pw, name: str):
        if not _archive.is_archive_filename(name):
            raise VMOSError("That is not an archive name.")
        dest_id = self.index.kv_get("archive:dest", "")
        if not dest_id:
            raise VMOSError("No storage destination is set.")
        self.admin(admin_pw, "backuparchive.delete", destination=dest_id, name=name)
        p = self._archive_dest_root(dest_id) / name
        try:
            p.unlink()
        except FileNotFoundError:
            pass
        self.audit.log("backuparchive.deleted", destination=dest_id, name=name)

    # ---- restoring Yado One itself from a vault-level backup (local or archived) -----------------------------------------------------------
    def _clean_restore_stage(self):
        root = Path(self.cfg.vault_dir) / "restore-stage"
        try:
            cutoff = time.time() - 3600
            for p in root.iterdir():
                if p.is_dir() and p.stat().st_mtime < cutoff:
                    shutil.rmtree(p, ignore_errors=True)
        except OSError:
            pass

    def archive_restore_sources(self, admin_pw) -> dict:
        """Every vault-level restore point this server knows about right now: weekly backup sets still sitting locally, and the archives waiting
        at the Archive Backups destination (if one is set). The restore wizard lets the administrator choose either; a remote one is downloaded
        and opened with archive_restore_stage() first."""
        self.admin(admin_pw, "backuparchive.restore.browse")
        local = [{"name": s["name"], "time": s["time"]} for s in _backups.list_sets(self.cfg.backup_dir) if s["complete"]]
        try:
            remote = [{"name": a["name"], "time": a["mtime"]} for a in self.archive_list(admin_pw)]
        except VMOSError:
            remote = []
        return {"local": sorted(local, key=lambda s: s["time"], reverse=True), "remote": remote}

    def archive_restore_stage(self, admin_pw, name: str) -> dict:
        """Download one remote archive and decrypt it into a scratch folder under the vault, so the sets inside it can be browsed and restored from
        exactly like a local one. Needs only the admin password: the archive's own key is this vault's own (already unlocked); the volume password
        of the server that MADE the chosen set is asked for next, to open that set itself (archive_restore_check)."""
        if not _archive.is_archive_filename(name):
            raise VMOSError("That is not an archive name.")
        dest_id = self.index.kv_get("archive:dest", "")
        if not dest_id:
            raise VMOSError("No storage destination is set.")
        self.admin(admin_pw, "backuparchive.restore.stage", name=name)
        src = self._archive_dest_root(dest_id) / name
        if not src.is_file():
            raise VMOSError("That archive could not be found at the destination any more.")
        self._clean_restore_stage()
        stage = Path(self.cfg.vault_dir) / "restore-stage" / uuid.uuid4().hex
        key = self.vault.subkey("backup-archive")
        try:
            _archive.unpack_archive(src, stage, key)
        except _archive.VMBackupError as e:
            shutil.rmtree(stage, ignore_errors=True)
            raise VMOSError(str(e)) from None
        sets = [{"name": s["name"], "time": s["time"]} for s in _backups.list_sets(stage) if s["complete"]]
        if not sets:
            shutil.rmtree(stage, ignore_errors=True)
            raise VMOSError("That archive holds nothing that can be restored.")
        self.audit.log("backuparchive.restore.staged", name=name, sets=len(sets))
        return {"stage": stage.name, "sets": sorted(sets, key=lambda s: s["time"], reverse=True)}

    def _prune_overlays(self) -> dict:
        """Best-practice housekeeping for the file index: an edited file's queued write is only ever read back by its latest, still-pending row
        (index.overlay_latest/overlay_pending), so once a newer edit has replaced one, or it has already been written into its machine's disk,
        the old row -- and the small encrypted file on disk that held its own copy of the data -- serve no further purpose. Removes both, then
        reclaims the space that would otherwise sit unused in the in-memory index. Safe to run at any time, awake machines included: it only
        ever touches overlay rows the rest of the system has already finished with (see index.py's own prune_overlay for exactly which)."""
        if not self.index:
            return {"rows": 0, "bytes": 0}
        removed = self.index.prune_overlay()
        freed = 0
        for vid, blob, size in removed:
            try:
                (self._vmdir(vid) / "overlay" / blob).unlink(missing_ok=True)
                freed += size or 0
            except OSError:
                pass
        if removed:
            self.index.save()
            self.audit.log("index.pruned", rows=len(removed), bytes=freed)
        return {"rows": len(removed), "bytes": freed}

    def _cleanup_findfiles(self) -> dict:
        """Housekeeping for the Find files index beyond file edits (see _prune_overlays above for those): clears out rows left behind by a
        machine no longer in vms at all, and any duplicate search-index row, then reclaims the space. See index.cleanup_findfiles for exactly
        what this can find and why finding anything at all would be unusual. No on-disk files are involved here (unlike overlay's), so nothing
        else needs cleaning up alongside the rows themselves."""
        if not self.index:
            return {}
        removed = self.index.cleanup_findfiles()
        if any(removed.values()):
            self.audit.log("index.findfiles_cleaned", **{k: v for k, v in removed.items() if v})
        return removed

    def _prune_overlays_in_background(self):
        """One at a time, off the scheduler's thread, the same reason _tidy_in_background is: deleting however many on-disk files a
        long-neglected index has built up can take a moment."""
        if not self._prune_mu.acquire(blocking=False):
            return
        def run():
            try:
                self._prune_overlays()
            except Exception as e:
                if self.audit:
                    self.audit.log("index.prune_failed", err=str(e)[:300])
            finally:
                self._prune_mu.release()
        threading.Thread(target=run, name="index-prune", daemon=True).start()

    def _backup_need(self, only=None):
        """About how much room the next backup will take. only=None is the administrator's own whole-server backup, which (see backup(), below) no longer copies any
        machine's disk -- that is VM Backup & Disaster Recovery's job now -- so it needs only the vault's own index. only=<ids> is a person backing up their own private
        machine (the portal): that still needs the changed sectors of that machine's own disks, plus its restore-point logs and edited-file copies."""
        need = 0
        if only is not None:
            for vm in self.index.vms():
                if vm["id"] not in only:
                    continue
                if not self.key_is_loaded(vm["id"]):
                    continue
                vd = self._vmdir(vm["id"])
                for disk in ("disk0", "cdrom", "unattend", "nvram"):
                    if (vd / disk / "disk.xts").exists():
                        need += self._store(vm["id"], disk).dirty_bytes()
                need += _backups.tree_bytes(vd / "disk0" / "snap") + _backups.tree_bytes(vd / "overlay")
                try:
                    need += (vd / "disk0" / "meta.enc").stat().st_size
                except OSError:
                    pass
        try:
            need += (self.cfg.vault_dir / "index.enc").stat().st_size
        except OSError:
            pass
        return need

    def _backup_room(self, only=None):
        """Refuse a backup that would fill the disk. A backup that runs the disk out of room takes the whole server down with it."""
        self.cfg.backup_dir.mkdir(parents=True, exist_ok=True)
        du = shutil.disk_usage(self.cfg.backup_dir)
        need, reserve = self._backup_need(only), max(2 << 30, du.total // 33)
        if du.free - need < reserve:
            gb = lambda b: f"{b / (1 << 30):.1f} GB"                            # noqa: E731
            raise VMOSError(f"There is not enough room for a backup: it needs about {gb(need)} and the disk has {gb(du.free)} free (Yado One keeps {gb(reserve)} free so the server cannot fill up). "
                            "Free some space first (Performance, Storage) or move the backups to a bigger disk.")

    # ---- files waiting for a machine ----------------------------------------------------------------------------
    def retry_waiting(self):
        """'Retry now' on the Files page: tries again whatever failed, and writes what waits for every machine that is switched off."""
        if not self.maint.available():
            raise VMOSError("Nothing can be written into a machine right now. " + (self.maint.problem() or ""))
        sent = 0
        for v in self.index.vms():
            for o in self.index.overlay_latest(v["id"]):
                if o["status"] in ("error", "unmapped", "conflict"):
                    self.index.overlay_status(o["id"], "pending", "retry requested")
            if self.maint.cold(v["id"]) == "" and any(o["status"] == "pending" for o in self.index.overlay_latest(v["id"])):
                sent += self.write_waiting(v["id"])[0]
        return {"sent": sent}

    def pending(self):
        return {"items": self.index.overlay_all_latest()}

    # ---- snapshots ------------------------------------------------------------------------------------------------
    def _api_snap(self, s):
        return {"id": s["id"], "created": s["created"], "kind": s["kind"], "protected": bool(s.get("sig")), "damaged": bool(s.get("damaged"))}

    def snapshots(self, vid):
        self._not_private(vid)
        hide = self.previewer.hidden_points(vid) if PREVIEW_CTX.get() else ()
        return [self._api_snap(s) for s in reversed(self._store(vid).snaps) if s["id"] not in hide]    # slot 1 = newest

    def _visitor_point(self, vid, sid):
        if PREVIEW_CTX.get() and sid in self.previewer.hidden_points(vid):
            raise PolicyError(NOT_ALLOWED)

    def verify_snapshots(self, vid):
        """Health-check this machine's restore points on demand, flagging any that are damaged (e.g. an undo log lost when the disk filled up)."""
        self._not_private(vid)
        return [self._api_snap(s) for s in reversed(self._store(vid).verify())]

    def delete_snapshot(self, vid, sid, admin_pw):
        """Delete one damaged restore point -- the cleanup for a corrupt one. A healthy point is kept (removing it would break earlier restore
        points, and it rotates off the list on its own); the newest point, where changes are saved now, can't be removed."""
        self._not_private(vid)
        self.admin(admin_pw, "snapshot.delete", vm=vid, snap=sid)
        st = self._store(vid)
        s = next((x for x in st.snaps if x["id"] == sid), None)
        if not s:
            raise VMOSError("That restore point is no longer here.")
        if not s.get("damaged"):
            raise VMOSError("Only a damaged restore point can be deleted here. A healthy one is kept so earlier restore points stay usable, and it falls off the list on its own as newer ones are made.")
        try:
            st.drop_snapshot(sid)
        except RotationBlocked as e:
            raise VMOSError("That restore point is locked. Unlock it first, then delete it.") from e
        except KeyError:
            raise VMOSError("That restore point is no longer here.")
        self.audit.log("snapshot.deleted", vm=vid, snap=sid, damaged=True)
        return {"ok": True}

    def snapshot(self, vid, kind="manual", actor=None):
        self._not_private(vid, actor)
        self._not_handing_over(vid)
        try:
            s = self._store(vid).take_snapshot(kind)
        except RotationBlocked as e:
            raise VMOSError(str(e)) from e
        self.audit.log("snapshot.take", vm=vid, snap=s["id"], kind=kind)
        return self._api_snap(s)

    def snapshot_override_rotate(self, vid, admin_pw):
        self._not_given(vid)
        self._not_private(vid)
        self._not_handing_over(vid)
        self.admin(admin_pw, "snapshot.override", vm=vid)
        st = self._store(vid)
        st.prune_oldest()
        return self._api_snap(st.take_snapshot("manual"))

    def protect(self, vid, sid, admin_pw, on=True):
        self._not_private(vid)
        st = self._store(vid)
        self.admin(admin_pw, "snapshot.protect" if on else "snapshot.unprotect", vm=vid, snap=sid)
        if on:
            st.protect(sid, self.vault.sign(admin_pw, st.protect_msg(sid)))
        else:
            st.unprotect(sid)

    def _can_restore(self, vid):
        self._not_private(vid)
        self._not_busy(vid)
        if self.is_running(vid):
            raise VMOSError("suspend or stop the VM before rolling it back")

    def restore(self, vid, sid, progress=None):
        """Roll a machine's disk back and wait for it. progress(step, done, total) is told how far it has got (see DiskStore.restore); "index" is added for the file list."""
        self._visitor_point(vid, sid)
        self._can_restore(vid)
        return self._restore_now(vid, sid, progress)

    def _restore_now(self, vid, sid, progress=None):
        ram = self._vmdir(vid) / "ram.state.enc"
        ram.unlink(missing_ok=True)                        # frozen RAM no longer matches the disk
        t0 = time.time()
        self._store(vid).restore(sid, progress)
        self.index.set_state(vid, "dormant")
        self.audit.log("snapshot.restore", vm=vid, snap=sid)
        if progress:
            progress("index", 0, 1)
        self.reindex(vid)
        return {"seconds": round(time.time() - t0, 3)}

    # A rollback of a big disk takes minutes, so it runs on its own and the page watches it. The machine cannot be started meanwhile.
    ROLL_STEPS = [("check", "Checking the saved changes", "Every saved change is read and checked first, so a damaged restore point cannot half-change the disk. Nothing is written yet."),
                  ("keep", "Keeping the disk as it is now", "So that this rollback can be undone from the “Before a rollback” restore point."),
                  ("write", "Putting the old contents back", "This is the long part."),
                  ("flush", "Making sure it is all on the drive", "Almost there."),
                  ("index", "Updating the file list", "Last step.")]
    ROLL_WRITE_COST = 2.0                                  # putting a sector back costs about this many times what checking it did, until the real speed has been measured

    def restore_start(self, vid, sid):
        """Starts a rollback and returns at once; roll_status() says how far it has got."""
        self._visitor_point(vid, sid)
        with self.mu:
            self._can_restore(vid)
            if sid not in [s["id"] for s in self._store(vid).snaps]:
                raise VMOSError("That restore point is gone. Open Restore points again to see what is there now.")
            if any(j["status"] == "running" for j in self._rolling.values()):
                raise VMOSError("Another machine is being rolled back. Wait for it to finish; two at once would only make both slower.")
            for k in [k for k, j in self._rolling.items() if j["status"] != "running" and time.time() - j["finished"] > 3600]:
                self._rolling.pop(k)
            now = time.time()
            job = {"status": "running", "vm": vid, "vm_name": self.index.vm(vid)["name"], "sid": sid, "step": "check", "done": 0, "total": 1, "pct": 0, "eta": None, "error": "",
                   "started": now, "finished": 0, "seconds": 0, "marks": {"check": now}}
            self._rolling[vid] = job
        threading.Thread(target=self._roll_run, args=(vid, sid, job), daemon=True, name="vmos-rollback").start()
        return self.roll_status(vid)

    def _roll_note(self, job, step, done, total, now=None):
        """Where a rollback is, and how long it still has to go. Checking costs 1 per byte and putting back costs ROLL_WRITE_COST until it has been timed for real."""
        now = time.time() if now is None else now
        marks = job["marks"]
        if step not in marks:
            marks[step] = now
            if step == "keep":
                job["rate1"] = total / max(0.001, now - marks["check"])          # how fast checking went, in bytes a second
        total = max(1, total)
        R = self.ROLL_WRITE_COST
        W = 1 + R
        r1 = (done / (now - marks["check"])) if step == "check" and now - marks["check"] >= 4 and done else job.get("rate1", 0)
        eta = None
        if step == "check":
            pct = 100 * done / (total * W)
            eta = ((total - done) + R * total) / r1 if r1 and now - marks["check"] >= 4 else None
        elif step == "keep":
            pct = 100 / W
            eta = R * total / r1 if r1 else None
        elif step == "write":
            pct = 100 * (total + R * done) / (total * W)
            took = now - marks["write"]
            r2 = done / took if took >= 4 and done else 0
            eta = (total - done) / r2 if r2 else (R * (total - done) / r1 if r1 else None)
        else:
            pct, eta = 99 if step in ("flush", "index") else 0, None
        job.update(step=step, done=done, total=total, pct=min(99, int(pct)), eta=None if eta is None else max(1, int(eta)))

    def _roll_run(self, vid, sid, job):
        try:
            r = self._restore_now(vid, sid, lambda step, done, total: self._roll_note(job, step, done, total))
            job.update(status="done", step="done", pct=100, eta=0, seconds=r["seconds"])
        except IntegrityError:
            job.update(status="error", error="A saved change in this restore point failed its check, so the restore point is damaged. Nothing on the disk was changed.")
        except Exception as e:
            job.update(status="error", error=str(e) or e.__class__.__name__)
        finally:
            job["finished"] = time.time()

    def roll_status(self, vid):
        """What a rollback is doing now, or the result of the last one. None if there was none."""
        j = self._rolling.get(vid)
        if not j:
            return None
        end = j["finished"] or time.time()
        return {**{k: v for k, v in j.items() if k not in ("marks", "rate1")}, "elapsed": int(end - j["started"]),
                "steps": [{"id": i, "label": a, "about": b} for i, a, b in self.ROLL_STEPS]}

    def roll_clear(self, vid):
        """Forget a finished (or failed) rollback's result; a running one stays."""
        j = self._rolling.get(vid)
        if j and j["status"] != "running":
            self._rolling.pop(vid, None)

    # ---- search / preview / edit / transfer -------------------------------------------------------------------------
    def search(self, q):
        return self.index.search(q)

    def preview(self, vid, path):
        self._not_private(vid)
        f = self.index.file(vid, path)
        if not f:
            raise VMOSError("file not in index")
        ov = {o["path"]: o for o in self.index.overlay_latest(vid)}.get(path)
        data = self._read_overlay(vid, ov) if ov else prefetch.read_file(self._store(vid), f["loc"])
        bid = self.buffers.open(vid, path, data, f["version"])
        self.buffers.get(bid).update(base_sha=hashlib.sha256(data).hexdigest(), fsid=f.get("fsid", ""), rel=f.get("rel", ""))
        text = prefetch.extract_text(path, data) or (data[:4000].decode("utf-8", "replace") if self._looks_text(data) else "")
        return {"buffer": bid, "size": len(data), "version": f["version"], "text": text[:20000], "editable": self._looks_text(data)}

    @staticmethod
    def _looks_text(b):
        return b"\x00" not in b[:4096]

    def stage_edit(self, bid, text):
        self.buffers.get(bid)["staged"] = text.encode()

    def commit_edit(self, bid, admin_pw):
        b = self.buffers.get(bid)
        if b["staged"] is None:
            raise VMOSError("nothing staged")
        self.admin(admin_pw, "file.commit", vm=b["vm"], path=b["path"])
        vid, path = b["vm"], b["path"]
        fsid, rel = b.get("fsid", ""), b.get("rel", "")
        if not fsid:                                         # indexed before file locations were recorded: learn the filesystem id first
            if self.is_running(vid):
                raise VMOSError("this machine was indexed before file locations were recorded; suspend it and re-index, then edit again")
            self.reindex(vid)
            f = self.index.file(vid, path)
            fsid, rel = (f or {}).get("fsid", ""), (f or {}).get("rel", "")
            if not fsid:
                raise VMOSError("could not determine which filesystem holds this file")
        cur = self.index.file(vid, path)
        prev = {o["path"]: o for o in self.index.overlay_latest(vid)}.get(path)
        # If the previous edit never reached the guest, the guest still holds the ORIGINAL file: keep that as the conflict baseline.
        base = prev["base_sha"] if prev and prev["status"] != "applied" and prev["base_sha"] else b["base_sha"]
        data = b["staged"]
        ver, rid = self._put_overlay(vid, path, data, (cur["version"] if cur else 1) + 1, kind="edit", base_sha=base, fsid=fsid, rel=rel)
        self.index.update_file(vid, path, len(data), prefetch.extract_text(path, data), ver)
        self.index.save()
        self.buffers.close(bid)
        return {"version": ver, "delivery": self._delivery_note(vid)}

    def close_buffer(self, bid):
        self.buffers.close(bid)

    # ---- writing waiting files into a machine that is switched off --------------------------------------------------
    def write_waiting(self, vid) -> tuple[int, str]:
        """Write what is waiting for a machine (edited files, files sent from another machine) into its disk. Only a machine that is completely off can be
        changed, so otherwise nothing happens. Returns (how many files were handled, why not or '')."""
        if not self.index:
            return 0, ""
        with self._waiting_mu:
            rows = [o for o in self.index.overlay_latest(vid) if o["status"] == "pending"]
            if not rows:
                return 0, ""
            why = self.maint.problem()
            if not why:
                c = self.maint.cold(vid)
                why = {"awake": "the machine is running", "frozen": "the machine is frozen"}.get(c, "")
            if why:
                return 0, why
            try:
                items = [{"id": o["id"], "kind": o["kind"], "fsid": o["fsid"], "rel": o["rel"], "data": self._read_overlay(vid, o), "sha": o["sha"], "base_sha": o["base_sha"], "version": o["version"]} for o in rows]
                res = self.maint.write_files(vid, items)
            except (MaintError, VMOSError, OSError) as e:
                for o in rows:
                    self.index.overlay_status(o["id"], "pending", f"not written yet: {str(e)[:200]}")
                self.index.save()
                return 0, str(e)
            by = {r["id"]: r for r in res}
            for o in rows:
                r = by.get(o["id"])
                if r:
                    self.index.overlay_status(o["id"], r["status"], r["detail"])
                    self.audit.log("maint.apply", vm=vid, entry=o["id"], status=r["status"], detail=str(r["detail"])[:120], path=o["path"])
            self.index.save()
            return len(res), ""

    def _write_before_start(self, vid, _hold_ok=False):
        """A machine that is about to start gets what waits for it first (while it is still off). Never stops the machine from starting."""
        try:
            if not self.index or (self.bay_hold and not _hold_ok) or self.is_running(vid) or not self.cfg.maint:
                return
            if any(o["status"] == "pending" for o in self.index.overlay_latest(vid)):
                self.write_waiting(vid)
        except Exception as e:
            if self.audit:
                self.audit.log("maint.error", vm=vid, err=str(e)[:160])

    def _write_waiting_soon(self, vid):
        """The machine has just switched off: what waited for it can be written now. In the background: it takes about half a minute."""
        if not (self.cfg.maint and self.index and any(o["status"] == "pending" for o in self.index.overlay_latest(vid))):
            return

        def work():
            try:
                self.write_waiting(vid)
            except Exception as e:
                if self.audit:
                    self.audit.log("maint.error", vm=vid, err=str(e)[:160])
        threading.Thread(target=work, daemon=True).start()

    def _delivery_note(self, vid) -> str:
        """What the person is told about a file that is on its way to a machine."""
        if not self.maint.available():
            return "queued: it is written into the machine's disk once the disk tool works (see System)"
        c = self.maint.cold(vid)
        if c == "awake":
            return "saved: it is written into the machine's disk when the machine is switched off, or before it next starts"
        if c == "frozen":
            return "saved: a frozen machine cannot be changed, so it is written when the machine is switched off completely"
        self._write_waiting_soon(vid)
        return "being written into the machine's disk now (the machine is switched off)"

    def _put_overlay(self, vid, path, data, version=None, **meta):
        self._not_handing_over(vid)
        name = uuid.uuid4().hex
        d = self._vmdir(vid) / "overlay"
        d.mkdir(exist_ok=True)
        (d / name).write_bytes(wrap(self._vsub(vid, f"overlay:{vid}"), data, path.encode()))
        return self.index.add_overlay(vid, path, name, len(data), version, sha=hashlib.sha256(data).hexdigest(), **meta)

    def _read_overlay(self, vid, o):
        return unwrap(self._vsub(vid, f"overlay:{vid}"), (self._vmdir(vid) / "overlay" / o["blob"]).read_bytes(), o["path"].encode())

    def transfer(self, src_vm, src_name, dst_vm, admin_pw, from_path=None):
        """Cross-machine transfer: default-deny, admin-approved, audit-logged. The source is a file found under Find files (read from the machine's disk)."""
        for v in (src_vm, dst_vm):
            if self.accounts.keyed(v):
                raise VMOSError("Moving files to or from a private machine needs its owner's approval, which isn't available yet.")
        self.admin(admin_pw, "transfer", src=src_vm, dst=dst_vm, name=src_name)
        if not from_path:
            raise VMOSError("Choose the file to send from Find files.")
        f = self.index.file(src_vm, from_path)
        if not f:
            raise VMOSError("source file not indexed")
        data, name = prefetch.read_file(self._store(src_vm), f["loc"]), from_path.rsplit("/", 1)[-1]
        dest_path = f"/vmos-transfers/{src_vm}/{name}"
        ver, _ = self._put_overlay(dst_vm, dest_path, data, kind="inbox", rel=dest_path.lstrip("/"))
        self.index.save()
        self.audit.log("transfer.done", src=src_vm, dst=dst_vm, name=name, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        return {"path": dest_path, "version": ver, "delivery": self._delivery_note(dst_vm)}

    def port_window(self, dst_ip, port, proto, admin_pw, ttl=None):
        self.admin(admin_pw, "gateway.window", dst=dst_ip, port=port)
        r = gateway.open_window(self.cfg, dst_ip, port, proto, ttl)
        self.audit.log("gateway.window", **r)
        return r

    # ---- backup ---------------------------------------------------------------------------------------------------
    def backup(self, only=None, actor=None):
        """only=None: the administrator's own backup of Yado One itself -- who exists, their roles, every setting -- so the server can always be rebuilt. It no longer
        copies any machine's disk: that is what VM Backup & Disaster Recovery (vmbk) is for, backing each machine up on its own schedule to a destination of its own,
        off this server. A machine enrolled nowhere there has no backup at all any more (vmbk_uncovered_machines() is how the "Passwords & backups" tab warns about that).

        only=<ids>: a person backing up just their own machine (the portal's own "back up now", portal.py's backup()) -- unchanged, and still writes that machine's
        own changed sectors, snapshot list, undo log and edited-file overlays into the same weekly chain, since a private machine's owner has no other way to protect
        it without handing its key to the administrator. Private machines are skipped unless their key is loaded."""
        with self.mu:
            self._backup_room(only)               # already refuses (and logs backup.skipped) when the disk is too full to hold one -- see _backup_room
            dest = self.cfg.backup_dir / (time.strftime("%Y%m%d-%H%M%S") + f"-{int(time.time() * 1000) % 1000:03d}")
            dest.mkdir(parents=True)
            n, skipped = 0, []
            if only is not None:
                for vm in self.index.vms():
                    if vm["id"] not in only:
                        continue
                    if not self.key_is_loaded(vm["id"]):          # a private machine can only be copied while its owner has it open
                        skipped.append(vm["name"])
                        continue
                    for disk in ("disk0", "cdrom", "unattend", "nvram"):
                        if (self._vmdir(vm["id"]) / disk / "disk.xts").exists():
                            n += self._store(vm["id"], disk).export_diff(dest / f"{vm['id']}.{disk}.diff")
                    vd = self._vmdir(vm["id"])
                    if (vd / "disk0" / "meta.enc").exists():     # snapshot list + undo logs + edited-file overlays: ciphertext copies
                        shutil.copy2(vd / "disk0" / "meta.enc", dest / f"{vm['id']}.meta")
                        shutil.copytree(vd / "disk0" / "snap", dest / f"{vm['id']}.snap")
                    if (vd / "overlay").exists():
                        shutil.copytree(vd / "overlay", dest / f"{vm['id']}.overlay")
            self.index.kv_set("last_backup", time.time())
            self.index.save()
            shutil.copy2(self.cfg.vault_dir / "index.enc", dest / "index.enc")   # already ciphertext -- carries, as ordinary vault data, whatever VM Backup &
            shutil.copy2(self.cfg.vault_dir / "header.json", dest / "header.json")  # Disaster Recovery plan and destinations are set up, so restoring this finds them again
            # a differential chain: a set is never simply deleted (that would break restore). Old ones are folded into the oldest set that stays (tidy_backups).
            self.audit.log("backup.done", dir=dest.name, sectors=n, skipped=len(skipped), actor=actor or "operator")
        self._tidy_in_background()
        return {"dir": dest.name, "sectors": n, "skipped": skipped}

    def _scheduled_backup(self, now):
        """The weekly backup: due when the last FINISHED one is more than backup_interval_days old, and not tried again for backup_retry_s after an attempt that did not finish.
        Returns True when a backup was made."""
        with self.mu:
            lb, tried = float(self.index.kv_get("last_backup", 0)), float(self.index.kv_get("backup_try", 0))
            if now - lb <= self.cfg.backup_interval_days * 86400 or now - tried <= self.cfg.backup_retry_s:
                return False
            self.index.kv_set("backup_try", now)                      # written down BEFORE the copy: a backup that is killed half way must not start over at the next start
            self.index.save()
            try:
                self.backup(actor="schedule")
            except VMOSError as e:
                self.audit.log("backup.skipped", why=str(e)[:300])
                return False
            return True

    def _visitor_machines(self):
        """Deletes the machines Public Preview visitors made when their time is over. Not in _scheduler: a long job there (a big disk being reset) must not make a machine outlive its time."""
        while not self._stop.wait(5):
            if not self.index:
                return
            try:
                self.previewer.expire_made()
            except Exception:
                pass
            try:
                self.pvqueue.tick()                            # sign out and clean up visitors idle past pvqueue.IDLE_KICK, and free slots whose browsers have gone
            except Exception:
                pass

    def _scheduler(self):
        last_save = time.time()
        last_fw = last_vuln = last_signup = last_pvreset = 0.0
        while not self._stop.wait(5):
            try:
                if self.vuln and self.cfg.vuln_auto and time.time() - last_vuln >= 30:      # the daily vulnerability check, and reading the awake machine now and then
                    last_vuln = time.time()
                    self.vuln.tick()
                if self.fw and time.time() - last_fw >= 30:               # schedules, changed web names, a restarted firewall service
                    last_fw = time.time()
                    self.fw.tick()
                su = getattr(self, "signup", None)                        # set by create_app(), not here: a bare VMOS() made without it (most tests) just skips this
                if su and time.time() - last_signup >= 60:                 # visitors who joined by e-mail and outlasted the access window
                    last_signup = time.time()
                    su.expire_stale()
                if time.time() - last_pvreset >= 300:                     # machines given to Preview that are overdue to go back to how they were given
                    last_pvreset = time.time()
                    self.previewer.tick()
                sm = self.smart
                if sm:                                                    # looks at what the firewall sees, reads the security sources, closes old alerts
                    sm.tick()
                hl = self.health
                if hl:                                                    # codes that ran out; a lesser problem whose time has run out cuts a computer off
                    hl.tick()
                vc = self.vmcare
                if vc:                                                    # VM health: collect each machine's agentless signals and raise alerts (self-throttled, never raises)
                    vc.tick()
                ph = self.phone
                if ph:                                                    # finds paired phones on Tailscale, forgets old passes
                    ph.tick()
                dk = self.desktop
                if dk:                                                    # makes the apps for computers when there are none or something they are made of changed
                    dk.tick()
                hb = self.hub
                if hb:                                                    # tells the cloud hub "I am here" every two minutes
                    hb.tick()
                try:
                    self.perf.sample()                                        # the Performance page already has a past when it is opened
                except Exception:
                    pass
                self.reap()
                with self.mu:
                    if not self.index:
                        return
                    if time.time() - last_save >= self.cfg.autosave_s:           # (checked every 5 s)
                        for vid in self.running_ids():
                            self._store(vid).take_snapshot("auto")
                            last_save = time.time()
                    now = time.time()
                    self._scheduled_backup(now)
                    self._scheduled_archive(now)
                    vb = self.vmbk
                    if vb:                                                   # the VM Backups plan's own schedule, if the administrator set one
                        vb.tick(now)
                    if self.jobs:                            # the Jobs page's own schedules: folding old backup sets, clearing old file edits, and whatever else is enabled there
                        self.jobs.tick(now)
            except RotationBlocked as e:
                self.audit.log("snapshot.rotation_blocked", snap=e.snap_id)   # needs admin attention; never silently drops
            except Exception as e:
                if self.audit:
                    self.audit.log("scheduler.error", err=str(e))
