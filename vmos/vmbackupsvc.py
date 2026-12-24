"""VM Backup & Disaster Recovery, wired to a running server: the one backup plan (which machines, one destination, how long to keep backups and
which steady-state type to keep between full backups), the administrator's opt-in for each Storage destination, and running a backup or a restore for
real -- opening the machine's own disks through core's existing, already-keyed DiskStore cache, deriving the one key a plan's backups use for a machine
through the same private/shared key resolution every other per-machine secret in Yado One goes through (core._vsub), and writing into a destination's
own folder, resolved the same way Storage resolves a pool's or a connection's own mount.

vmos/vmbackup.py does the actual file work and knows nothing about core, VMs, or the vault; this file is the glue, and mirrors the shape of
vmos/stor/manager.py (self.c = core, admin-gated writes through core.admin, state kept in the vault's own index)."""
from __future__ import annotations

import json
import shutil
import threading
import time
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from . import prefetch
from . import vmbackup as V
from .stor import cmds as C

ALLOWED_KEY = "vmbk:allowed"
PLAN_KEY = "vmbk:plan"
STEADY_TYPES = ("incremental", "differential")
BROWSE_TTL = 1800            # a browse session left open with nothing asked of it this long is reaped: it is scratch space, not a restore
MAX_BROWSE_SESSIONS = 8      # a reconstructed backup is real scratch disk space on the destination; this bounds how many can be open at once
MAX_SEARCH_POINTS = 12       # how many backup points one search looks through, newest first -- a hard cap so "everywhere" cannot reconstruct the whole history
SEARCH_WORKERS = 4           # backup points searched at once: each one spends most of its time waiting on the destination (and, in ChainDisk's own
                             # decrypt, in C code that releases the GIL), so this many run well in parallel even on a modest box
SEARCH_VOLUME_BUDGET = 20.0  # seconds to spend walking one file system before moving on -- generous now that find() also covers a Windows disk's
                             # own huge folders (see prefetch.find), and that this whole search is already a background job with nothing waiting on it
SEARCH_OVERALL_BUDGET = 90.0  # seconds the whole search is allowed before it stops and says it stopped early, rather than quietly skipping backups
SEARCH_MAX_MATCHES_PER_POINT = 100
SEARCH_MAX_MATCHES_TOTAL = 300
MAX_ZIP_FILES = 20000         # a selection this large almost certainly means "the whole disk" was meant, not a deliberate pick of files to recover


class _Jobs:
    """A small, generic background-job tracker for an operation slow enough that an HTTP request should not wait on it synchronously -- the same
    shape "Back up now" already proved out (run_now's wait=False, VMBackupManager._jobs, jobs()), but kept as its own, separate mechanism here
    (browse-open, search and zip-selection each get their own _Jobs instance) rather than folded into that already-shipped, already-tested dict,
    so none of this risks it. Each job is {id, status: "running"|"done"|"error", error, result, started, finished, <meta...>}; start() hands back
    the job's own row (its _progress, if any, left out) so a caller can return it straight from an API call, and list() is the polling view."""

    def __init__(self, ttl=3600):
        self._jobs = {}
        self._ttl = ttl

    def start(self, meta: dict, fn, progress=None) -> dict:
        jid = uuid.uuid4().hex[:8]
        job = {"id": jid, "status": "running", "error": "", "result": None, "started": time.time(), "finished": 0, "_progress": progress, **meta}
        self._jobs[jid] = job

        def body():
            try:
                job["result"] = fn()
                job["status"] = "done"
            except V.VMBackupError as e:
                job["status"], job["error"] = "error", str(e)
            except Exception:
                job["status"], job["error"] = "error", "That could not be finished. Try again."
            finally:
                job["finished"] = time.time()

        threading.Thread(target=body, daemon=True, name="vmos-vmbackup-job").start()
        return {k: v for k, v in job.items() if k != "_progress"}

    def list(self) -> list[dict]:
        now = time.time()
        for k in [k for k, j in self._jobs.items() if j["status"] != "running" and now - j["finished"] > self._ttl]:
            self._jobs.pop(k, None)
        out = []
        for j in sorted(self._jobs.values(), key=lambda j: j["started"]):
            row = {k: v for k, v in j.items() if k != "_progress"}
            if j["status"] == "running" and j.get("_progress"):
                done, total = j["_progress"].snapshot()
                row["bytes_done"], row["bytes_total"] = done, total
                row["pct"] = min(99, round(done * 100 / total)) if total else None
            out.append(row)
        return out

    def get(self, jid):
        return self._jobs.get(jid)

    def dismiss(self, jid) -> None:
        j = self._jobs.get(jid)
        if j and j["status"] != "running":
            self._jobs.pop(jid, None)


class VMBackupManager:
    def __init__(self, core):
        self.c = core
        self._browse = {}        # handle -> {store, dir, t, vid, point}: open "look inside a backup" sessions, each its own throwaway disk
        self._browse_lock = threading.Lock()   # guards the check-then-insert on _browse: search registers sessions from several worker threads at once
        self._last_tick = 0.0
        self._jobs = {}           # jid -> {id, vid, vm_name, type, destination, status, point, error, started, finished}: backups started with
                                   # wait=False (the "Back up now" button), running in the background or finished within the last hour
        self._jobs2 = _Jobs()     # opening a backup's files, a cross-backup search, and zipping a selection -- all slow enough to need the same
                                  # background-job treatment, kept apart from the backup-run jobs above (see _Jobs' own docstring)
        # A fresh manager always starts with no browse session open (self._browse above is always empty right here), so any scratch folder a
        # destination already has at this moment cannot belong to one -- it is left over from a previous run of this service that ended without
        # going through close_all_browse (a crash, or the server process simply being killed), and the TTL reaper can never find it either, since
        # that too only knows about sessions in this object's own memory. Swept once per vault unlock, in the background so a slow or unreachable
        # destination never holds up unlocking the vault; best-effort -- a destination this misses here is still covered by the next unlock, or by
        # the admin-approved sweep (clean_stray).
        threading.Thread(target=self._sweep_scratch, daemon=True, name="vmos-vmbackup-scratch-sweep").start()

    # ---- destinations -----------------------------------------------------------------------------------------------------------------------
    def _allowed(self) -> set:
        try:
            return set(json.loads(self.c.index.kv_get(ALLOWED_KEY, "[]")))
        except ValueError:
            return set()

    def _raw_pools(self):
        return [p for p in self.c.stor.pools(system=True) if p.get("kind") != "network"]       # a NAS wrapped as a pool is offered as its own connection instead, not twice

    def destinations(self) -> list[dict]:
        return V.destination_list(self._raw_pools(), self.c.stor.conns_raw(), self._allowed())

    def ready(self) -> bool:
        return V.any_allowed(self.destinations())

    def set_allowed(self, admin_pw, dest_id, on: bool) -> list[dict]:
        rows = self.destinations()
        row = next((d for d in rows if d["id"] == dest_id), None)
        if not row:
            raise V.VMBackupError("That destination does not exist.")
        if on and not row["eligible"]:
            raise V.VMBackupError(row["why_not"] or "That destination cannot hold VM backups.")
        allowed = self._allowed()
        if on:
            allowed.add(dest_id)
        else:
            allowed.discard(dest_id)
        self.c.admin(admin_pw, "vmbackup.destination", destination=row["name"], on=on)
        self.c.index.kv_set(ALLOWED_KEY, json.dumps(sorted(allowed)))
        self.c.index.save()
        return self.destinations()

    def _dest_root(self, dest_id, require_allowed=True) -> Path:
        """Where this destination's VM Backups actually live: a folder of its own, next to Storage's "yado" volumes folder but never inside it.
        require_allowed=False is for read-only history lookups across every destination (points()'s own "search everywhere" case): a destination
        the administrator later turned off for NEW backups still has old ones sitting there, and those stay visible."""
        if require_allowed and dest_id not in self._allowed():
            raise V.VMBackupError("That destination is not set up for VM Backups. Turn it on first, on the Storage page.")
        if dest_id == "system":
            return Path(self.c.cfg.vault_dir) / "vmbackups"
        p = self.c.stor.pool(dest_id)
        if p:
            return Path(C.mount_of(p["id"])) / "vmbackups"
        conn = self.c.stor.conn(dest_id)
        if conn:
            return Path(conn["mount"]) / "vmbackups"
        raise V.VMBackupError("That destination no longer exists.")

    def _machine_root(self, dest_id, vid, require_allowed=True) -> Path:
        """Where this one machine's own VM Backups live inside this destination's vmbackups folder -- named for the machine, not just its bare
        id, so Dropbox (or a NAS, or any other destination) reads as "Linux Mint 27_a1b2c3d4e5" at a glance, not a hex string nobody could place
        without opening Yado One. Every call site that used to build this path as `self._dest_root(dest_id) / vid` goes through here instead now,
        so there is exactly one place that decides it.

        An existing folder -- however it happens to be named, this scheme or the bare-id one it replaces -- is always reused as it is
        (vmbackup.find_machine_dir): once a machine's backups have a folder, a later rename of the machine must not split its history into a
        second folder, or leave this method returning a path nothing then matches. Only the very first backup point for a machine, at a
        destination it has never used before, has no folder yet to find; that one case makes a fresh one named for whatever this machine is
        called right now (self.machines(), already in memory, needs no round trip to look it up), falling back to the bare id alone if the
        machine has since been deleted -- the same thing a vid-only folder from before this naming existed already meant."""
        root = self._dest_root(dest_id, require_allowed)
        existing = V.find_machine_dir(root, vid)
        if existing:
            return root / existing
        name = next((m["name"] for m in self.machines() if m["id"] == vid), "")
        return root / V.machine_dir_name(vid, name)

    def _scratch_dir(self, dest_id) -> Path:
        # require_allowed=False: this is scratch space for restoring or looking inside an EXISTING backup, never for writing a new one, so it must
        # work the same way for a destination the administrator has since turned off for new backups as points()'s own history lookup does.
        d = self._dest_root(dest_id, require_allowed=False).parent / ".vmbackup-scratch"
        d.mkdir(parents=True, exist_ok=True)
        return d

    # ---- the one plan -------------------------------------------------------------------------------------------------------------------------
    def plan_get(self) -> dict:
        try:
            p = json.loads(self.c.index.kv_get(PLAN_KEY, "{}")) or {}
        except ValueError:
            p = {}
        schedule = V.clean_schedule(p.get("schedule"))
        return {"machines": list(p.get("machines") or []), "destination": p.get("destination") or "",
                "keep_days": p.get("keep_days", V.DEFAULT_KEEP_DAYS), "steady_type": p.get("steady_type") or "incremental",
                "schedule": schedule, "new_full_days": p.get("new_full_days", 0.0), "next": p.get("next") or 0}

    def timezones(self) -> dict:
        """For the schedule's own time zone picker: every zone name this server's copy of the IANA database has, and which one this server's
        own clock is set to -- a sensible starting point, offered once, never silently substituted later (see clean_schedule)."""
        return {"zones": V.list_timezones(), "system": V.system_tz_name()}

    def machines(self) -> list[dict]:
        return [{"id": v["id"], "name": v["name"]} for v in self.c.index.vms()]

    def machines_with_history(self) -> list[str]:
        """Every machine id with at least one *finished* backup at any destination this server has ever known about -- including a destination
        the administrator has since turned off, and a machine that was since taken out of the plan's own "machines to back up" list (or deleted
        outright). The plan only decides what gets backed up NEXT; it must never decide what stays visible and restorable here -- a machine
        dropped from the plan, or whose backups moved to a different destination along the way, keeps its full history on this page.

        A machine folder with no complete point in it at all -- left behind by a backup that never finished, before the background sweep (see
        __init__, above) got to it, or before it has even run once this unlock -- is not "history": it has nothing a card could show or restore,
        so it must not make an otherwise-untouched machine appear here with an empty "Backup History" and a confusing "Not in the current plan"
        chip. list_machines alone only checks that a folder exists; checking its points too is what actually tells the two apart."""
        out = set()
        for d in self.destinations():
            try:
                root = self._dest_root(d["id"], require_allowed=False)
            except V.VMBackupError:
                continue
            for vid in V.list_machines(root):
                if any(p["complete"] for p in V.list_points(self._machine_root(d["id"], vid, require_allowed=False))):
                    out.add(vid)
        return sorted(out)

    def plan_set(self, admin_pw, machines, destination, keep_days, steady_type, schedule=None, new_full_days=0) -> dict:
        known = {m["id"] for m in self.machines()}
        machines = list(dict.fromkeys(machines or []))
        bad = [m for m in machines if m not in known]
        if bad:
            raise V.VMBackupError(f"Not a machine here: {', '.join(bad)}.")
        if destination:
            row = next((d for d in self.destinations() if d["id"] == destination), None)
            if not row or not row["allowed"]:
                raise V.VMBackupError("Choose a destination that is set up for VM Backups.")
        keep_days = V.clean_keep_days(keep_days)
        if steady_type not in STEADY_TYPES:
            raise V.VMBackupError("Keep either incremental or differential backups between full backups.")
        schedule = V.clean_schedule(schedule)
        new_full_days = V.clean_new_full_days(new_full_days)
        self.c.admin(admin_pw, "vmbackup.plan", machines=len(machines), destination=destination, keep_days=keep_days, steady_type=steady_type,
                     schedule=V.describe_schedule(schedule))
        plan = {"machines": machines, "destination": destination, "keep_days": keep_days, "steady_type": steady_type,
                "schedule": schedule, "new_full_days": new_full_days, "next": V.next_run(schedule, time.time()) if schedule["on"] else 0}
        self.c.index.kv_set(PLAN_KEY, json.dumps(plan))
        self.c.index.save()
        return self.plan_get()

    # ---- per machine ----------------------------------------------------------------------------------------------------------------------------
    def _disks_for(self, vid) -> dict:
        return {d: self.c._store(vid, d) for d in V.DISKS if (self.c._vmdir(vid) / d / "disk.xts").exists()}

    def _key_for(self, vid) -> bytes:
        return self.c._vsub(vid, f"vmbk:{vid}", 32)

    def _dest_name(self, dest_id) -> str:
        row = next((d for d in self.destinations() if d["id"] == dest_id), None)
        return row["name"] if row else dest_id

    def points(self, vid, dest_id=None) -> list[dict]:
        """Every backup point for this machine, oldest first. dest_id given: just that one destination's own points, as before (for a caller that
        already knows exactly where a chosen point lives: restoring, browsing, forgetting). dest_id left out: every destination this server has
        ever known about -- not only the plan's current one, and not only ones still turned on for new backups -- each point tagged with where it
        actually lives (destination, destination_name). A machine backed up to one place yesterday and another today must not have yesterday's
        history vanish from view just because the plan's destination, or a destination's own opt-in, moved on since."""
        vid = V.clean_vid(vid)
        if dest_id:
            return [{**{k: v for k, v in p.items() if k != "path"}, "destination": dest_id, "destination_name": self._dest_name(dest_id)}
                    for p in V.list_points(self._machine_root(dest_id, vid, require_allowed=False))]
        out = []
        for d in self.destinations():
            try:
                root = self._machine_root(d["id"], vid, require_allowed=False)
            except V.VMBackupError:
                continue
            for p in V.list_points(root):
                out.append({**{k: v for k, v in p.items() if k != "path"}, "destination": d["id"], "destination_name": d["name"]})
        out.sort(key=lambda p: p["time"])    # id now leads with the machine's own name, not a sortable moment -- time is what every point has for real
        return out

    def run_now(self, admin_pw, vid, kind=None, source="manual", wait=True) -> dict:
        """source="manual": a person pressed the button, admin_pw is checked. source="schedule": the plan's own schedule fired it -- no password
        is asked (the administrator already chose the schedule with one), but the run is still audited with this source.

        wait=True (the default -- what the schedule, and every direct caller in this codebase's tests, use): run the backup on this thread and
        return the finished point, exactly as before. wait=False: validate and start the backup now, but hand back its job at once (watch it
        with jobs()) and do the slow part -- writing the whole backup through to its destination, which can take minutes against a NAS or cloud
        connection -- on a background thread instead. This is what the "Back up now" button's own API call asks for: the page is reached as a
        plain HTTP request, and a reverse proxy in front of it (Cloudflare Tunnel, say) will not hold one open for minutes, so the request has to
        return almost at once regardless of how long the actual backup takes."""
        vid = V.clean_vid(vid)
        plan = self.plan_get()
        if vid not in plan["machines"]:
            raise V.VMBackupError("This machine is not part of the VM Backups plan yet. Add it on the Storage page first.")
        if not plan["destination"]:
            raise V.VMBackupError("No backup destination is set up yet.")
        self.c._guard_disk("A backup")          # a backup to a cloud destination grows this server's own disk (the upload cache); it must never be the thing that fills the last of it
        if not self.c.key_is_loaded(vid):
            raise V.VMBackupError("This machine is locked. Only the person it belongs to can back it up, by signing in.")
        if any(j["status"] in ("running", "cancelling") and j["vid"] == vid for j in self._jobs.values()):
            raise V.VMBackupError("This machine is already being backed up. Wait for that to finish.")
        vm = self.c.index.vm(vid)
        root = self._machine_root(plan["destination"], vid)
        points_so_far = V.list_points(root)
        requested = kind
        if requested is None:
            requested = plan["steady_type"]
            if plan["new_full_days"]:
                last_full = next((p for p in reversed(points_so_far) if p["complete"] and p["type"] == "full"), None)
                if last_full and time.time() - last_full["time"] >= plan["new_full_days"] * 86400:
                    requested = "new_full"                     # the chain has grown long enough -- start a fresh one on its own
        if requested != "new_full" and not V.latest_point(points_so_far):
            requested = "full"                                 # nothing to be incremental or differential from yet
        if source == "manual":
            self.c.admin(admin_pw, "vmbackup.run", vm=vm["name"], type=requested, destination=plan["destination"])
        else:
            self.c.audit.log("vmbackup.run", vm=vm["name"], type=requested, destination=plan["destination"], source=source)

        def do_run(progress=None):
            point = V.run_backup(root, self._disks_for(vid), self._key_for(vid), V.vm_meta_snapshot(vm), requested, vid, progress=progress)
            removed = V.apply_retention(root, plan["keep_days"])
            self.c.audit.log("vmbackup.done", vm=vid, type=point["type"], destination=plan["destination"], removed=len(removed["removed"]), source=source)
            return {k: v for k, v in point.items() if k != "path"}

        if wait:
            return do_run()

        jid = uuid.uuid4().hex[:8]
        progress = V.Progress()
        job = {"id": jid, "vid": vid, "vm_name": vm["name"], "type": requested, "destination": plan["destination"],
               "status": "running", "point": None, "error": "", "started": time.time(), "finished": 0, "_progress": progress}
        self._jobs[jid] = job

        def body():
            try:
                job["point"] = do_run(progress)
                job["status"] = "done"
            except V.BackupCancelled:
                job["status"] = "cancelled"
                try:
                    self.c.audit.log("vmbackup.cancelled", vm=vid, destination=plan["destination"])
                except Exception:
                    pass
            except Exception as e:
                job["status"] = "error"
                job["error"] = str(e) if isinstance(e, V.VMBackupError) else "The backup could not be finished. Try again."
                if not isinstance(e, V.VMBackupError):
                    try:
                        self.c.audit.log("vmbackup.failed", vm=vid, destination=plan["destination"], error=str(e)[:200])
                    except Exception:
                        pass
            finally:
                job["finished"] = time.time()

        threading.Thread(target=body, daemon=True, name="vmos-vmbackup").start()
        return {k: v for k, v in job.items() if k != "_progress"}

    def jobs(self) -> list[dict]:
        """Backups started from the "Back up now" button: running (or being cancelled) now, or finished within the last hour (so the page can say
        what happened). A running or cancelling job also carries pct (0-99, or null if a total isn't known yet) and the bytes_done/bytes_total it
        is based on -- see Progress in vmbackup.py for what that total does and doesn't cover."""
        now = time.time()
        for k in [k for k, j in self._jobs.items() if j["status"] in ("done", "error", "cancelled") and now - j["finished"] > 3600]:
            self._jobs.pop(k, None)
        out = []
        for j in sorted(self._jobs.values(), key=lambda j: j["started"]):
            row = {k: v for k, v in j.items() if k != "_progress"}
            if j["status"] in ("running", "cancelling"):
                done, total = j["_progress"].snapshot()
                row["bytes_done"], row["bytes_total"] = done, total
                row["pct"] = min(99, round(done * 100 / total)) if total else None
            out.append(row)
        return out

    def dismiss_job(self, jid) -> None:
        j = self._jobs.get(jid)
        if j and j["status"] in ("done", "error", "cancelled"):
            self._jobs.pop(jid, None)

    def cancel_job(self, admin_pw, jid) -> None:
        """Stops a running backup (started with wait=False) as soon as the chunk it is in the middle of finishes, and discards the partial point --
        see Progress.update and run_backup's own cleanup in vmbackup.py. Backups already at this destination from earlier runs are untouched."""
        job = self._jobs.get(jid)
        if not job or job["status"] != "running":
            raise V.VMBackupError("That backup is not running any more.")
        self.c.admin(admin_pw, "vmbackup.cancel", vm=job["vm_name"], destination=job["destination"])
        job["status"] = "cancelling"
        job["_progress"].cancel()

    def _set_next(self, nxt) -> None:
        try:
            p = json.loads(self.c.index.kv_get(PLAN_KEY, "{}")) or {}
        except ValueError:
            p = {}
        p["next"] = nxt
        self.c.index.kv_set(PLAN_KEY, json.dumps(p))
        self.c.index.save()

    def tick(self, now) -> None:
        """Called every few seconds from core's shared scheduler loop. The plan is the only schedule there is (unlike Database's one-per-record
        schedules), so there is nothing finer to throttle per item -- just a once-a-minute check of whether the plan's own schedule is due."""
        if now - self._last_tick < 60:
            return
        self._last_tick = now
        plan = self.plan_get()
        sched = plan["schedule"]
        if not sched["on"] or not plan["next"] or plan["next"] > now:
            return
        late = now - plan["next"]
        self._set_next(V.next_run(sched, now))
        if late > 6 * 3600:
            self.c.audit.log("vmbackup.schedule_skipped", reason="the server was off at the time")
            return
        if not plan["destination"] or not plan["machines"]:
            self.c.audit.log("vmbackup.schedule_skipped", reason="no destination or machines are set up in the plan")
            return
        for vid in plan["machines"]:
            try:
                self.run_now("", vid, source="schedule")
            except V.VMBackupError as e:
                self.c.audit.log("vmbackup.schedule_failed", vm=vid, error=str(e)[:160])

    def restore_plan(self, vid, dest_id, point_id) -> list[dict]:
        # require_allowed=False: restoring from a destination the administrator has since turned off for new backups must keep working -- its old
        # backups are still shown, and still real, regardless of today's opt-in.
        vid = V.clean_vid(vid)
        return [{k: v for k, v in p.items() if k != "path"} for p in V.restore_plan(V.list_points(self._machine_root(dest_id, vid, require_allowed=False)), point_id)]

    def restore_now(self, admin_pw, vid, dest_id, point_id, to="existing", new_name=None) -> dict:
        vid = V.clean_vid(vid)
        root = self._machine_root(dest_id, vid, require_allowed=False)
        points = V.list_points(root)
        target = next((p for p in points if p["id"] == point_id and p["complete"]), None)
        if not target:
            raise V.VMBackupError("That backup point was not found.")
        key = self._key_for(vid)
        vm_meta = target.get("vm_meta") or {}
        if to == "new":
            stamp = V.point_timestamp(target.get("time") or time.time())
            base = (vm_meta.get("name") or "Machine")[:59 - len(stamp)]        # leaves room for "<base>_<stamp>" to still fit clean_machine_name's own limit
            name = V.clean_machine_name(new_name or f"{base}_{stamp}")
            self.c.admin(admin_pw, "vmbackup.restore", vm=vid, destination=dest_id, point=point_id, to="a new machine", name=name)
            created = self.c.create_vm(name, size_gb=max(1, -(-int(vm_meta.get("size", 1 << 30)) // (1 << 30))),
                                        mem_mb=vm_meta.get("mem_mb", 2048), cpus=vm_meta.get("cpus", 2),
                                        profile=vm_meta.get("profile") or "virtio", internet=(vm_meta.get("net") or "nat") != "none")
            new_vid = created["id"]
            try:
                V.apply_restore(root, {"disk0": self.c._store(new_vid)}, point_id, key, vid, self._scratch_dir(dest_id))
            except BaseException:
                self.c.audit.log("vmbackup.restore_failed", vm=vid, destination=dest_id, point=point_id, to=new_vid)
                raise
            self.c.audit.log("vmbackup.restored", vm=vid, destination=dest_id, point=point_id, to=new_vid)
            return {"vm": new_vid}
        from .core import VMOSError
        vm = self.c.index.vm(vid)
        if self.c.is_running(vid) or vm["state"] == "suspended" or (self.c._vmdir(vid) / "ram.state.enc").exists():
            raise VMOSError("The machine is awake right now. Shut it down first, then try again.")
        self.c.admin(admin_pw, "vmbackup.restore", vm=vid, destination=dest_id, point=point_id, to="itself (overwrite)")
        V.apply_restore(root, self._disks_for(vid), point_id, key, vid, self._scratch_dir(dest_id))
        self.c.audit.log("vmbackup.restored", vm=vid, destination=dest_id, point=point_id, to=vid)
        return {"vm": vid}

    # ---- file-level recovery: look inside a backup point without restoring the whole machine ---------------------------------------------------
    def _reconstruct(self, vid, dest_id, point_id, tag, progress=None):
        """A ChainDisk over one backup point's disk0, decrypted and ready to read -- the one piece of real work both browse_open (keeps it open for
        a while, under its own handle) and search (reads it once and discards it immediately) share. Unlike a real restore, nothing is written to a
        fresh encrypted disk here -- see ChainDisk's own docstring in vmbackup.py for why that's not needed just to look inside a backup. The
        caller owns the returned ChainDisk and scratch directory and must clean both up itself (chain.close(), then shutil.rmtree). require_allowed
        =False: looking inside an existing backup must keep working at a destination the administrator has since turned off for new ones."""
        vid = V.clean_vid(vid)
        root = self._machine_root(dest_id, vid, require_allowed=False)
        target = next((p for p in V.list_points(root) if p["id"] == point_id and p["complete"]), None)
        if not target:
            raise V.VMBackupError("That backup point was not found.")
        scratch_dir = self._scratch_dir(dest_id) / f"browse-{tag}"
        chain = V.ChainDisk(root, point_id, self._key_for(vid), vid, scratch_dir, progress=progress)
        return chain, scratch_dir, target

    def browse_open_start(self, vid, dest_id, point_id) -> dict:
        """Start reconstructing a backup point's disk0 in the background and hand back a job at once -- watch it with jobs2(). Building a
        ChainDisk over a long chain, against a destination that's slow to reach (a NAS or the cloud), can take a while, the same reason
        run_now's own wait=False exists: a reverse proxy in front of this page (Cloudflare Tunnel, say) will not hold the request open for it.
        The browse handle itself (for browse_volumes/browse_list/browse_file/browse_close) is only usable once the job's status is "done"; its
        result then holds {"bid", "volumes"}. Its scratch files are deleted when the handle is closed, or reaped after being left open too long
        (BROWSE_TTL) or at vault lock (close_all_browse)."""
        if not prefetch.available():
            raise V.VMBackupError("This server cannot read machine disks (the pytsk3 package is missing).")
        vid = V.clean_vid(vid)
        self._browse_gc()
        with self._browse_lock:
            if len(self._browse) >= MAX_BROWSE_SESSIONS:
                raise V.VMBackupError("Too many backup previews are open at once. Close one first, then try again.")
        root = self._machine_root(dest_id, vid, require_allowed=False)
        if not next((p for p in V.list_points(root) if p["id"] == point_id and p["complete"]), None):
            raise V.VMBackupError("That backup point was not found.")
        bid = uuid.uuid4().hex[:12]
        progress = V.Progress()
        progress.add_total(V.chain_pack_bytes(root, point_id))

        def fn():
            store, scratch_dir, target = self._reconstruct(vid, dest_id, point_id, bid, progress=progress)
            try:
                vols = prefetch.volumes(store)
            except prefetch.DiskError as e:
                store.close()
                shutil.rmtree(scratch_dir, ignore_errors=True)
                raise V.VMBackupError(str(e)) from None
            except BaseException:
                store.close()
                shutil.rmtree(scratch_dir, ignore_errors=True)
                raise
            with self._browse_lock:
                self._browse[bid] = {"store": store, "dir": scratch_dir, "t": time.time(), "vid": vid, "point": point_id, "destination": dest_id,
                                      "point_time": target["time"], "refs": 1}
            self.c.audit.log("vmbackup.browse_opened", vm=vid, destination=dest_id, point=point_id)
            return {"bid": bid, "volumes": vols}

        return self._jobs2.start({"kind": "browse_open", "vid": vid, "point": point_id}, fn, progress=progress)

    def jobs2(self) -> list[dict]:
        """The poll view for browse_open_start, search_start and browse_zip_start -- see _Jobs.list()."""
        return self._jobs2.list()

    def dismiss_job2(self, jid) -> None:
        self._jobs2.dismiss(jid)

    def _browse_handle(self, bid) -> dict:
        h = self._browse.get(bid)
        if not h:
            raise V.VMBackupError("This preview of the backup has expired. Open it again.")
        h["t"] = time.time()
        return h

    def browse_volumes(self, bid) -> list[dict]:
        try:
            return prefetch.volumes(self._browse_handle(bid)["store"])
        except prefetch.DiskError as e:
            raise V.VMBackupError(str(e)) from None

    def browse_list(self, bid, volume, path="/") -> dict:
        try:
            return prefetch.list_dir(self._browse_handle(bid)["store"], volume, path)
        except prefetch.DiskError as e:
            raise V.VMBackupError(str(e)) from None

    def browse_file(self, bid, volume, path):
        """(file name, size, chunks) of one file inside the backup, for downloading -- the same shape core.fs_open returns for a live machine."""
        h = self._browse_handle(bid)
        try:
            size, chunks = prefetch.open_path(h["store"], volume, path)
        except prefetch.DiskError as e:
            raise V.VMBackupError(str(e)) from None
        name = prefetch.clean_path(path).rsplit("/", 1)[-1] or "file"
        self.c.audit.log("vmbackup.file_downloaded", vm=h["vid"], destination=h.get("destination", ""), point=h["point"], volume=volume,
                          path=prefetch.clean_path(path), bytes=size)
        return name, size, chunks

    def _zip_file_name(self, vid, point_time, items) -> str:
        """The suggested name for a "Download selected" zip -- the machine's current name, the backup's own moment (the same point_timestamp
        used for a point's own folder name and a restore's suggested name, so all three agree), and -- when exactly one item was picked --
        that item's own name with its extension dropped (the zip's own .zip extension replaces it): "notepad.exe" from "Preview"'s backup
        suggests "Preview_2026-12-23_13-46-05_notepad.zip" rather than the meaningless "selected-files.zip". Several items picked at once get a
        plain "_files" tail instead, since no single name would describe the lot of them. This is what the download-zip endpoint actually sends
        as the file's name (its Content-Disposition header) -- a browser uses that over whatever name the page itself might have suggested, so
        computing this only on the frontend, as the first attempt at this did, had no visible effect at all."""
        name = next((m["name"] for m in self.machines() if m["id"] == vid), vid)
        base = f"{V._folder_safe(name)}_{V.point_timestamp(point_time or time.time())}"
        if len(items) == 1:
            leaf = (items[0].get("path") or "").rstrip("/").rsplit("/", 1)[-1] or "file"
            if "." in leaf:
                leaf = leaf.rsplit(".", 1)[0]
            return f"{base}_{V._folder_safe(leaf)}.zip"
        return f"{base}_files.zip"

    def browse_download_selected(self, bid, items: list[dict]) -> dict:
        """Start zipping the chosen files and folders (each {"volume", "path", "type"}, as the tree view's own checkboxes carry them) from an
        open browse session, in the background -- watch it with jobs2(). Walking a folder and reading everything out of a backup can take a
        while, the same reason browse_open_start is a job too; once the job's status is "done", get the file with browse_zip_path(bid), and its
        suggested name with browse_zip_name(bid)."""
        h = self._browse_handle(bid)
        if not items:
            raise V.VMBackupError("Nothing is selected to download.")
        h["zip_name"] = self._zip_file_name(h["vid"], h.get("point_time"), items)

        def fn():
            zpath = h["dir"] / "selection.zip"
            zpath.unlink(missing_ok=True)
            count, cut_short = 0, False
            with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
                for it in items:
                    if count >= MAX_ZIP_FILES:
                        cut_short = True
                        break
                    vol, kind = str(it.get("volume", "")), it.get("type")
                    try:
                        path = prefetch.clean_path(it.get("path", "/"))
                    except prefetch.DiskError:
                        continue
                    try:
                        paths = [path] if kind == "file" else prefetch.walk_files(h["store"], vol, path, limit=MAX_ZIP_FILES - count)
                        for fpath in paths:
                            if self._zip_one_file(z, h["store"], vol, fpath):
                                count += 1
                            if count >= MAX_ZIP_FILES:
                                cut_short = True
                                break
                    except prefetch.DiskError:
                        continue
            size = zpath.stat().st_size
            self.c.audit.log("vmbackup.file_downloaded", vm=h["vid"], destination=h.get("destination", ""), point=h["point"], volume="(selection)",
                              path=f"{count} file(s) from {len(items)} selected item(s)", bytes=size)
            return {"files": count, "size": size, "cut_short": cut_short}

        return self._jobs2.start({"kind": "zip", "bid": bid}, fn)

    @staticmethod
    def _zip_one_file(z, store, vol, path) -> bool:
        try:
            size, chunks = prefetch.open_path(store, vol, path)
        except prefetch.DiskError:
            return False
        arc = path.lstrip("/") or "file"
        with z.open(arc, "w") as out:
            for chunk in chunks:
                out.write(chunk)
        return True

    def browse_zip_path(self, bid) -> Path:
        """Where browse_download_selected's own zip file landed, once its job is done -- for the download endpoint to stream. Raises
        VMBackupError if the browse session has since closed, or nothing has been zipped yet (zip it again first)."""
        h = self._browse_handle(bid)
        p = h["dir"] / "selection.zip"
        if not p.exists():
            raise V.VMBackupError("Nothing has been zipped for this preview yet.")
        return p

    def browse_zip_name(self, bid) -> str:
        """The name browse_download_selected worked out for this zip -- for the download endpoint's Content-Disposition header, which is what a
        browser actually names the saved file by (it wins over whatever name the page itself suggests)."""
        return self._browse_handle(bid).get("zip_name") or "selected-files.zip"

    def browse_close(self, bid) -> None:
        """One caller is done with this session. A session a search kept open can be handed out to more than one caller at once (see
        _bump_browse_ref) -- a "Download selected" click right after a search, say, and a later repeat of that search landing on the same point
        before either has closed it -- so this only actually tears the scratch disk down once every caller that was handed this bid has closed
        it, not the first. close_all_browse and the TTL reaper (_browse_gc) both ignore this and tear down regardless: a vault lock or 30
        minutes of silence ends a session whatever anyone still thinks they hold."""
        h = None
        with self._browse_lock:
            cur = self._browse.get(bid)
            if cur is not None:
                cur["refs"] = cur.get("refs", 1) - 1
                if cur["refs"] <= 0:
                    h = self._browse.pop(bid)
        if h:
            self._browse_discard(h)

    def close_all_browse(self) -> None:
        """Called as the vault locks: a scratch disk is plain data on disk, not something the vault protects, so it is cleaned up here rather than
        left for the next unlock to find."""
        with self._browse_lock:
            taken = [self._browse.pop(bid) for bid in list(self._browse)]
        for h in taken:
            self._browse_discard(h)

    def _browse_discard(self, h) -> None:
        try:
            h["store"].close()
        except Exception:
            pass
        shutil.rmtree(h["dir"], ignore_errors=True)

    def _browse_gc(self) -> None:
        with self._browse_lock:
            taken = [self._browse.pop(bid) for bid, h in list(self._browse.items()) if time.time() - h["t"] > BROWSE_TTL]
        for h in taken:
            self._browse_discard(h)

    # ---- cross-backup search: find a file by name, everywhere or on one machine, across a date or a date range --------------------------------
    def search_start(self, dest_id, query, vid=None, since=None, until=None) -> dict:
        """Start a cross-backup search in the background and hand back a job at once -- watch it with jobs2(); its result, once status is
        "done", is the {"results", "errors", "points_searched", "points_available", "truncated"} shape _search_body returns. Reconstructing up
        to MAX_SEARCH_POINTS points in turn, even with ChainDisk's lighter decrypt-only reconstruction, can still add up to longer than a reverse
        proxy in front of this page will hold a plain request open for -- the same reason run_now and browse_open_start are jobs too. The cheap
        checks (is a query even given, is pytsk3 installed, is vid real) stay synchronous, so a bad request fails at once rather than after a
        trip through the job list."""
        if not prefetch.available():
            raise V.VMBackupError("This server cannot read machine disks (the pytsk3 package is missing).")
        query = (query or "").strip()
        if not query:
            raise V.VMBackupError("Type something to search for.")
        vid = V.clean_vid(vid) if vid else None

        def fn():
            return self._search_body(dest_id, query, vid, since, until)
        return self._jobs2.start({"kind": "search", "query": query[:120], "scope": vid or "everywhere"}, fn)

    def _find_open_session(self, vid, dest_id, point_id):
        """An already-open browse session for exactly this point, if there is one -- a "File Level Restore" dialog someone has open on it, or a
        kept reconstruction from an earlier search that matched it -- reused for searching instead of building another. Without this, searching
        the same point more than once (trying a few different terms, say) would reconstruct it fresh and keep yet another session open each
        time, filling up MAX_BROWSE_SESSIONS with duplicates of the same point and leaving genuinely different points nowhere to go. This only
        looks, and keeps the session's "last touched" time fresh while it's at it -- it does NOT hand out a reference the caller must later
        close (see _bump_browse_ref for that): a search that touches a point but finds nothing there must not leave a reference nobody will ever
        release. Returns (bid, store), or (None, None) if nothing is open for it yet."""
        with self._browse_lock:
            for bid, h in self._browse.items():
                if h["vid"] == vid and h.get("destination") == dest_id and h["point"] == point_id:
                    h["t"] = time.time()
                    return bid, h["store"]
        return None, None

    def _bump_browse_ref(self, bid) -> None:
        """One more caller is being handed this already-open session's bid and will eventually call browse_close on it -- bump its reference
        count so close only tears it down once every holder has let go, not the first (a "Download selected" click right after a search, and a
        later repeat of that search landing on the same point before either has closed it, both end up holding the same bid)."""
        with self._browse_lock:
            h = self._browse.get(bid)
            if h is not None:
                h["refs"] = h.get("refs", 1) + 1

    def _keep_as_browse_session(self, store, scratch_dir, vid, dest_id, point_id, point_time):
        """Register a freshly-built reconstruction as a real browse session -- the same bookkeeping browse_open_start itself uses, with its own
        first reference already counted -- so that a "Download selected" click right after a search that matched this point can zip straight
        out of it instead of reconstructing the whole backup all over again: decrypting the chain is the slow part here, not the search, so
        paying it twice for the same point would double the wait for nothing. Bounded by the same MAX_BROWSE_SESSIONS as any other open preview
        (stale ones are reaped first); returns the new bid, or None if that cap is still reached, in which case the caller tears the
        reconstruction down itself and a later download just reconstructs fresh, same as it always has."""
        self._browse_gc()
        with self._browse_lock:
            if len(self._browse) >= MAX_BROWSE_SESSIONS:
                return None
            bid = uuid.uuid4().hex[:12]
            self._browse[bid] = {"store": store, "dir": scratch_dir, "t": time.time(), "vid": vid, "point": point_id, "destination": dest_id,
                                  "point_time": point_time, "refs": 1}
        self.c.audit.log("vmbackup.browse_opened", vm=vid, destination=dest_id, point=point_id)
        return bid

    def _search_one(self, dest_id, v, p, query, names):
        """Search one backup point -- the unit of work _search_body hands to its thread pool, several running at once. Reuses an already-open
        session for this exact point if there is one (_find_open_session) instead of reconstructing it fresh. Most of the time a fresh
        reconstruction takes is spent waiting on the destination (a NAS or the cloud) or inside ChainDisk's own decrypt, which like any real
        crypto library releases the GIL while it works, so this genuinely overlaps across threads rather than just taking turns. Returns
        (result_dict_or_None, [error_dicts], stopped_early).

        A point that turns up a match hands back a "bid" the frontend can download straight from -- a freshly-reconstructed one is kept open as
        a brand new session (its own first reference already counted); a reused one gets its reference count bumped, since the frontend that
        receives this result will, like any other holder, eventually call browse_close on it. A point that matched nothing is left exactly as
        it was found if it was reused (no reference was ever handed out for it, so there is none to release), or torn down at once if this call
        built it fresh."""
        bid, store = self._find_open_session(v, dest_id, p["id"])
        reused, scratch_dir, target = bid is not None, None, None
        if not reused:
            try:
                store, scratch_dir, target = self._reconstruct(v, dest_id, p["id"], uuid.uuid4().hex[:12])
            except V.VMBackupError as e:
                return None, [{"vid": v, "point": p["id"], "message": str(e)}], False
        matches, errors, stopped = [], [], False
        try:
            for vol in prefetch.volumes(store):
                try:
                    found = prefetch.find(store, vol["id"], query, limit=SEARCH_MAX_MATCHES_PER_POINT - len(matches), budget=SEARCH_VOLUME_BUDGET)
                except prefetch.DiskError as e:
                    errors.append({"vid": v, "point": p["id"], "message": str(e)})
                    continue
                matches.extend({**m, "volume": vol["id"]} for m in found["matches"])
                if found["truncated"]:
                    stopped = True
                if len(matches) >= SEARCH_MAX_MATCHES_PER_POINT:
                    break
        except prefetch.DiskError as e:                         # e.g. volumes() itself could not make sense of this one point's disk
            errors.append({"vid": v, "point": p["id"], "message": str(e)})

        if matches:
            if reused:
                self._bump_browse_ref(bid)
            else:
                bid = self._keep_as_browse_session(store, scratch_dir, v, dest_id, p["id"], p["time"])
                if bid is None:
                    store.close()
                    shutil.rmtree(scratch_dir, ignore_errors=True)
        else:
            bid = None
            if not reused:
                store.close()
                shutil.rmtree(scratch_dir, ignore_errors=True)

        result = None
        if matches:
            vm_name = names.get(v) or (target and (target.get("vm_meta") or {}).get("name")) or v
            result = {"vid": v, "vm_name": vm_name, "point_id": p["id"], "point_time": p["time"], "point_type": p["type"],
                      "matches": matches, "bid": bid}
        return result, errors, stopped

    def _search_body(self, dest_id, query, vid=None, since=None, until=None) -> dict:
        """Files or folders whose name holds `query` (case-insensitive), in complete backup points at `dest_id`: every machine that has backups
        there (vid=None, "everywhere"), or just one (vid). since/until (epoch seconds) narrow it to points made in that span; given neither, the
        newest points are searched first. Up to SEARCH_WORKERS backup points are reconstructed and searched at once, in newest-first batches,
        rather than one at a time -- each one is mostly waiting on the destination or on its own decrypt, so this genuinely speeds a search up
        rather than just doing the same work in a different order. A search is still bounded on purpose -- MAX_SEARCH_POINTS points at most,
        SEARCH_OVERALL_BUDGET seconds at most, checked between batches -- and says in the result when it stopped early, rather than silently
        leaving some backups unsearched. require_allowed=False: searching must keep working at a destination the administrator has since turned
        off for new backups, the same as restoring or browsing one already there."""
        root = self._dest_root(dest_id, require_allowed=False)
        vids = [vid] if vid else V.list_machines(root)
        names = {m["id"]: m["name"] for m in self.machines()}
        candidates = []
        for v in vids:
            for p in V.list_points(self._machine_root(dest_id, v, require_allowed=False)):
                if not p["complete"]:
                    continue
                if since is not None and p["time"] < since:
                    continue
                if until is not None and p["time"] > until:
                    continue
                candidates.append((v, p))
        candidates.sort(key=lambda vp: vp[1]["time"], reverse=True)
        points_available = len(candidates)
        candidates = candidates[:MAX_SEARCH_POINTS]
        deadline = time.time() + SEARCH_OVERALL_BUDGET
        results, errors, total_matches, searched = [], [], 0, 0
        stopped_early = points_available > len(candidates)
        pending = list(candidates)
        with ThreadPoolExecutor(max_workers=SEARCH_WORKERS) as ex:
            while pending:
                if time.time() >= deadline or total_matches >= SEARCH_MAX_MATCHES_TOTAL:
                    stopped_early = True
                    break
                batch, pending = pending[:SEARCH_WORKERS], pending[SEARCH_WORKERS:]
                for fut in as_completed([ex.submit(self._search_one, dest_id, v, p, query, names) for v, p in batch]):
                    result, errs, stopped = fut.result()
                    searched += 1
                    errors.extend(errs)
                    stopped_early = stopped_early or stopped
                    if result:
                        total_matches += len(result["matches"])
                        results.append(result)
        if pending:
            stopped_early = True
        results.sort(key=lambda r: r["point_time"], reverse=True)   # batches can finish out of order; keep the newest-first promise regardless
        self.c.audit.log("vmbackup.search", query=query[:120], scope=(vid or "everywhere"), points=searched)
        return {"results": results, "errors": errors, "points_searched": len(candidates), "points_available": points_available, "truncated": stopped_early}

    def forget(self, admin_pw, vid, dest_id) -> None:
        """Remove every VM Backup of this machine at this destination (the machine itself is untouched). For when a machine is deleted, or the
        administrator no longer wants its history kept there -- including a destination they have since turned off for new backups (require_
        allowed=False): removing old data from it must not first require turning it back on."""
        vid = V.clean_vid(vid)
        root = self._machine_root(dest_id, vid, require_allowed=False)
        if not root.exists():
            return
        self.c.admin(admin_pw, "vmbackup.forget", vm=vid, destination=dest_id)
        shutil.rmtree(root, ignore_errors=True)
        plan = self.plan_get()
        if vid in plan["machines"]:
            plan["machines"] = [m for m in plan["machines"] if m != vid]
            self.c.index.kv_set(PLAN_KEY, json.dumps(plan))
            self.c.index.save()
        self.c.audit.log("vmbackup.forgotten", vm=vid, destination=dest_id)

    def delete_backup(self, admin_pw, vid, dest_id, point_id) -> dict:
        """Permanently delete one backup -- for real, off wherever this destination actually keeps it (this server's own drive, a NAS, or the
        cloud), not merely out of the list. Takes whatever else depends on it along too (see points_to_delete in vmbackup.py): deleting a full
        or an incremental also removes everything after it in the same chain that could only be restored by replaying this one first; a
        differential can be deleted alone. Returns {"deleted": how many backup points were actually removed}. Cannot be undone. require_allowed
        =False: deleting old data from a destination must keep working after the administrator has since turned it off for new backups."""
        vid = V.clean_vid(vid)
        root = self._machine_root(dest_id, vid, require_allowed=False)
        points = V.points_to_delete(V.list_points(root), point_id)
        self.c.admin(admin_pw, "vmbackup.delete", vm=vid, destination=dest_id, point=point_id, points=len(points))
        for p in points:
            shutil.rmtree(p["path"], ignore_errors=True)
        self._prune_if_empty(root)
        self.c.audit.log("vmbackup.deleted", vm=vid, destination=dest_id, point=point_id, points=len(points))
        return {"deleted": len(points)}

    def _prune_if_empty(self, machine_root: Path) -> None:
        """Removes a machine's own backup folder at one destination once nothing real is left in it (its last point just got deleted) --
        otherwise an empty folder would keep machines_with_history() (and so the Backup History list) reporting this machine as having history
        here forever, long after every actual backup of it is gone."""
        try:
            next(machine_root.iterdir())
        except (OSError, StopIteration):
            try:
                machine_root.rmdir()
            except OSError:
                pass

    def _sweep_incomplete_points(self) -> int:
        """Removes every backup point folder, at every destination this server knows about, for every machine, that was never finished (see
        run_backup's own sweep in vmbackup.py for why one left behind is permanent, unrestorable waste). Skips a machine with a backup currently
        running here (its newest point may genuinely still be mid-write) -- everything else found this way is safe to remove regardless of which
        kind of destination it is on. Returns how many stray point folders were removed."""
        running = {j["vid"] for j in self._jobs.values() if j["status"] in ("running", "cancelling")}
        removed = 0
        for d in self.destinations():
            try:
                root = self._dest_root(d["id"], require_allowed=False)
            except V.VMBackupError:
                continue
            for vid in V.list_machines(root):
                if vid in running:
                    continue
                machine_root = self._machine_root(d["id"], vid, require_allowed=False)
                for p in V.list_points(machine_root):
                    if not p["complete"]:
                        shutil.rmtree(p["path"], ignore_errors=True)
                        removed += 1
                self._prune_if_empty(machine_root)
        return removed

    def _sweep_scratch(self) -> int:
        """Removes every scratch folder at every destination that is not a browse session actually open right now (matched against self._browse,
        never torn down out from under a session genuinely in use) -- see "a scratch disk left over this way" in __init__ and the module
        docstring above close_all_browse for why one can otherwise be left behind for good: a server restart (or any harder crash) drops the
        only record of an open session, since it lives in memory only, so neither the TTL reaper nor the vault-lock cleanup ever finds it again.
        Applies the same way to every kind of destination (this server's own drive, a NAS, or the cloud) -- none of them are special-cased.
        Returns how many stray scratch folders were removed. Best-effort: called from a background thread at startup as well as from
        clean_stray, so any failure here (an unreachable destination, a storage subsystem not fully ready yet) is swallowed rather than raised --
        there is always a later chance to sweep again."""
        try:
            with self._browse_lock:
                known = {f"browse-{bid}" for bid in self._browse}
            removed = 0
            for d in self.destinations():
                try:
                    root = self._dest_root(d["id"], require_allowed=False)
                except V.VMBackupError:
                    continue
                scratch = root.parent / ".vmbackup-scratch"
                try:
                    entries = list(scratch.iterdir())
                except OSError:
                    continue
                for e in entries:
                    if e.is_dir() and e.name not in known:
                        shutil.rmtree(e, ignore_errors=True)
                        removed += 1
            return removed
        except Exception:
            return 0

    def clean_stray(self, admin_pw) -> dict:
        """An admin-approved sweep for immediate relief, rather than waiting for the next backup (which sweeps its own destination's incomplete
        points on its own) or the next vault unlock (which sweeps every destination's scratch folders on its own): removes every stray, already-
        unusable file this feature can be leaving behind at any destination -- backup points that never finished, and scratch folders from
        preview/search sessions that are not open right now. Nothing a person could restore or look inside is ever touched. Returns
        {"points": how many stray point folders were removed, "scratch": how many stray scratch folders were removed}."""
        self.c.admin(admin_pw, "vmbackup.clean_stray")
        points = self._sweep_incomplete_points()
        scratch = self._sweep_scratch()
        self.c.audit.log("vmbackup.cleaned_stray", points=points, scratch=scratch)
        return {"points": points, "scratch": scratch}
