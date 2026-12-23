"""VM Backup & Disaster Recovery, wired to a running server: the one backup plan (which machines, one destination, how long to keep backups and
which steady-state type to keep between full backups), the administrator's opt-in for each Storage destination, and running a backup or a restore for
real -- opening the machine's own disks through core's existing, already-keyed DiskStore cache, deriving the one key a plan's backups use for a machine
through the same private/shared key resolution every other per-machine secret in Yado One goes through (core._vsub), and writing into a destination's
own folder, resolved the same way Storage resolves a pool's or a connection's own mount.

vmos/vmbackup.py does the actual file work and knows nothing about core, VMs, or the vault; this file is the glue, and mirrors the shape of
vmos/stor/manager.py (self.c = core, admin-gated writes through core.admin, state kept in the vault's own index)."""
from __future__ import annotations

import json
import os
import shutil
import threading
import time
import uuid
from pathlib import Path

from . import prefetch
from . import vmbackup as V
from .blockstore import DiskStore
from .stor import cmds as C

ALLOWED_KEY = "vmbk:allowed"
PLAN_KEY = "vmbk:plan"
STEADY_TYPES = ("incremental", "differential")
BROWSE_TTL = 1800            # a browse session left open with nothing asked of it this long is reaped: it is scratch space, not a restore
MAX_BROWSE_SESSIONS = 8      # a reconstructed backup is real scratch disk space on the destination; this bounds how many can be open at once
MAX_SEARCH_POINTS = 12       # how many backup points one search looks through, newest first -- a hard cap so "everywhere" cannot reconstruct the whole history
SEARCH_VOLUME_BUDGET = 6.0   # seconds to spend walking one file system before moving on
SEARCH_OVERALL_BUDGET = 30.0  # seconds the whole search is allowed before it stops and says it stopped early, rather than quietly skipping backups
SEARCH_MAX_MATCHES_PER_POINT = 100
SEARCH_MAX_MATCHES_TOTAL = 300


class VMBackupManager:
    def __init__(self, core):
        self.c = core
        self._browse = {}        # handle -> {store, dir, t, vid, point}: open "look inside a backup" sessions, each its own throwaway disk
        self._last_tick = 0.0
        self._jobs = {}           # jid -> {id, vid, vm_name, type, destination, status, point, error, started, finished}: backups started with
                                   # wait=False (the "Back up now" button), running in the background or finished within the last hour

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

    def _dest_root(self, dest_id) -> Path:
        """Where this destination's VM Backups actually live: a folder of its own, next to Storage's "yado" volumes folder but never inside it."""
        if dest_id not in self._allowed():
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

    def _scratch_dir(self, dest_id) -> Path:
        d = self._dest_root(dest_id).parent / ".vmbackup-scratch"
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

    def machines(self) -> list[dict]:
        return [{"id": v["id"], "name": v["name"]} for v in self.c.index.vms()]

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

    def points(self, vid, dest_id) -> list[dict]:
        vid = V.clean_vid(vid)
        return [{k: v for k, v in p.items() if k != "path"} for p in V.list_points(self._dest_root(dest_id) / vid)]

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
        if not self.c.key_is_loaded(vid):
            raise V.VMBackupError("This machine is locked. Only the person it belongs to can back it up, by signing in.")
        if any(j["status"] in ("running", "cancelling") and j["vid"] == vid for j in self._jobs.values()):
            raise V.VMBackupError("This machine is already being backed up. Wait for that to finish.")
        vm = self.c.index.vm(vid)
        root = self._dest_root(plan["destination"]) / vid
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
        vid = V.clean_vid(vid)
        return [{k: v for k, v in p.items() if k != "path"} for p in V.restore_plan(V.list_points(self._dest_root(dest_id) / vid), point_id)]

    def restore_now(self, admin_pw, vid, dest_id, point_id, to="existing", new_name=None) -> dict:
        vid = V.clean_vid(vid)
        root = self._dest_root(dest_id) / vid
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
    def _reconstruct(self, vid, dest_id, point_id, tag):
        """Build a throwaway scratch DiskStore holding one backup point's disk0, fully reconstructed and ready to read -- the one piece of real
        work both browse_open (keeps it open for a while, under its own handle) and search (reads it once and discards it immediately) share.
        The scratch disk is never a real machine: it is not in self.c.index.vms(), its keys are random and kept only in memory. The caller owns
        the returned store and directory and must clean both up itself (store.close(), then shutil.rmtree)."""
        vid = V.clean_vid(vid)
        root = self._dest_root(dest_id) / vid
        target = next((p for p in V.list_points(root) if p["id"] == point_id and p["complete"]), None)
        if not target:
            raise V.VMBackupError("That backup point was not found.")
        scratch_dir = self._scratch_dir(dest_id) / f"browse-{tag}"
        size = int((target.get("vm_meta") or {}).get("size") or (1 << 30))
        store = DiskStore.create(scratch_dir, f"vmbk-browse-{tag}", size, os.urandom(64), os.urandom(32), os.urandom(32),
                                  self.c.vault.admin_pub, name="disk0", max_snaps=0)
        try:
            V.apply_restore(root, {"disk0": store}, point_id, self._key_for(vid), vid, scratch_dir)
        except BaseException:
            store.close()
            shutil.rmtree(scratch_dir, ignore_errors=True)
            raise
        return store, scratch_dir, target

    def browse_open(self, vid, dest_id, point_id) -> str:
        """Reconstruct a backup point's disk0 and return a handle for browse_volumes/browse_list/browse_file/browse_close. Its scratch files are
        deleted when the handle is closed, or reaped after being left open too long (BROWSE_TTL) or at vault lock (close_all_browse)."""
        if not prefetch.available():
            raise V.VMBackupError("This server cannot read machine disks (the pytsk3 package is missing).")
        vid = V.clean_vid(vid)
        self._browse_gc()
        if len(self._browse) >= MAX_BROWSE_SESSIONS:
            raise V.VMBackupError("Too many backup previews are open at once. Close one first, then try again.")
        bid = uuid.uuid4().hex[:12]
        store, scratch_dir, _ = self._reconstruct(vid, dest_id, point_id, bid)
        self._browse[bid] = {"store": store, "dir": scratch_dir, "t": time.time(), "vid": vid, "point": point_id, "destination": dest_id}
        self.c.audit.log("vmbackup.browse_opened", vm=vid, destination=dest_id, point=point_id)
        return bid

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

    def browse_close(self, bid) -> None:
        h = self._browse.pop(bid, None)
        if h:
            self._browse_discard(h)

    def close_all_browse(self) -> None:
        """Called as the vault locks: a scratch disk is plain data on disk, not something the vault protects, so it is cleaned up here rather than
        left for the next unlock to find."""
        for bid in list(self._browse):
            self._browse_discard(self._browse.pop(bid))

    def _browse_discard(self, h) -> None:
        try:
            h["store"].close()
        except Exception:
            pass
        shutil.rmtree(h["dir"], ignore_errors=True)

    def _browse_gc(self) -> None:
        stale = [bid for bid, h in self._browse.items() if time.time() - h["t"] > BROWSE_TTL]
        for bid in stale:
            self._browse_discard(self._browse.pop(bid))

    # ---- cross-backup search: find a file by name, everywhere or on one machine, across a date or a date range --------------------------------
    def search(self, dest_id, query, vid=None, since=None, until=None) -> dict:
        """Files or folders whose name holds `query` (case-insensitive), in complete backup points at `dest_id`: every machine that has backups
        there (vid=None, "everywhere"), or just one (vid). since/until (epoch seconds) narrow it to points made in that span; given neither, the
        newest points are searched first. A search is bounded on purpose -- MAX_SEARCH_POINTS points at most, SEARCH_OVERALL_BUDGET seconds at
        most -- and says in the result when it stopped early, rather than silently leaving some backups unsearched."""
        if not prefetch.available():
            raise V.VMBackupError("This server cannot read machine disks (the pytsk3 package is missing).")
        query = (query or "").strip()
        if not query:
            raise V.VMBackupError("Type something to search for.")
        root = self._dest_root(dest_id)
        vids = [V.clean_vid(vid)] if vid else V.list_machines(root)
        names = {m["id"]: m["name"] for m in self.machines()}
        candidates = []
        for v in vids:
            for p in V.list_points(root / v):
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
        results, errors, total_matches = [], [], 0
        stopped_early = points_available > len(candidates)
        for v, p in candidates:
            if time.time() >= deadline:
                stopped_early = True
                break
            try:
                store, scratch_dir, target = self._reconstruct(v, dest_id, p["id"], uuid.uuid4().hex[:12])
            except V.VMBackupError as e:
                errors.append({"vid": v, "point": p["id"], "message": str(e)})
                continue
            matches = []
            try:
                for vol in prefetch.volumes(store):
                    if time.time() >= deadline:
                        stopped_early = True
                        break
                    try:
                        found = prefetch.find(store, vol["id"], query, limit=SEARCH_MAX_MATCHES_PER_POINT - len(matches), budget=SEARCH_VOLUME_BUDGET)
                    except prefetch.DiskError as e:
                        errors.append({"vid": v, "point": p["id"], "message": str(e)})
                        continue
                    matches.extend({**m, "volume": vol["id"]} for m in found["matches"])
                    if found["truncated"]:
                        stopped_early = True
                    if len(matches) >= SEARCH_MAX_MATCHES_PER_POINT:
                        break
            except prefetch.DiskError as e:                     # e.g. volumes() itself could not make sense of this one point's disk
                errors.append({"vid": v, "point": p["id"], "message": str(e)})
            finally:
                store.close()
                shutil.rmtree(scratch_dir, ignore_errors=True)
            if matches:
                total_matches += len(matches)
                results.append({"vid": v, "vm_name": names.get(v) or (target.get("vm_meta") or {}).get("name") or v,
                                 "point_id": p["id"], "point_time": p["time"], "point_type": p["type"], "matches": matches})
            if total_matches >= SEARCH_MAX_MATCHES_TOTAL:
                stopped_early = True
                break
        self.c.audit.log("vmbackup.search", query=query[:120], scope=(vid or "everywhere"), points=len(results) + len(errors))
        return {"results": results, "errors": errors, "points_searched": len(candidates), "points_available": points_available, "truncated": stopped_early}

    def forget(self, admin_pw, vid, dest_id) -> None:
        """Remove every VM Backup of this machine at this destination (the machine itself is untouched). For when a machine is deleted, or the
        administrator no longer wants its history kept there."""
        vid = V.clean_vid(vid)
        root = self._dest_root(dest_id) / vid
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
