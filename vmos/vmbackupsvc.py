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
from pathlib import Path

from . import vmbackup as V
from .stor import cmds as C

ALLOWED_KEY = "vmbk:allowed"
PLAN_KEY = "vmbk:plan"
STEADY_TYPES = ("incremental", "differential")


class VMBackupManager:
    def __init__(self, core):
        self.c = core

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
        return {"machines": list(p.get("machines") or []), "destination": p.get("destination") or "",
                "keep_days": p.get("keep_days", V.DEFAULT_KEEP_DAYS), "steady_type": p.get("steady_type") or "incremental"}

    def machines(self) -> list[dict]:
        return [{"id": v["id"], "name": v["name"]} for v in self.c.index.vms()]

    def plan_set(self, admin_pw, machines, destination, keep_days, steady_type) -> dict:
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
        self.c.admin(admin_pw, "vmbackup.plan", machines=len(machines), destination=destination, keep_days=keep_days, steady_type=steady_type)
        plan = {"machines": machines, "destination": destination, "keep_days": keep_days, "steady_type": steady_type}
        self.c.index.kv_set(PLAN_KEY, json.dumps(plan))
        self.c.index.save()
        return self.plan_get()

    # ---- per machine ----------------------------------------------------------------------------------------------------------------------------
    def _disks_for(self, vid) -> dict:
        return {d: self.c._store(vid, d) for d in V.DISKS if (self.c._vmdir(vid) / d / "disk.xts").exists()}

    def _key_for(self, vid) -> bytes:
        return self.c._vsub(vid, f"vmbk:{vid}", 32)

    def points(self, vid, dest_id) -> list[dict]:
        return [{k: v for k, v in p.items() if k != "path"} for p in V.list_points(self._dest_root(dest_id) / vid)]

    def run_now(self, admin_pw, vid, kind=None) -> dict:
        plan = self.plan_get()
        if vid not in plan["machines"]:
            raise V.VMBackupError("This machine is not part of the VM Backups plan yet. Add it on the Storage page first.")
        if not plan["destination"]:
            raise V.VMBackupError("No backup destination is set up yet.")
        if not self.c.key_is_loaded(vid):
            raise V.VMBackupError("This machine is locked. Only the person it belongs to can back it up, by signing in.")
        vm = self.c.index.vm(vid)
        root = self._dest_root(plan["destination"]) / vid
        requested = kind or plan["steady_type"]
        if requested != "new_full" and not V.latest_point(V.list_points(root)):
            requested = "full"                                 # nothing to be incremental or differential from yet
        self.c.admin(admin_pw, "vmbackup.run", vm=vm["name"], type=requested, destination=plan["destination"])
        point = V.run_backup(root, self._disks_for(vid), self._key_for(vid), V.vm_meta_snapshot(vm), requested, vid)
        removed = V.apply_retention(root, plan["keep_days"])
        self.c.audit.log("vmbackup.done", vm=vid, type=point["type"], destination=plan["destination"], removed=len(removed["removed"]))
        return {k: v for k, v in point.items() if k != "path"}

    def restore_plan(self, vid, dest_id, point_id) -> list[dict]:
        return [{k: v for k, v in p.items() if k != "path"} for p in V.restore_plan(V.list_points(self._dest_root(dest_id) / vid), point_id)]

    def restore_now(self, admin_pw, vid, dest_id, point_id, to="existing", new_name=None) -> dict:
        root = self._dest_root(dest_id) / vid
        points = V.list_points(root)
        target = next((p for p in points if p["id"] == point_id and p["complete"]), None)
        if not target:
            raise V.VMBackupError("That backup point was not found.")
        key = self._key_for(vid)
        vm_meta = target.get("vm_meta") or {}
        if to == "new":
            name = V.clean_machine_name(new_name or f"{vm_meta.get('name', 'Machine')} (restored)")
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

    def forget(self, admin_pw, vid, dest_id) -> None:
        """Remove every VM Backup of this machine at this destination (the machine itself is untouched). For when a machine is deleted, or the
        administrator no longer wants its history kept there."""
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
