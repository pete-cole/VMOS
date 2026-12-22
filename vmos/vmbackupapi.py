"""Web API of VM Backups: the plan (which machines, one destination, how long to keep backups and which steady-state type), the administrator's
opt-in for each Storage destination, and running a backup or a restore. Looking needs the signed-in console; every change needs the administrator's
password (or an open admin window) and is written to the audit log, the same as Storage's own API. The Public Preview is refused all of it
(previewgate.py denies what it does not list)."""
from __future__ import annotations

from fastapi import Query
from pydantic import BaseModel, Field

from .crypto import PolicyError

PW = Field("", max_length=200)


class DestIn(BaseModel):
    admin_password: str = PW
    on: bool = True


class PlanIn(BaseModel):
    admin_password: str = PW
    machines: list[str] = Field(default_factory=list, max_length=64)
    destination: str = Field("", max_length=64)
    keep_days: float = 30
    steady_type: str = Field("incremental", max_length=16)
    schedule: dict = Field(default_factory=dict)
    new_full_days: float = 0


class RunIn(BaseModel):
    admin_password: str = PW
    kind: str | None = Field(None, max_length=16)


class RestoreIn(BaseModel):
    admin_password: str = PW
    destination: str = Field("", max_length=64)
    point: str = Field(..., max_length=32)
    to: str = Field("existing", pattern="^(existing|new)$")
    new_name: str = Field("", max_length=60)


class ForgetIn(BaseModel):
    admin_password: str = PW
    destination: str = Field("", max_length=64)


def register(app, core, S):
    def svc():
        if not core.vmbk:
            raise PolicyError("Unlock the vault first.")
        return core.vmbk

    @app.get("/api/vmbackup", dependencies=S)
    def vmbackup_overview():
        s = svc()
        return {"destinations": s.destinations(), "plan": s.plan_get(), "machines": s.machines(), "ready": s.ready()}

    @app.post("/api/vmbackup/destinations/{did}", dependencies=S)
    def vmbackup_destination(did: str, b: DestIn):
        return {"destinations": svc().set_allowed(b.admin_password, did, b.on)}

    @app.post("/api/vmbackup/plan", dependencies=S)
    def vmbackup_plan(b: PlanIn):
        return svc().plan_set(b.admin_password, b.machines, b.destination, b.keep_days, b.steady_type, b.schedule, b.new_full_days)

    @app.get("/api/vmbackup/{vid}/points", dependencies=S)
    def vmbackup_points(vid: str, dest: str = Query("", max_length=64)):
        s = svc()
        dest = dest or s.plan_get()["destination"]
        return {"points": s.points(vid, dest) if dest else []}

    @app.post("/api/vmbackup/{vid}/run", dependencies=S)
    def vmbackup_run(vid: str, b: RunIn):
        return svc().run_now(b.admin_password, vid, b.kind)

    @app.get("/api/vmbackup/{vid}/restore-plan/{point}", dependencies=S)
    def vmbackup_restore_plan(vid: str, point: str, dest: str = Query("", max_length=64)):
        s = svc()
        dest = dest or s.plan_get()["destination"]
        return {"apply": s.restore_plan(vid, dest, point) if dest else []}

    @app.post("/api/vmbackup/{vid}/restore", dependencies=S)
    def vmbackup_restore(vid: str, b: RestoreIn):
        s = svc()
        dest = b.destination or s.plan_get()["destination"]
        return s.restore_now(b.admin_password, vid, dest, b.point, b.to, b.new_name)

    @app.post("/api/vmbackup/{vid}/forget", dependencies=S)
    def vmbackup_forget(vid: str, b: ForgetIn):
        s = svc()
        dest = b.destination or s.plan_get()["destination"]
        s.forget(b.admin_password, vid, dest)
        return {"ok": True}
