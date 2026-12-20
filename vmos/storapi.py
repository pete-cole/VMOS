"""Web API of the Storage page: the server's drives, storage pools, volumes and which machines have them. Looking needs the signed-in console; every change needs the administrator's password
(or an open admin window) and is written to the audit log. The Public Preview is refused all of it (previewgate.py denies what it does not list)."""
from __future__ import annotations

from fastapi import Query
from pydantic import BaseModel, Field

from .crypto import PolicyError

PW = Field("", max_length=200)


class DisksIn(BaseModel):
    disks: list[str] = Field(default_factory=list, max_length=32)


class PlanIn(DisksIn):
    name: str = Field("", max_length=60)
    level: str = Field("", max_length=12)
    fs: str = Field("ext4", max_length=8)
    pool_id: str = Field("", max_length=12)


class PoolIn(PlanIn):
    admin_password: str = PW
    confirm_erase: bool = False


class AdoptIn(BaseModel):
    admin_password: str = PW
    name: str = Field("", max_length=60)
    source: str = Field("", max_length=40)


class RemoveIn(BaseModel):
    admin_password: str = PW
    wipe: bool = False
    confirm: str = Field("", max_length=80)


class WipeIn(DisksIn):
    admin_password: str = PW
    confirm: bool = False


class Att(BaseModel):
    vm: str = Field(max_length=40)
    ro: bool = False


class VolumeIn(BaseModel):
    admin_password: str = PW
    name: str = Field("", max_length=60)
    pool: str = Field("", max_length=12)
    size_gb: int = Field(0, ge=0, le=1_000_000)
    attach: list[Att] = Field(default_factory=list, max_length=8)


class AttachIn(BaseModel):
    admin_password: str = PW
    vm: str = Field(max_length=40)
    ro: bool = False


class RenameIn(BaseModel):
    admin_password: str = PW
    name: str = Field("", max_length=60)


class DeleteIn(BaseModel):
    admin_password: str = PW
    confirm: str = Field("", max_length=80)


def register(app, core, S):
    def svc():
        if not core.stor:
            raise PolicyError("Unlock the vault first.")
        return core.stor

    @app.get("/api/stor", dependencies=S)
    def stor_overview():
        return svc().overview()

    @app.get("/api/stor/job", dependencies=S)
    def stor_job():
        return {"job": svc().job()}

    @app.post("/api/stor/rescan", dependencies=S)
    def stor_rescan():
        return {"job": svc().rescan()}

    @app.post("/api/stor/health", dependencies=S)
    def stor_health():
        return {"job": svc().check_health()}

    @app.post("/api/stor/options", dependencies=S)
    def stor_options(b: DisksIn):
        return svc().options(b.disks)

    @app.post("/api/stor/plan", dependencies=S)
    def stor_plan(b: PlanIn):
        return svc().plan_pool(b.model_dump())

    @app.post("/api/stor/pools", dependencies=S)
    def stor_pool_create(b: PoolIn):
        d = b.model_dump()
        return {"job": svc().create_pool(d.pop("admin_password"), d)}

    @app.post("/api/stor/pools/adopt", dependencies=S)
    def stor_pool_adopt(b: AdoptIn):
        return {"job": svc().adopt_pool(b.admin_password, b.name, b.source)}

    @app.post("/api/stor/pools/{pid}/remove", dependencies=S)
    def stor_pool_remove(pid: str, b: RemoveIn):
        return {"job": svc().remove_pool(b.admin_password, pid, b.wipe, b.confirm)}

    @app.post("/api/stor/disks/wipe", dependencies=S)
    def stor_wipe(b: WipeIn):
        return {"job": svc().wipe_disks(b.admin_password, b.disks, b.confirm)}

    @app.post("/api/stor/volumes", dependencies=S)
    def stor_vol_create(b: VolumeIn):
        return {"id": svc().create_volume(b.admin_password, b.name, b.pool, b.size_gb, [a.model_dump() for a in b.attach])}

    @app.post("/api/stor/volumes/{vid}/attach", dependencies=S)
    def stor_vol_attach(vid: str, b: AttachIn):
        svc().attach(b.admin_password, vid, b.vm, b.ro)
        return {"ok": True}

    @app.post("/api/stor/volumes/{vid}/detach", dependencies=S)
    def stor_vol_detach(vid: str, b: AttachIn):
        svc().detach(b.admin_password, vid, b.vm)
        return {"ok": True}

    @app.post("/api/stor/volumes/{vid}/rename", dependencies=S)
    def stor_vol_rename(vid: str, b: RenameIn):
        svc().rename_volume(b.admin_password, vid, b.name)
        return {"ok": True}

    @app.post("/api/stor/volumes/{vid}/delete", dependencies=S)
    def stor_vol_delete(vid: str, b: DeleteIn):
        svc().delete_volume(b.admin_password, vid, b.confirm)
        return {"ok": True}

    @app.get("/api/stor/volumes/{vid}/guide", dependencies=S)
    def stor_vol_guide(vid: str, os: str = Query("linux", pattern="^(linux|windows|macos|freebsd)$"), ro: bool | None = None):
        return svc().guide(vid, os, ro)
