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


class Where(BaseModel):
    type: str = Field("", max_length=8)
    pool: str = Field("", max_length=12)
    conn: str = Field("", max_length=12)
    sub: str = Field("", max_length=240)


class ShareUser(BaseModel):
    name: str = Field(max_length=40)
    rw: bool = True


class ShareIn(BaseModel):
    admin_password: str = PW
    name: str = Field("", max_length=40)
    where: Where | None = None
    smb: bool = True
    nfs: bool = False
    guest: str = Field("no", max_length=4)
    ro: bool = False
    hidden: bool = False
    comment: str = Field("", max_length=80)
    users: list[ShareUser] = Field(default_factory=list, max_length=100)
    nfs_clients: list[str] = Field(default_factory=list, max_length=50)
    nfs_squash: str = Field("all", max_length=4)
    machines: list[str] = Field(default_factory=list, max_length=100)
    fix: bool = False


class PkgIn(BaseModel):
    admin_password: str = PW
    packages: list[str] = Field(default_factory=list, max_length=12)


class SUserIn(BaseModel):
    admin_password: str = PW
    name: str = Field("", max_length=40)
    password: str = Field("", max_length=200)


class MachinesIn(BaseModel):
    admin_password: str = PW
    machines: list[str] = Field(default_factory=list, max_length=100)


class AdminIn(BaseModel):
    admin_password: str = PW


class HostIn(BaseModel):
    kind: str = Field("smb", max_length=6)
    host: str = Field("", max_length=253)
    port: int | None = Field(None, ge=1, le=65535)


class NasIn(BaseModel):
    admin_password: str = PW
    kind: str = Field("smb", max_length=6)
    name: str = Field("", max_length=60)
    host: str = Field("", max_length=253)
    share: str = Field("", max_length=240)
    export: str = Field("", max_length=240)
    user: str = Field("", max_length=64)
    domain: str = Field("", max_length=64)
    password: str = Field("", max_length=200)
    vers: str = Field("", max_length=6)
    port: int | None = Field(None, ge=1, le=65535)
    iqn: str = Field("", max_length=240)
    chap_user: str = Field("", max_length=64)
    chap_password: str = Field("", max_length=300)
    ro: bool = False
    replace: str = Field("", max_length=12)


class CloudGuideIn(BaseModel):
    pid: str = Field(max_length=40)
    os: str = Field("linux", max_length=8)
    values: dict[str, str] = Field(default_factory=dict)


class CloudIn(BaseModel):
    admin_password: str = PW
    pid: str = Field(max_length=40)
    values: dict[str, str] = Field(default_factory=dict)
    name: str = Field("", max_length=60)
    ro: bool = False
    cache: str = Field("writes", max_length=6)
    cache_gb: int = Field(10, ge=1, le=2000)
    replace: str = Field("", max_length=12)


class ReconnectIn(BaseModel):
    admin_password: str = PW
    name: str | None = Field(None, max_length=60)
    ro: bool | None = None
    cache: str | None = Field(None, max_length=6)
    cache_gb: int | None = Field(None, ge=1, le=2000)


class PoolOnIn(BaseModel):
    admin_password: str = PW
    on: bool = True


class AttachConnIn(BaseModel):
    admin_password: str = PW
    vm: str = Field(max_length=40)
    ro: bool = False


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


    # ---- stage 2: shares, NAS and cloud ------------------------------------------------------------------------------------------------------------
    @app.post("/api/stor/packages", dependencies=S)
    def stor_packages(b: PkgIn):
        return {"job": svc().install_packages(b.admin_password, b.packages)}

    @app.post("/api/stor/shares/apply", dependencies=S)
    def stor_shares_apply(b: AdminIn):
        return svc().apply_shares(b.admin_password)

    @app.post("/api/stor/shares", dependencies=S)
    def stor_share_create(b: ShareIn):
        d = b.model_dump()
        return svc().save_share(d.pop("admin_password"), d)

    @app.post("/api/stor/shares/{sid}", dependencies=S)
    def stor_share_update(sid: str, b: ShareIn):
        d = b.model_dump()
        return svc().save_share(d.pop("admin_password"), d, sid=sid)

    @app.post("/api/stor/shares/{sid}/delete", dependencies=S)
    def stor_share_delete(sid: str, b: AdminIn):
        return svc().delete_share(b.admin_password, sid)

    @app.post("/api/stor/shares/{sid}/machines", dependencies=S)
    def stor_share_machines(sid: str, b: MachinesIn):
        svc().set_share_machines(b.admin_password, sid, b.machines)
        return {"ok": True}

    @app.get("/api/stor/shares/{sid}/guide", dependencies=S)
    def stor_share_guide(sid: str, os: str = Query("linux", pattern="^(linux|windows|macos|freebsd)$"), host: str = Query("", max_length=253), user: str = Query("", max_length=40)):
        return svc().share_guide(sid, os, host, user)

    @app.get("/api/stor/folders", dependencies=S)
    def stor_folders(type: str = Query("system", pattern="^(pool|conn|system)$"), ref: str = Query("", max_length=12)):
        return svc().folders(type, ref)

    @app.post("/api/stor/susers", dependencies=S)
    def stor_suser_add(b: SUserIn):
        return svc().add_suser(b.admin_password, b.name, b.password)

    @app.post("/api/stor/susers/{name}/password", dependencies=S)
    def stor_suser_password(name: str, b: SUserIn):
        return svc().set_suser_password(b.admin_password, name, b.password)

    @app.post("/api/stor/susers/{name}/delete", dependencies=S)
    def stor_suser_delete(name: str, b: AdminIn):
        return svc().delete_suser(b.admin_password, name)

    @app.post("/api/stor/nas/probe", dependencies=S)
    def stor_nas_probe(b: HostIn):
        return svc().probe_nas(b.kind, b.host, b.port)

    @app.post("/api/stor/nas/discover", dependencies=S)
    def stor_nas_discover():
        return svc().discover()

    @app.post("/api/stor/nas/exports", dependencies=S)
    def stor_nas_exports(b: HostIn):
        return svc().nfs_exports(b.host)

    @app.post("/api/stor/nas/connect", dependencies=S)
    def stor_nas_connect(b: NasIn):
        d = b.model_dump()
        pw, rep = d.pop("admin_password"), d.pop("replace")
        return svc().connect_nas(pw, d, replace=rep or None)

    @app.get("/api/stor/cloud/platforms", dependencies=S)
    def stor_cloud_platforms():
        return svc().cloud_summary()

    @app.get("/api/stor/cloud/platforms/{pid}", dependencies=S)
    def stor_cloud_platform(pid: str):
        return svc().cloud_detail(pid)

    @app.post("/api/stor/cloud/guide", dependencies=S)
    def stor_cloud_guide(b: CloudGuideIn):
        return {"steps": svc().cloud_guide(b.pid, b.values, b.os)}

    @app.post("/api/stor/cloud/test", dependencies=S)
    def stor_cloud_test(b: CloudIn):
        return svc().test_cloud(b.admin_password, b.pid, b.values)

    @app.post("/api/stor/cloud/connect", dependencies=S)
    def stor_cloud_connect(b: CloudIn):
        return svc().connect_cloud(b.admin_password, b.pid, b.values, b.name, b.ro, b.cache, b.cache_gb, replace=b.replace or None)

    @app.post("/api/stor/conns/{cid}/reconnect", dependencies=S)
    def stor_conn_reconnect(cid: str, b: ReconnectIn):
        return svc().reconnect(b.admin_password, cid, {k: v for k, v in b.model_dump().items() if k != "admin_password" and v is not None})

    @app.post("/api/stor/conns/{cid}/disconnect", dependencies=S)
    def stor_conn_disconnect(cid: str, b: DeleteIn):
        return svc().disconnect(b.admin_password, cid, b.confirm)

    @app.post("/api/stor/conns/{cid}/pool", dependencies=S)
    def stor_conn_pool(cid: str, b: PoolOnIn):
        return svc().set_conn_pool(b.admin_password, cid, b.on)

    @app.post("/api/stor/conns/{cid}/attach", dependencies=S)
    def stor_conn_attach(cid: str, b: AttachConnIn):
        return svc().attach_connection(b.admin_password, cid, b.vm, b.ro)
