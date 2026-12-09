import asyncio
import hashlib
import hmac
import os
import secrets
import shutil
import sys
import time
from pathlib import Path
from urllib.parse import urlparse
from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from .blockstore import IntegrityError
from .config import Config
from .catalog import NetError
from .core import VMOS, VMOSError
from .crypto import PolicyError
from . import selftest, syscheck
from .vault import AuthError, LockedOut

STATIC = Path(__file__).parent / "static"


class Pw(BaseModel):
    admin_password: str = Field(min_length=1)


class InitIn(BaseModel):
    volume_password: str
    admin_password: str
    setup_code: str = ""


class UnlockIn(BaseModel):
    volume_password: str


class CreateIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    size_gb: float = Field(20, gt=0, le=4096)
    mem_mb: int = Field(2048, ge=256, le=262144)
    cpus: int = Field(2, ge=1, le=64)
    iso_image: str | None = None            # a file name from the image library
    profile: str = Field("virtio", pattern="^(virtio|compat)$")


class ImportIn(BaseModel):
    image: str                              # a file name from the image library
    name: str = Field(min_length=1, max_length=80)
    mem_mb: int = Field(2048, ge=256, le=262144)
    cpus: int = Field(2, ge=1, le=64)
    profile: str = Field("virtio", pattern="^(virtio|compat)$")


class DownloadIn(BaseModel):
    entry_id: str = Field(min_length=1, max_length=40)
    name: str = Field(min_length=1, max_length=80)
    size_gb: float = Field(20, gt=0, le=4096)
    mem_mb: int = Field(2048, ge=256, le=262144)
    cpus: int = Field(2, ge=1, le=64)
    profile: str = Field("virtio", pattern="^(virtio|compat)$")
    url: str | None = Field(None, max_length=2000)       # only used for guided entries (Windows) and custom links
    sha256: str = Field("", pattern="^([0-9a-fA-F]{64})?$")
    keep_iso: bool = False
    windows_helper: bool = False                        # any Windows entry: install Python, the virtio driver and the VMOS helper at first sign-in
    win11_helper: bool = False                          # Windows 11 only: attach the setup answer file that skips the TPM / Secure Boot checks


class PatchIn(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=80)
    mem_mb: int | None = Field(None, ge=256, le=262144)
    cpus: int | None = Field(None, ge=1, le=64)
    profile: str | None = Field(None, pattern="^(virtio|compat)$")


class FavIn(BaseModel):
    kind: str = Field(pattern="^(vm|file)$")
    vm_id: str
    path: str = ""
    label: str


class StageIn(BaseModel):
    text: str


class TransferIn(Pw):
    src_vm: str
    dst_vm: str
    name: str = ""
    from_path: str | None = None


class WindowIn(Pw):
    dst_ip: str
    port: int
    proto: str = "tcp"
    ttl: int | None = None


class PwChange(BaseModel):
    new_password: str
    admin_password: str


def create_app(cfg: Config = None, core: VMOS = None) -> FastAPI:
    core = core or VMOS(cfg)
    app = FastAPI(title="VMOS", docs_url=None, redoc_url=None, openapi_url=None)
    sessions: dict[str, float] = {}

    @app.exception_handler(AuthError)
    async def _auth(_, e):
        return JSONResponse({"error": str(e)}, 401)

    @app.exception_handler(LockedOut)
    async def _lock(_, e):
        return JSONResponse({"error": str(e)}, 429)

    @app.exception_handler(NetError)
    @app.exception_handler(VMOSError)
    @app.exception_handler(PolicyError)
    @app.exception_handler(IntegrityError)
    @app.exception_handler(ValueError)
    async def _bad(_, e):
        return JSONResponse({"error": str(e)}, 400)

    @app.exception_handler(KeyError)
    async def _nf(_, e):
        return JSONResponse({"error": f"not found: {e}"}, 404)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.method not in ("GET", "HEAD") and request.headers.get("x-vmos") != "1":
            return JSONResponse({"error": "missing X-VMOS header"}, 403)     # CSRF: cross-site forms cannot set it
        r = await call_next(request)
        r.headers.update({"Cache-Control": "no-store", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                          "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
        return r

    def valid_token(tok):
        exp = sessions.get(tok or "")
        if not exp or exp < time.time() or not core.vault.unlocked:
            return False
        sessions[tok] = time.time() + core.cfg.session_idle_s
        return True

    def session(request: Request):
        tok = request.cookies.get("vmos")
        if not valid_token(tok):
            raise HTTPException(401, "locked")
        return tok

    S = [Depends(session)]

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/")
    def home():
        return FileResponse(STATIC / "index.html")

    def _secure(request: Request):
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].strip("[]")
        return request.url.scheme == "https" or host in ("localhost", "127.0.0.1", "::1") or os.environ.get("VMOS_COOKIE_SECURE") == "1"

    @app.get("/api/system/info")
    def sys_info(request: Request):
        tok = request.cookies.get("vmos")
        return {"version": __import__("vmos").__version__, "initialised": core.initialised(), "setup_code_required": bool(core.cfg.setup_code),
                "unlocked": valid_token(tok), "secure": _secure(request)}

    @app.get("/api/system/check")
    def sys_check(request: Request):
        if core.initialised() and not valid_token(request.cookies.get("vmos")):
            raise HTTPException(401, "locked")
        checks = syscheck.run(core.cfg, _secure(request))
        return {"checks": checks, "ready": not any(c["blocking"] for c in checks)}

    @app.get("/api/status")
    def status(request: Request):
        tok = request.cookies.get("vmos")
        return {"initialised": core.initialised(), "unlocked": core.vault.unlocked and sessions.get(tok or "", 0) > time.time()}

    @app.post("/api/init")
    def init(b: InitIn, response: Response):
        need = core.cfg.setup_code
        if need and not hmac.compare_digest(b.setup_code.strip().upper().encode(), need.strip().upper().encode()):
            raise AuthError("That setup code is not right. It was printed in the terminal when VMOS was installed.")
        core.init(b.volume_password, b.admin_password)
        return _login(response)

    def _login(response):
        tok = secrets.token_urlsafe(32)
        sessions[tok] = time.time() + core.cfg.session_idle_s
        response.set_cookie("vmos", tok, httponly=True, samesite="strict", secure=bool(os.environ.get("VMOS_TLS_CERT") or os.environ.get("VMOS_COOKIE_SECURE") == "1"), max_age=core.cfg.session_idle_s)
        return {"ok": True}

    @app.post("/api/unlock")
    def unlock(b: UnlockIn, response: Response):
        if not core.vault.unlocked:
            core.unlock(b.volume_password)
        else:
            core.vault.unlock(b.volume_password)        # re-verify when another browser session logs in
        return _login(response)

    @app.post("/api/lock", dependencies=S)
    def lock():
        core.lock()
        sessions.clear()
        return {"ok": True}

    # ---- VMs
    @app.get("/api/vms", dependencies=S)
    def vms():
        core.reap()
        out = []
        for v in core.index.vms():
            if v["name"] == selftest.NAME:
                continue
            v["has_thumb"] = core.runtime.active == v["id"] or (core._vmdir(v["id"]) / "thumb.enc").exists()
            out.append(v)
        return {"vms": out, "active": core.runtime.active, "last": core.index.kv_get("last_workspace")}

    @app.post("/api/vms", dependencies=S)
    def create(b: CreateIn):
        iso = str(core.image_path(b.iso_image)) if b.iso_image else None
        return core.create_vm(b.name, b.size_gb, b.mem_mb, b.cpus, iso, b.profile)

    @app.post("/api/vms/import", dependencies=S)
    def imp(b: ImportIn):
        return core.import_image(str(core.image_path(b.image)), b.name, b.mem_mb, b.cpus, b.profile)

    @app.post("/api/vms/{vid}/open", dependencies=S)
    def open_(vid: str):
        return core.open_vm(vid)

    @app.post("/api/workspace/suspend", dependencies=S)
    def suspend():
        return {"vm": core.suspend_active()}

    @app.post("/api/workspace/restore", dependencies=S)
    def restore_ws():
        return core.restore_last_workspace()

    @app.post("/api/workspace/cycle", dependencies=S)
    def cycle(reverse: bool = False):
        return core.cycle(-1 if reverse else 1)

    @app.post("/api/vms/{vid}/delete", dependencies=S)
    def delete(vid: str, b: Pw):
        core.delete_vm(vid, b.admin_password)
        return {"ok": True}

    @app.patch("/api/vms/{vid}", dependencies=S)
    def patch_vm(vid: str, b: PatchIn):
        return core.update_vm(vid, b.name, b.mem_mb, b.cpus, b.profile)

    @app.get("/api/vms/{vid}/thumb", dependencies=S)
    def thumb(vid: str):
        png = core.thumbnail(vid)
        return Response(png, media_type="image/png") if png else Response(status_code=204)

    @app.post("/api/workspace/shutdown", dependencies=S)
    def shutdown():
        return {"vm": core.shutdown_active()}

    @app.post("/api/workspace/poweroff", dependencies=S)
    def poweroff():
        return {"vm": core.stop_active()}

    @app.get("/api/console", dependencies=S)
    def console():
        c = core.console_info()
        return {"vm": c["vm"], "password": c["password"]} if c else {"vm": None}

    @app.websocket("/api/console/ws")
    async def console_ws(ws: WebSocket):
        if not valid_token(ws.cookies.get("vmos")):
            return await ws.close(code=4401)
        origin = ws.headers.get("origin")
        if origin and urlparse(origin).netloc != ws.headers.get("host"):          # cross-site pages may not drive the console
            return await ws.close(code=4403)
        info = core.console_info()
        if not info:
            return await ws.close(code=4404)
        await ws.accept(subprotocol="binary" if "binary" in (ws.scope.get("subprotocols") or []) else None)
        try:
            reader, writer = await asyncio.open_connection(info["host"], info["port"])
        except OSError:
            return await ws.close(code=1011)

        async def up():
            while True:
                msg = await ws.receive()
                if msg["type"] == "websocket.disconnect":
                    return
                data = msg.get("bytes") or (msg.get("text") or "").encode()
                if data:
                    writer.write(data)
                    await writer.drain()

        async def down():
            while True:
                data = await reader.read(65536)
                if not data:
                    return
                await ws.send_bytes(data)

        tasks = [asyncio.create_task(up()), asyncio.create_task(down())]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in tasks:
                t.cancel()
            writer.close()
            try:
                await ws.close()
            except Exception:
                pass

    # ---- image library
    # ---- online OS catalog + downloads
    @app.get("/api/catalog", dependencies=S)
    def catalog_get(refresh: bool = False):
        core.catalog.scan(force=refresh)
        return core.catalog.snapshot()

    @app.post("/api/downloads", dependencies=S)
    def dl_start(b: DownloadIn):
        if b.entry_id == "custom":
            if not b.url:
                raise VMOSError("Paste the https:// address of the installer.")
            e = {"id": "custom", "family": "custom", "label": "Custom link", "version": "", "edition": b.url.rsplit("/", 1)[-1][:60] or "installer",
                 "url": b.url, "sha256": "", "size": 0, "guided": False}
        else:
            e = core.catalog.get(b.entry_id)
            if not e:
                raise VMOSError("That operating system is no longer in the list. Refresh the list and pick it again.")
        return core.downloads.start(e, b.name, b.size_gb, b.mem_mb, b.cpus, b.profile, url=b.url, sha256=b.sha256, keep_iso=b.keep_iso, win11_helper=b.win11_helper, windows_helper=b.windows_helper)

    @app.get("/api/downloads", dependencies=S)
    def dl_list():
        return {"jobs": core.downloads.list()}

    @app.post("/api/downloads/{jid}/cancel", dependencies=S)
    def dl_cancel(jid: str):
        core.downloads.cancel_job(jid)
        return {"ok": True}

    @app.delete("/api/downloads/{jid}", dependencies=S)
    def dl_dismiss(jid: str):
        core.downloads.dismiss(jid)
        return {"ok": True}

    @app.post("/api/vms/{vid}/install-done", dependencies=S)
    def install_done(vid: str):
        return core.install_done(vid)

    @app.get("/api/images", dependencies=S)
    def images():
        return {"images": core.images_list(), "folder": str(core.cfg.images_dir), "max_gb": core.cfg.max_upload_gb}

    @app.put("/api/images/{name}", dependencies=S)
    async def upload(name: str, request: Request):
        n = core.image_name(name)
        cap = core.cfg.max_upload_gb << 30
        want = int(request.headers.get("content-length") or 0)
        d = core.cfg.images_dir
        d.mkdir(parents=True, exist_ok=True)
        if want > cap:
            raise VMOSError(f"That file is larger than the {core.cfg.max_upload_gb} GB upload limit")
        if want and shutil.disk_usage(d).free < want + (1 << 30):
            raise VMOSError("Not enough free space in the image library for that file")
        tmp, h, size = d / f".{n}.part", hashlib.sha256(), 0
        try:
            with open(tmp, "wb") as f:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > cap:
                        raise VMOSError("Upload exceeded the size limit")
                    f.write(chunk)
                    h.update(chunk)
            if not size:
                raise VMOSError("The uploaded file was empty")
            os.replace(tmp, d / n)
        finally:
            tmp.unlink(missing_ok=True)
        core.audit.log("image.upload", name=n, bytes=size, sha256=h.hexdigest())
        return {"name": n, "size": size, "sha256": h.hexdigest()}

    @app.delete("/api/images/{name}", dependencies=S)
    def image_delete(name: str):
        core.image_delete(name)
        return {"ok": True}

    # ---- overview / journey / backups / self-test
    @app.get("/api/overview", dependencies=S)
    def overview():
        return core.overview()

    @app.get("/api/journey", dependencies=S)
    def journey():
        return core.journey()

    @app.get("/api/backups", dependencies=S)
    def backups():
        return {"backups": core.backups_list()}

    @app.post("/api/selftest", dependencies=S)
    def selftest_start():
        return selftest.start(core)

    @app.get("/api/selftest", dependencies=S)
    def selftest_status():
        return core.selftest_job or {"done": True, "steps": [], "ok": None}

    # ---- search / preview / edit
    @app.get("/api/search", dependencies=S)
    def search(q: str):
        return {"hits": core.search(q)}

    @app.post("/api/vms/{vid}/reindex", dependencies=S)
    def reindex(vid: str):
        return {"files": core.reindex(vid)}

    @app.get("/api/preview", dependencies=S)
    def preview(vm: str, path: str):
        return core.preview(vm, path)

    @app.post("/api/buffers/{bid}/stage", dependencies=S)
    def stage(bid: str, b: StageIn):
        core.stage_edit(bid, b.text)
        return {"ok": True}

    @app.post("/api/buffers/{bid}/commit", dependencies=S)
    def commit(bid: str, b: Pw):
        return core.commit_edit(bid, b.admin_password)

    @app.post("/api/buffers/{bid}/close", dependencies=S)
    def close_buf(bid: str):
        core.close_buffer(bid)
        return {"ok": True}

    # ---- favorites
    @app.get("/api/favorites", dependencies=S)
    def favs():
        return {"favorites": core.index.favorites()}

    @app.post("/api/favorites", dependencies=S)
    def add_fav(b: FavIn):
        fid = core.index.add_favorite(b.kind, b.vm_id, b.path, b.label)
        core.index.save()
        return {"id": fid}

    @app.delete("/api/favorites/{fid}", dependencies=S)
    def del_fav(fid: int):
        core.index.del_favorite(fid)
        core.index.save()
        return {"ok": True}

    # ---- snapshots
    @app.get("/api/vms/{vid}/snapshots", dependencies=S)
    def snaps(vid: str):
        return {"snapshots": core.snapshots(vid)}

    @app.post("/api/vms/{vid}/snapshots", dependencies=S)
    def snap(vid: str):
        return core.snapshot(vid)

    @app.post("/api/vms/{vid}/snapshots/override", dependencies=S)
    def snap_override(vid: str, b: Pw):
        return core.snapshot_override_rotate(vid, b.admin_password)

    @app.post("/api/vms/{vid}/snapshots/{sid}/protect", dependencies=S)
    def protect(vid: str, sid: str, b: Pw):
        core.protect(vid, sid, b.admin_password, True)
        return {"ok": True}

    @app.post("/api/vms/{vid}/snapshots/{sid}/unprotect", dependencies=S)
    def unprotect(vid: str, sid: str, b: Pw):
        core.protect(vid, sid, b.admin_password, False)
        return {"ok": True}

    @app.post("/api/vms/{vid}/snapshots/{sid}/restore", dependencies=S)
    def restore(vid: str, sid: str):
        return core.restore(vid, sid)

    @app.get("/api/agent", dependencies=S)
    def agent_status():
        return core.agent_status()

    @app.post("/api/agent/sync", dependencies=S)
    def agent_sync():
        return core.agent_sync()

    @app.get("/api/pending", dependencies=S)
    def pending():
        return core.pending()

    # ---- gateway / transfers / audit / backup / credentials
    @app.get("/api/outbox", dependencies=S)
    def outbox():
        return {"files": core.outbox()}

    @app.post("/api/transfer", dependencies=S)
    def transfer(b: TransferIn):
        return core.transfer(b.src_vm, b.name, b.dst_vm, b.admin_password, b.from_path)

    @app.post("/api/gateway/window", dependencies=S)
    def window(b: WindowIn):
        return core.port_window(b.dst_ip, b.port, b.proto, b.admin_password, b.ttl)

    @app.post("/api/audit", dependencies=S)
    def audit(b: Pw):
        core.admin(b.admin_password, "audit.read")
        ok, bad = core.audit.verify()
        return {"chain_ok": ok, "bad_line": bad, "events": core.audit.read(300)}

    @app.post("/api/backup", dependencies=S)
    def backup():
        return core.backup()

    @app.post("/api/credentials/volume", dependencies=S)
    def chg_vol(b: PwChange):
        core.vault.change_volume_password(b.new_password, b.admin_password)
        core.audit.log("credentials.volume_changed")
        return {"ok": True}

    @app.post("/api/credentials/admin", dependencies=S)
    def chg_admin(b: PwChange):
        core.vault.change_admin_password(b.admin_password, b.new_password)
        core.audit.log("credentials.admin_changed")
        return {"ok": True}

    if core.cfg.host not in ("127.0.0.1", "localhost", "::1") and not core.cfg.setup_code and not core.initialised():
        alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"                 # no look-alike characters
        code = "".join(secrets.choice(alphabet) for _ in range(8))
        core.cfg.setup_code = f"{code[:4]}-{code[4:]}"
        print(f"\n  VMOS setup code: {core.cfg.setup_code}\n  (enter it in the browser to create your vault)\n", file=sys.stderr, flush=True)
    app.state.core = core
    return app
