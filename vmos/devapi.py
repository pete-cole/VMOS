"""Web API of the Developers page. Every call needs the console to be signed in, and everything except /api/dev/gate, /api/dev/enter and the plain update progress needs the
administrator's password to have been typed within the last 20 minutes (the page asks for it when it opens)."""
from __future__ import annotations

from fastapi import Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .dev import Dev, DevError
from .stagemode import build_info


class GateIn(BaseModel):
    admin_password: str = Field(min_length=1, max_length=200)


class PublishIn(BaseModel):
    sha: str = Field(pattern="^[0-9a-f]{40}$")
    approved: bool = False


class RejectIn(BaseModel):
    sha: str = Field(pattern="^[0-9a-f]{40}$")
    approved: bool = False


class RollbackIn(BaseModel):
    id: str = Field(min_length=1, max_length=60)
    approved: bool = False


def register(app, core, S, CK):
    dev = Dev(core)
    app.state.dev = dev

    @app.exception_handler(DevError)
    async def _dev_err(_, e):
        return JSONResponse({"error": str(e), "code": e.code}, 403 if e.code == "dev-locked" else 400)

    def gate(request: Request):
        if not dev.ok(request.cookies.get(CK)):
            raise DevError("Type the admin password to open the Developers page.", "dev-locked")

    G = [*S, Depends(gate)]

    @app.get("/api/dev/gate", dependencies=S)
    def dev_gate(request: Request):
        return {"open": dev.ok(request.cookies.get(CK)), "staging": bool(core.cfg.staging)}

    @app.post("/api/dev/enter", dependencies=S)
    def dev_enter(b: GateIn, request: Request):
        dev.enter(request.cookies.get(CK), b.admin_password)
        return {"ok": True, "staging": bool(core.cfg.staging)}

    @app.post("/api/dev/leave", dependencies=S)
    def dev_leave(request: Request):
        dev.leave(request.cookies.get(CK))
        return {"ok": True}

    @app.get("/api/dev/deploy-status")
    def dev_deploy_status():
        """The update's progress, open to anyone: the site restarts in the middle of an update and everybody is signed out, but the page still has to see it finish. No secrets in it."""
        st = dev.deploy_status()
        return {k: st[k] for k in ("state", "action", "job", "step", "message", "expect", "steps", "started", "updated", "finished")} | {"build": build_info(core.cfg.live_app if not core.cfg.staging else core.cfg.staging_app)}

    @app.get("/api/dev/state", dependencies=G)
    def dev_state():
        return dev.state()

    @app.post("/api/dev/refresh", dependencies=G)
    def dev_refresh():
        if not core.cfg.staging:
            dev.sync()
        return dev.state()

    @app.get("/api/dev/deploy", dependencies=G)
    def dev_deploy():
        st = dev.deploy_status()
        return {**st, "log": dev.deploy_log(st["job"])}

    @app.post("/api/dev/key", dependencies=G)
    def dev_key():
        return dev.make_key()

    @app.delete("/api/dev/key", dependencies=G)
    def dev_key_forget():
        dev.forget_key()
        return {"ok": True}

    @app.post("/api/dev/key/test", dependencies=G)
    def dev_key_test():
        return dev.test_connection()

    @app.post("/api/dev/publish", dependencies=G)
    def dev_publish(b: PublishIn):
        return dev.publish(b.sha, b.approved)

    @app.post("/api/dev/reject", dependencies=G)
    def dev_reject(b: RejectIn):
        return dev.reject(b.sha, b.approved)

    @app.post("/api/dev/rollback", dependencies=G)
    def dev_rollback(b: RollbackIn):
        return dev.rollback(b.id, b.approved)

    @app.post("/api/dev/staging/clone", dependencies=G)
    def dev_clone():
        return dev.clone_staging()

    @app.post("/api/dev/staging/restart", dependencies=G)
    def dev_staging_restart():
        return dev.restart_staging()

    @app.get("/api/dev/pending/shot/{n}", dependencies=G)
    def dev_pending_shot(n: int, sha: str):
        return Response(dev.pending_shot(n, sha), media_type="image/png")

    @app.get("/api/dev/history/{eid}/shot/{n}", dependencies=G)
    def dev_history_shot(eid: str, n: int):
        return Response(dev.history_shot(eid, n), media_type="image/png")
