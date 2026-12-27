"""Web API of fingerprint approval (see approvals.py). The doors are few:

  * unlock the vault from the sign-in page: start, then poll with the token that only that browser was given (the request id the hub sees is a different, public value);
  * open an admin window or a lock window from a signed-in console: the same, and the poll must come from the console that asked;
  * cancel.
The paired phone's own doors (switching it on) are in phoneapi.py. Everything here can be refused for a plain sentence: the password always still works."""
from __future__ import annotations

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .approvals import ApprovalError
from .vault import AuthError, LockedOut


class WindowIn(BaseModel):
    kind: str = Field(pattern="^(admin|lock)$")
    minutes: int = Field(ge=1, le=1440)


class PatchApproveIn(BaseModel):
    vids: list[str] | None = Field(None, max_length=100)
    cves: list[str] | None = Field(None, max_length=200)
    restart: bool | None = None
    restore_point: bool | None = None
    dry_run: bool = False


def register(app, core, S, CK, login, window_view, set_cookie):
    @app.exception_handler(ApprovalError)
    async def _appr_err(_, e):
        return JSONResponse({"error": str(e), "code": e.code}, e.status)

    def svc():
        a = getattr(core, "approvals", None)
        if a is None or not a.available():
            raise ApprovalError("No phone is set up for fingerprint approval.", 409, "none")
        return a

    def ip_of(request: Request) -> str:
        return request.client.host if request.client else ""

    @app.post("/api/approve/unlock")
    def unlock_start(request: Request):
        """From the sign-in page, which has no session yet."""
        return svc().start_request("unlock", ip=ip_of(request))

    @app.get("/api/approve/unlock/{token}")
    def unlock_poll(token: str, response: Response):
        a = svc()
        r = a.get(token, "unlock")
        if r["state"] != "approved":
            return a.view(r)
        did, secret = a.take(r)
        try:
            core.unlock_phone(did, secret)
        except (AuthError, LockedOut) as e:
            return {**a.view(r), "state": "failed", "why": str(e)}
        login(response)
        return {**a.view(r), "state": "done", "why": "", "unlocked": True}

    @app.post("/api/approve/window", dependencies=S)
    def window_start(b: WindowIn, request: Request):
        return svc().start_request(b.kind, ip=ip_of(request), tok=request.cookies.get(CK) or "", minutes=b.minutes)

    @app.get("/api/approve/window/{token}", dependencies=S)
    def window_poll(token: str, request: Request, response: Response):
        a = svc()
        tok = request.cookies.get(CK) or ""
        r = a.get(token, "window")
        if r["tok"] != tok:
            raise ApprovalError("That request is not known any more. Ask again.", 404, "unknown")
        if r["state"] != "approved":
            return a.view(r)
        did, secret = a.take(r)
        minutes = r["minutes"]
        try:
            if r["purpose"] == "admin":
                key = core.admin_phone(did, secret, "window.admin", minutes=minutes)
                core.windows.start("admin", tok, minutes, key)
            else:
                core.admin_phone(did, secret, "window.lock", minutes=minutes)
                core.windows.start("lock", tok, minutes)
                set_cookie(response, tok, max(core.cfg.session_idle_s, minutes * 60))
        except (AuthError, LockedOut) as e:
            return {**a.view(r), "state": "failed", "why": str(e)}
        return {**a.view(r), "state": "done", "why": "", "window": window_view(tok)}

    @app.post("/api/approve/dev", dependencies=S)
    def dev_start(request: Request):
        """Open the Developers page for this console with a fingerprint on the paired phone, instead of typing the admin password."""
        return svc().start_request("dev", ip=ip_of(request), tok=request.cookies.get(CK) or "")

    @app.get("/api/approve/dev/{token}", dependencies=S)
    def dev_poll(token: str, request: Request):
        a = svc()
        tok = request.cookies.get(CK) or ""
        r = a.get(token, "dev")
        if r["tok"] != tok:
            raise ApprovalError("That request is not known any more. Ask again.", 404, "unknown")
        if r["state"] != "approved":
            return a.view(r)
        did, secret = a.take(r)
        try:
            core.admin_phone(did, secret, "dev.enter")                    # the phone's admin secret opens the admin key: the same proof as the password (and logged the same way, with via=phone)
        except (AuthError, LockedOut) as e:
            return {**a.view(r), "state": "failed", "why": str(e)}
        app.state.dev.open_gate(tok)
        return {**a.view(r), "state": "done", "why": ""}

    @app.post("/api/approve/db", dependencies=S)
    def db_start(request: Request):
        """Open the Databases page for this console with a fingerprint on the paired phone. It uses the phone's "dev" approval (the phone shows the same request), and the answer only ever opens this page."""
        r = svc().start_request("dev", ip=ip_of(request), tok=request.cookies.get(CK) or "")
        app.state.db_tokens = {*getattr(app.state, "db_tokens", set()), r.get("token", "")}
        return r

    @app.get("/api/approve/db/{token}", dependencies=S)
    def db_poll(token: str, request: Request):
        a = svc()
        tok = request.cookies.get(CK) or ""
        r = a.get(token, "dev")
        if r["tok"] != tok or token not in getattr(app.state, "db_tokens", set()):
            raise ApprovalError("That request is not known any more. Ask again.", 404, "unknown")
        if r["state"] != "approved":
            return a.view(r)
        did, secret = a.take(r)
        try:
            core.admin_phone(did, secret, "database.enter")
        except (AuthError, LockedOut) as e:
            return {**a.view(r), "state": "failed", "why": str(e)}
        app.state.dbgate.open_gate(tok)
        app.state.db_tokens = {t for t in getattr(app.state, "db_tokens", set()) if t != token}
        return {**a.view(r), "state": "done", "why": ""}

    @app.post("/api/approve/patch", dependencies=S)
    def patch_start(b: PatchApproveIn, request: Request):
        """Approve a patch run with a fingerprint on the paired phone. The chosen machines and options are kept with the request and run only when the phone approves (it uses the phone's 'dev' approval)."""
        r = svc().start_request("dev", ip=ip_of(request), tok=request.cookies.get(CK) or "")
        app.state.patch_reqs = {**getattr(app.state, "patch_reqs", {}), r.get("token", ""): b.model_dump()}
        return r

    @app.get("/api/approve/patch/{token}", dependencies=S)
    def patch_poll(token: str, request: Request):
        a = svc()
        tok = request.cookies.get(CK) or ""
        r = a.get(token, "dev")
        reqs = getattr(app.state, "patch_reqs", {})
        if r["tok"] != tok or token not in reqs:
            raise ApprovalError("That request is not known any more. Ask again.", 404, "unknown")
        if r["state"] != "approved":
            return a.view(r)
        did, secret = a.take(r)
        try:
            core.admin_phone(did, secret, "vuln.patch")
        except (AuthError, LockedOut) as e:
            return {**a.view(r), "state": "failed", "why": str(e)}
        p = reqs.pop(token)
        app.state.patch_reqs = reqs
        try:
            job = core.vuln.patch(None, p["vids"], p["cves"], p["restart"], p["restore_point"], p["dry_run"], None, approved=True)
        except Exception as e:
            return {**a.view(r), "state": "failed", "why": str(e)}
        return {**a.view(r), "state": "done", "why": "", "res": job}

    @app.post("/api/approve/{token}/cancel")
    def cancel(token: str):
        a = svc()
        a.cancel(a.get(token))
        return {"ok": True}
