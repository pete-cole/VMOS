"""Web API of the Developers page. Every call needs the console to be signed in, and everything except /api/dev/gate, /api/dev/enter and the plain update progress needs the
administrator's password to have been typed within the last 20 minutes (the page asks for it when it opens)."""
from __future__ import annotations

import base64
import json

from fastapi import Depends, Request, Response, WebSocket
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .crypto import PolicyError
from .dev import Dev, DevError
from .mailer import MailError
from .devterm import DevTerm
from .stagemode import build_info
from .vault import AuthError
from .fw.vpn import qr_data_uri
from . import totp


class GateIn(BaseModel):
    admin_password: str = Field(min_length=1, max_length=200)
    code: str = Field("", max_length=16)            # authenticator (or recovery) code, required once TOTP is enrolled


class TotpNewIn(BaseModel):
    admin_password: str = Field(min_length=1, max_length=200)


class TotpEnrollIn(BaseModel):
    admin_password: str = Field(min_length=1, max_length=200)
    secret: str = Field(min_length=16, max_length=64)
    code: str = Field(min_length=6, max_length=16)


class PublishIn(BaseModel):
    sha: str = Field(pattern="^[0-9a-f]{40}$")
    approved: bool = False


class RejectIn(BaseModel):
    sha: str = Field(pattern="^[0-9a-f]{40}$")
    approved: bool = False


class ForgetIn(BaseModel):
    id: str = Field(min_length=1, max_length=60)
    approved: bool = False


class RollbackIn(BaseModel):
    id: str = Field(min_length=1, max_length=60)
    approved: bool = False


class PreviewOnIn(BaseModel):
    role: str = Field(default="", max_length=40)


class MaxUsersIn(BaseModel):
    max: int = Field(..., ge=1, le=100)


class NoteDelIn(BaseModel):
    id: str = Field(default="", max_length=40)
    all: bool = False
    approved: bool = False


class SignupSettingsIn(BaseModel):
    on: bool
    base: str | None = Field(default=None, max_length=200)
    ttl_hours: float | None = Field(default=None, ge=0, le=24 * 90)   # how long a visitor's own password keeps working; 0 means it never expires on its own


class MailIn(BaseModel):
    host: str = Field(max_length=253)
    port: int = Field(587, ge=1, le=65535)
    security: str = Field("starttls", max_length=10)
    user: str = Field("", max_length=200)
    password: str = Field("", max_length=300)             # empty keeps the saved one
    from_addr: str = Field(max_length=200)
    from_name: str = Field("Yado One", max_length=60)


class MailTestIn(BaseModel):
    to: str = Field(max_length=200)


class VncH264In(BaseModel):
    enabled: bool
    encoders: str | None = Field(default=None, max_length=200)   # colon-separated gstreamer encoders; None keeps the saved one


class MemberIn(BaseModel):
    id: str = Field(min_length=1, max_length=40)


class PortalSwitchIn(BaseModel):
    open: bool


class UpdateIn(BaseModel):
    approved: bool = False


MAX_CONFIG_B64 = 70_000_000                                                    # the saved set-up as it is sent (base64): configbak.MAX_FILE and a third more. api.py lets this door take that much (bodylimit)


class ConfigCheckIn(BaseModel):
    file: str = Field(min_length=8, max_length=MAX_CONFIG_B64)                 # the saved file, base64
    volume_password: str = Field(min_length=1, max_length=200)                 # the volume password of the server it was saved from


class ConfigRestoreIn(BaseModel):
    token: str = Field(min_length=8, max_length=64)
    approved: bool = False


class StagingHostIn(BaseModel):
    host: str = Field(default="", max_length=300)


class TermLoginIn(BaseModel):
    user: str = Field(min_length=1, max_length=40)
    port: int = Field(default=22, ge=1, le=65535)


class TermOnIn(BaseModel):
    enabled: bool
    admin_password: str = Field(default="", max_length=200)


def register(app, core, S, CK, ws=None):
    """ws: what the console's own WebSocket checks (api.py): guard(websocket) -> the console's cookie or None, alive(cookie), touch(cookie)."""
    ws = ws or {}
    dev = Dev(core)
    app.state.dev = dev
    term = dev.term = DevTerm(dev, core, hooks=ws)
    app.state.devterm = term

    @app.exception_handler(DevError)
    async def _dev_err(_, e):
        return JSONResponse({"error": str(e), "code": e.code}, 403 if e.code == "dev-locked" else 400)

    def gate(request: Request):
        if not dev.ok(request.cookies.get(CK)):
            raise DevError("Type the admin password to open the Developers page.", "dev-locked")

    G = [*S, Depends(gate)]

    @app.get("/api/dev/gate", dependencies=S)
    def dev_gate(request: Request):
        return {"open": dev.ok(request.cookies.get(CK)), "staging": bool(core.cfg.staging), "phone": False, "totp": core.totp_enrolled()}      # totp: the page shows its authenticator-code box. Phone approval retired: the Developers page uses the admin password + TOTP

    @app.post("/api/dev/enter", dependencies=S)
    def dev_enter(b: GateIn, request: Request):
        if core.totp_enrolled() and not core.totp_verify(b.code):          # two-factor for the Developers page, once an authenticator is enrolled
            raise AuthError("Type the current 6-digit code from your authenticator app.")
        dev.enter(request.cookies.get(CK), b.admin_password)
        return {"ok": True, "staging": bool(core.cfg.staging)}

    # ---- authenticator (TOTP) two-factor: enroll / replace / turn off -------------------------------------------------------------------------
    @app.get("/api/dev/totp", dependencies=S)
    def totp_status():
        return {"enrolled": core.totp_enrolled(), "recovery_left": core.vault.totp_recovery_left()}

    @app.post("/api/dev/totp/new", dependencies=S)
    def totp_new(b: TotpNewIn):
        core.admin(b.admin_password, "totp.new", strict=True)               # only the administrator may start enrollment
        secret = totp.new_secret()
        uri = totp.uri(secret, account="administrator")
        return {"secret": secret, "uri": uri, "qr": qr_data_uri(uri)}       # the page shows the QR and tells them to scan it with Microsoft or Google Authenticator

    @app.post("/api/dev/totp/enroll", dependencies=S)
    def totp_enroll(b: TotpEnrollIn):
        if not totp.verify(b.secret, b.code):                               # prove the authenticator actually took the secret before turning 2FA on (no lock-out)
            raise AuthError("That code did not match. Make sure you scanned the QR code with Microsoft or Google Authenticator, then type the current 6-digit code.")
        recovery = totp.recovery_codes()
        core.totp_enroll(b.admin_password, b.secret, [totp.recovery_hash(c) for c in recovery])
        return {"ok": True, "recovery": recovery}                           # shown once, to save for a lost phone

    @app.post("/api/dev/totp/disable", dependencies=S)
    def totp_disable(b: TotpNewIn):
        core.totp_disable(b.admin_password)
        return {"ok": True}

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

    @app.post("/api/dev/update", dependencies=G)
    def dev_update(b: UpdateIn):
        return dev.update(b.approved)

    # ---- the terminal (see devterm.py) ----
    @app.post("/api/dev/term/key", dependencies=G)
    def term_key():
        return term.make_key()

    @app.delete("/api/dev/term/key", dependencies=G)
    def term_key_forget():
        return term.forget_key()

    @app.post("/api/dev/term/login", dependencies=G)
    def term_login(b: TermLoginIn):
        return term.set_login(b.user, b.port)

    @app.post("/api/dev/term/check", dependencies=G)
    async def term_check():
        return await term.check()

    @app.post("/api/dev/term/enable", dependencies=G)
    def term_enable(b: TermOnIn):
        return term.enable(b.enabled, b.admin_password)

    @app.websocket("/api/dev/term/ws")
    async def term_ws(sock: WebSocket):
        tok = ws["guard"](sock) if ws.get("guard") else None
        if not tok:
            return await sock.close(code=4401)
        await term.serve(sock, tok, sock.client.host if sock.client else "")

    @app.post("/api/dev/reject", dependencies=G)
    def dev_reject(b: RejectIn):
        return dev.reject(b.sha, b.approved)

    @app.post("/api/dev/history/delete", dependencies=G)
    def dev_forget_version(b: ForgetIn):
        return dev.forget_version(b.id, b.approved)

    @app.post("/api/dev/rollback", dependencies=G)
    def dev_rollback(b: RollbackIn):
        return dev.rollback(b.id, b.approved)

    @app.post("/api/dev/config/backup", dependencies=G)
    def dev_config_backup():
        data, info, name = dev.config_backup()
        return Response(data, media_type="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store",
                                                                              "X-VMOS-Config": json.dumps(info, separators=(",", ":"))})

    @app.post("/api/dev/config/check", dependencies=G)
    def dev_config_check(b: ConfigCheckIn):
        try:
            raw = base64.b64decode(b.file, validate=True)
        except ValueError:
            raise DevError("That file could not be read.") from None
        return dev.config_check(raw, b.volume_password)

    @app.post("/api/dev/config/restore", dependencies=G)
    def dev_config_restore(b: ConfigRestoreIn):
        return dev.config_restore(b.token, b.approved)

    # ---- the Public Preview: the hidden Preview person, undoing what visitors did, and the comments they leave (vmos/previewer.py) ----------------------------------
    pv = core.previewer

    def live(what):
        dev.need_live(what)

    @app.get("/api/dev/preview", dependencies=G)
    def dev_preview():
        return {**pv.status(), "staging": bool(core.cfg.staging), "max_users": core.pvqueue.max_users(), "queue": core.pvqueue.status()}

    @app.post("/api/dev/preview/max", dependencies=G)
    def dev_preview_max(b: MaxUsersIn):
        live("Setting the most Public Preview users at once")
        return {"max": core.pvqueue.set_max_users(b.max)}

    @app.post("/api/dev/preview/on", dependencies=G)
    def dev_preview_on(b: PreviewOnIn):
        live("Turning the Public Preview on")
        return pv.enable(b.role)

    @app.post("/api/dev/preview/off", dependencies=G)
    def dev_preview_off():
        live("Turning the Public Preview off")
        return pv.disable()

    @app.post("/api/dev/preview/revert", dependencies=G)
    def dev_preview_revert(b: UpdateIn):
        live("Reverting the Previewer's changes")
        if not b.approved:
            raise DevError("Tick the box to say you understand the Previewer will be signed out and its machine deleted and made again.")
        return pv.revert()

    @app.post("/api/dev/preview/comments/delete", dependencies=G)
    def dev_preview_comment_delete(b: NoteDelIn):
        live("Deleting comments")
        if b.all:
            if not b.approved:
                raise DevError("Tick the box to say you understand every comment will be deleted.")
            return {"deleted": pv.delete_all_notes()}
        return {"deleted": pv.delete_note(b.id)}

    @app.post("/api/dev/preview/visits/delete", dependencies=G)
    def dev_preview_visit_delete(b: NoteDelIn):
        live("Deleting the visitor log")
        if b.all:
            if not b.approved:
                raise DevError("Tick the box to say you understand the whole visitor log will be deleted.")
            return {"deleted": pv.delete_all_visits()}
        return {"deleted": pv.delete_visit(b.id)}

    # ---- screen encoding: the Open H.264 VNC encoding (needs a QEMU built with it; see tools/build-qemu-h264.sh) -------------------------------------------------
    @app.get("/api/dev/video", dependencies=G)
    def dev_video():
        return core.vnc_h264_status()

    @app.post("/api/dev/video/h264", dependencies=G)
    def dev_video_h264(b: VncH264In):
        live("Turning H.264 screen encoding " + ("on" if b.enabled else "off"))
        return core.set_vnc_h264(b.enabled, b.encoders)

    # ---- joining by e-mail, the mail account that sends the links, and the portal sign-in switch (vmos/signup.py) ---------------------------------------------------
    su = core.signup

    @app.get("/api/dev/signup", dependencies=G)
    def dev_signup():
        return {**su.status(), "staging": bool(core.cfg.staging)}

    @app.post("/api/dev/signup/settings", dependencies=G)
    def dev_signup_settings(b: SignupSettingsIn):
        live("Changing the sign-up settings")
        su.set_settings(b.on, b.base, b.ttl_hours)
        return su.status()

    @app.post("/api/dev/signup/mail", dependencies=G)
    def dev_signup_mail(b: MailIn):
        live("Saving the mail settings")
        try:
            su.mail.save(b.host, b.port, b.security, b.user, b.password, b.from_addr, b.from_name)
        except MailError as e:
            raise DevError(str(e)) from None
        core.audit.log("preview.mail_saved")
        return su.status()

    @app.post("/api/dev/signup/test", dependencies=G)
    def dev_signup_test(b: MailTestIn):
        live("Sending a test message")
        try:
            su.test_mail(b.to)
            return {"sent": True}
        except (MailError, PolicyError) as e:
            raise DevError(str(e)) from None

    @app.post("/api/dev/signup/remove", dependencies=G)
    def dev_signup_remove(b: MemberIn):
        live("Removing a visitor")
        return {"removed": su.remove(b.id)}

    @app.post("/api/dev/portal", dependencies=G)
    def dev_portal_switch(b: PortalSwitchIn):
        live("Switching the portal sign-in page")
        su.set_portal_open(b.open)
        return su.status()

    def _csv(data_name):
        data, name = data_name
        return Response(data, media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})

    @app.post("/api/dev/preview/visits/download", dependencies=G)
    def dev_preview_visits_download():
        return _csv(pv.visits_csv())                         # reading, so it works in the Hot Staging Zone too (made-up lines there)

    @app.post("/api/dev/preview/comments/download", dependencies=G)
    def dev_preview_comments_download():
        return _csv(pv.notes_csv())

    @app.post("/api/dev/staging/clone", dependencies=G)
    def dev_clone():
        return dev.clone_staging()

    @app.post("/api/dev/staging/restart", dependencies=G)
    def dev_staging_restart():
        return dev.restart_staging()

    @app.post("/api/dev/staging/address", dependencies=G)
    def dev_staging_address(b: StagingHostIn):
        return dev.set_staging_host(b.host)

    @app.post("/api/dev/staging/address/check", dependencies=G)
    def dev_staging_address_check():
        return dev.check_staging_host()

    @app.post("/api/dev/staging/update", dependencies=G)
    def dev_staging_update():
        return dev.update_staging()

    @app.get("/api/dev/pending/shot/{n}", dependencies=G)
    def dev_pending_shot(n: int, sha: str):
        return Response(dev.pending_shot(n, sha), media_type="image/png")

    @app.get("/api/dev/history/{eid}/shot/{n}", dependencies=G)
    def dev_history_shot(eid: str, n: int):
        return Response(dev.history_shot(eid, n), media_type="image/png")
