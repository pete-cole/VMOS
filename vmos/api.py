import asyncio
import hashlib
import hmac
import json
import os
import secrets
import shutil
import sys
import time
from pathlib import Path
from urllib.parse import quote, urlparse
from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from .blockstore import IntegrityError
from .config import Config
from .catalog import NetError
from .accounts import LoginError, Throttled
from .core import VMOS, VMOSError, NoRoom
from .crypto import PolicyError
from .phoneapp.service import OPEN_PATHS, VPN_OPEN_PATHS, is_phone_net, is_vpn
from .portal import Portal, PortalAuth, PortalLocked, PortalMustChange
from .limits import Limiter
from .previewer import MADE_MINUTES, NOT_ALLOWED, PREVIEW_CTX
from .signup import Signup, SignupError
from .staffinvite import StaffInvite, StaffInviteError
from .rfbpump import RfbPump
from . import previewgate, visitor
from . import selftest, syscheck, trust
from . import desktop as desktopmod
from .adminwin import CHOICES as WINDOW_CHOICES
from .vault import AuthError, LockedOut, WINDOW_KEY
from .stagemode import build_info
from .squeeze import Squeeze
from .bodylimit import BodyLimit, SLACK

STATIC = Path(__file__).parent / "static"
PUBLIC_FILES = ("/static/", "/guide/")                                              # the program's own files: kept by the browser, which asks each time whether they changed
# The screen relay's read size. asyncio's own default (64KB) is also the most it will ever buffer ahead of a read, so a big
# burst of screen changes (opening, closing, minimizing or dragging a window repaints most of the screen at once) was being cut
# into dozens of 64KB pieces, each sent on as its own separate WebSocket message over the real link to the viewer. The bytes
# were never changed by this, only how many separate trips they took; raising both the buffer and the read size lets one
# burst go out as a few large messages instead of many small ones. (A live check on the Preview machine on 2026-12-22 found
# minimizing a window took 43 messages, capped at exactly 65536 bytes apiece, for 1.83MB of one burst.)
RELAY_CHUNK = 1 << 20


class Pw(BaseModel):
    admin_password: str = ""        # empty is allowed only while this console's admin window is open (see adminwin.py); otherwise the server asks for it


class MultiIn(BaseModel):
    enabled: bool
    admin_password: str = ""


class VmCareIn(BaseModel):
    on: bool
    admin_password: str = ""


class VmCareLogDeleteIn(BaseModel):
    day: str


class VmCareFixIn(BaseModel):
    vid: str
    condition: str
    admin_password: str = ""


class CleanIn(BaseModel):
    ids: list[str] = []
    admin_password: str = ""      # empty is allowed only while this console's admin window is open


class ArchiveDestIn(BaseModel):
    id: str = Field("", max_length=80)
    admin_password: str = ""


class ArchiveNameIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    admin_password: str = ""


class ArchiveRestoreStageIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    admin_password: str = ""


class ArchiveRestoreCheckIn(BaseModel):
    kind: str = Field(min_length=1, max_length=10)
    name: str = Field(min_length=1, max_length=120)
    stage: str = Field("", max_length=64)
    volume_password: str = Field(min_length=1, max_length=200)


class RunbookEmailIn(BaseModel):
    to: str = Field("", max_length=200)
    admin_password: str = ""


class ArchiveRestoreApplyIn(BaseModel):
    token: str = Field(min_length=1, max_length=64)
    approved: bool = False


class InitIn(BaseModel):
    volume_password: str = Field(max_length=200)
    admin_password: str = Field(max_length=200)
    setup_code: str = Field("", max_length=40)
    totp_secret: str = Field("", max_length=64)     # optional: enroll an authenticator during first set-up
    totp_code: str = Field("", max_length=16)       # the code they read back, to prove the authenticator took the secret


class UnlockIn(BaseModel):
    volume_password: str = Field(max_length=200)
    code: str = Field("", max_length=16)            # authenticator (or recovery) code, required once TOTP is enrolled


class AppUnlockIn(BaseModel):
    code: str = Field("", max_length=16)            # authenticator (or recovery) code: what the paired phone app asks for at sign-in
    finger: bool = False                            # or: the fingerprint the app was just opened with (proved by the pass, see PhoneApp.finger_signin)


class CreateIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    size_gb: float = Field(20, gt=0, le=4096)
    mem_mb: int = Field(2048, ge=256, le=262144)
    cpus: int = Field(2, ge=1, le=64)
    iso_image: str | None = None            # a file name from the image library
    profile: str = Field("virtio", pattern="^(virtio|compat)$")
    owner: str | None = None                # a user id: the machine is made private to that person
    recovery: bool = False                  # also make a one-time recovery code (shown once)
    internet: bool = True                   # False: the machine is made with no network at all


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
    win11_bypass: bool = False                          # Windows 11 only: attach the setup answer file that skips the TPM / Secure Boot checks
    owner: str | None = None
    recovery: bool = False
    internet: bool = True


class PatchIn(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=80)
    mem_mb: int | None = Field(None, ge=256, le=262144)
    cpus: int | None = Field(None, ge=1, le=64)
    profile: str | None = Field(None, pattern="^(virtio|compat)$")
    drivers: bool | None = None                         # attach the Windows drivers disc
    display: str | None = Field(None, pattern="^(std|virtio)$")
    disk: str | None = Field(None, pattern="^(std|virtio)$")
    internet: bool | None = None                        # False: no network at all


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


class WindowStart(BaseModel):
    kind: str = Field(pattern="^(admin|lock)$")
    minutes: int
    admin_password: str = ""
    code: str = Field("", max_length=16)            # authenticator (or recovery) code, required once TOTP is enrolled


class WindowEnd(BaseModel):
    kind: str = Field("all", pattern="^(admin|lock|all)$")


class UserIn(Pw):
    name: str = Field(min_length=1, max_length=40)
    password: str = Field(min_length=1, max_length=200)
    role: str = "user"


class UserPatch(Pw):
    disabled: bool | None = None
    role: str | None = None


class RecoverIn(Pw):
    code: str = Field(min_length=8, max_length=80)
    user: str


class AssignIn(Pw):
    user: str
    recovery: bool = False


class SignupIn(BaseModel):
    email: str = Field(max_length=200)
    website: str = Field("", max_length=200)             # a hidden box: people leave it empty, bots fill it in


class ClaimIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    password: str = Field(min_length=1, max_length=200)


class LoginIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=1, max_length=200)


class QueueIn(BaseModel):
    ticket: str = Field(min_length=1, max_length=200)


class HeartbeatIn(BaseModel):
    active: bool = False


class OnlyPw(BaseModel):
    password: str = Field(min_length=1, max_length=200)


class EnterIn(BaseModel):
    vm: str = Field(min_length=1, max_length=20)


class DropFinish(BaseModel):
    names: list[str] = Field(min_length=1, max_length=200)


class UploadFinish(Pw):
    volume: str = Field(min_length=1, max_length=24)
    folder: str = Field(min_length=1, max_length=4096)
    names: list[str] = Field(min_length=1, max_length=200)
    replace: bool = False


class OwnPwChange(BaseModel):
    old_password: str = Field(min_length=1, max_length=200)
    new_password: str = Field(min_length=1, max_length=200)


class PersonIn(Pw):
    name: str = Field(min_length=1, max_length=40)
    display: str = Field("", max_length=60)
    role: str = "user"
    password: str = Field("", max_length=200)          # blank: VMOS makes one
    recovery: bool = False                              # also make a recovery code for their machine (shown once, to the administrator)
    sites: list[dict] | None = Field(None, max_length=80)   # browser-only roles: this person's bookmarks (default: the role's whole list)


class ShutIn(BaseModel):
    force: bool = False


class SitesIn(Pw):
    sites: list[dict] = Field(max_length=80)


class ReinviteIn(Pw):
    password: str = Field("", max_length=200)


class InviteEmailIn(Pw):
    name: str = Field(min_length=1, max_length=40)
    display: str = Field("", max_length=60)
    role: str = "user"
    email: str = Field(max_length=254)
    recovery: bool = False


class NoteIn(BaseModel):
    kind: str = Field("comment", max_length=12)
    text: str = Field(min_length=1, max_length=4000)
    name: str = Field("", max_length=300)
    page: str = Field("", max_length=80)


class RoleIn(Pw):
    name: str = ""
    label: str | None = Field(None, max_length=40)
    kind: str | None = None
    template: str | None = Field(None, max_length=20)
    mem_mb: int | None = Field(None, ge=0, le=262144)
    cpus: int | None = Field(None, ge=0, le=64)
    software: list[str] | None = Field(None, max_length=60)
    folders: list[dict] | None = Field(None, max_length=60)
    idle_s: int | None = Field(None, ge=0, le=86400)
    max_s: int | None = Field(None, ge=0, le=604800)
    machine: str | None = Field(None, max_length=12)       # none | template | kiosk
    sites: list[dict] | None = Field(None, max_length=80)  # browser-only roles: the pool of bookmarks people are given from
    restrict: bool | None = None                           # browser-only roles: refuse every site that is not on the list
    allow: list[str] | None = Field(None, max_length=120)   # browser-only roles: extra hosts that may be opened (sign-in and redirect addresses)
    net: dict | None = None                                # the role's network profile: zone, Internet access, local grants, who it may talk to (see fw/model.py)


class TemplateIn(Pw):
    vm: str = Field(min_length=1, max_length=20)         # the machine to copy into a new template
    label: str = Field("", max_length=60)                # the template's name
    note: str = Field("", max_length=200)


class FromTemplateIn(Pw):
    name: str = Field(min_length=1, max_length=80)       # the new machine's name
    mem_mb: int = Field(0, ge=0, le=262144)              # 0: as the template
    cpus: int = Field(0, ge=0, le=64)


class FirstPw(BaseModel):
    old_password: str = Field(min_length=1, max_length=200)
    new_password: str = Field(min_length=1, max_length=200)


def create_app(cfg: Config = None, core: VMOS = None) -> FastAPI:
    core = core or VMOS(cfg)
    app = FastAPI(title="Yado One", docs_url=None, redoc_url=None, openapi_url=None)
    # Cookies belong to a host name, not to a port, so the live site (8443) and the Hot Staging Zone (8444) would otherwise overwrite each other's sign-in. The preview uses names of its own.
    CK, CKU = ("vmos_s", "vmos_u_s") if core.cfg.staging else ("vmos", "vmos_u")
    sessions: dict[str, float] = {}
    linked: dict[str, str] = {}              # operator cookie -> the portal session that earned it (an administrator who signed in at the portal)
    portal = Portal(core)
    core.signup = Signup(core)                        # joining the Public Preview by e-mail, and the portal sign-in switch (vmos/signup.py)
    core.staff_invite = StaffInvite(core)             # inviting a real local account (administrator or person) by e-mail (vmos/staffinvite.py)
    login_lim = Limiter()                             # failed portal sign-ins, counted per network address
    core.portal = portal                              # so that a change in the directory can sign a domain user out of it

    @app.exception_handler(LoginError)
    async def _login_err(_, e):
        return JSONResponse({"error": str(e)}, 401)

    @app.exception_handler(Throttled)
    async def _throttled(_, e):
        return JSONResponse({"error": str(e)}, 429)

    @app.exception_handler(PortalAuth)
    async def _pauth(_, e):
        return JSONResponse({"error": str(e), "portal": "signed-out"}, 401)

    @app.exception_handler(PortalLocked)
    async def _plocked(_, e):
        return JSONResponse({"error": str(e), "portal": "locked"}, 423)

    @app.exception_handler(PortalMustChange)
    async def _pmust(_, e):
        return JSONResponse({"error": str(e), "portal": "must-change"}, 403)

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

    def tailnet_refusal(ip, cookie, path):
        """Anything that arrives over Tailscale, or through the VPN app's tunnel, must come from a paired phone that has signed in with the app (see phoneapp/service.py). The home network is not affected."""
        if not is_phone_net(ip):
            return None
        ph = core.phone
        if ph:
            return ph.gate(ip, cookie, path)
        return None if any(path == o or path.startswith(o) for o in (VPN_OPEN_PATHS if is_vpn(ip) else OPEN_PATHS)) else "Yado One is locked."

    slow_seen: dict[str, float] = {}

    def note_slow(path: str, secs: float):
        """A page that took long to start answering goes in the activity log (its address without anything after a "?", and how long), at most once a minute for the same address, so that a slow screen
        can be found instead of guessed at. Signing in is not counted: the unlock event has its own timings."""
        p, t = path[:80], time.monotonic()
        if path in ("/api/unlock", "/api/init") or not core.audit or t - slow_seen.get(p, -1e9) < 60:
            return
        if len(slow_seen) > 200:
            slow_seen.clear()
        slow_seen[p] = t
        try:
            core.audit.log("slow.request", path=p, secs=round(secs, 1))
        except Exception:
            pass

    PREVIEW_OK = ("/api/portal/", "/api/system/info", "/api/status", "/api/login", "/api/logout", "/api/unlock")        # all a signed-in Preview visitor has any use for (the sign-in pages ask for passwords)
    denied_seen: dict[str, float] = {}

    def preview_barred(request: Request, tok) -> bool:
        """Deny by default: the Preview sign-in is a shared one for visitors, so everything in the API that is not the portal's own is refused to it (creating people, roles, the Developers page...)
        with one plain message. Only a request that carries the Preview's portal sign-in and no live console sign-in of its own is turned back, so an administrator who tried the Preview
        in the same browser is not locked out of the console."""
        p = request.url.path
        if not p.startswith("/api/") or p.startswith(PREVIEW_OK) or not request.cookies.get(CKU):
            return False
        try:
            ps = portal.session(request.cookies.get(CKU), live=False)
        except (PortalAuth, PortalLocked, PortalMustChange):
            return False
        if not core.previewer.is_preview(ps.uid) or alive(tok):
            return False
        now = time.time()
        if now - denied_seen.get(p, 0) > 300:                            # a visitor cannot fill the audit log: one line per path every five minutes
            denied_seen[p] = now
            try:
                core.audit.log("preview.denied", method=request.method, path=p)
            except Exception:
                pass
        return True

    def pv_console(tok) -> str:
        """Whose Public Preview console is this? The visitor's person id, or '' when it is not a visitor's. (It is linked to a portal sign-in of the Preview.)"""
        s = portal.sessions.get(linked.get(tok or "") or "")
        return s.uid if s and core.previewer.is_preview(s.uid) else ""

    def note_preview_denied(request: Request):
        p, now = request.url.path, time.time()
        if now - denied_seen.get(p, 0) > 300:                            # one line per path every five minutes: a visitor cannot fill the audit log
            denied_seen[p] = now
            try:
                core.audit.log("preview.denied", method=request.method, path=p)
            except Exception:
                pass

    def admin_console(scope) -> bool:
        """Does this request come from a signed-in administrator's console? Asked by the layer below before anything of the request is read, so it says what valid_token (further down)
        will say once the request has been read, without counting as use. A console that was earned through a portal sign-in is an administrator's only while that sign-in is still there
        and is an administrator's own. The Public Preview's limited console never is: not while its visitor is signed in, and not afterwards either, when the console's cookie outlives
        the sign-in for a while (it would otherwise pass for an administrator's exactly then)."""
        tok = Request(scope).cookies.get(CK)
        if not tok or not alive(tok):
            return False
        lk = linked.get(tok)
        if not lk:
            return True                                                       # signed in with the volume password itself
        try:
            s = portal.session(lk, live=False)                                # (also brings the sign-in up to date: a role that was changed, an account that was switched off)
        except (PortalAuth, PortalLocked, PortalMustChange):
            return False
        return s.kind == "admin" and not s.pending and not core.previewer.is_preview(s.uid)

    # How much a request may send before it is answered (vmos/bodylimit.py). Added here, before the layer that screens requests, so that it sits inside it: what that layer turns away is
    # never read at all, and an answer from here gets its headers. The two doors that take a whole file as one piece say themselves how much (their own limit for that field).
    from . import devapi as _devapi, dirapi as _dirapi
    app.add_middleware(BodyLimit, admin=admin_console, big={"/api/dev/config/check": _devapi.MAX_CONFIG_B64 + SLACK, "/api/directory/policies/templates/import": _dirapi.MAX_TEMPLATES_B64 + SLACK})

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.method not in ("GET", "HEAD") and request.headers.get("x-vmos") != "1":
            return JSONResponse({"error": "missing X-VMOS header"}, 403, headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})     # CSRF: cross-site forms cannot set it
        why = tailnet_refusal(request.client.host if request.client else "", request.cookies.get("vmos_dev"), request.url.path)
        if why:
            return JSONResponse({"error": why, "code": "no-pass"}, 403)
        tok = request.cookies.get(CK)
        pvc = pv_console(tok) if tok and alive(tok) else ""                     # this console belongs to the Public Preview sign-in: only what previewgate.py lets through
        if pvc and request.url.path.startswith("/api/") and not previewgate.decide(request.method, request.url.path, request.query_params, core.previewer.view(pvc)):
            note_preview_denied(request)
            return JSONResponse({"error": NOT_ALLOWED, "detail": NOT_ALLOWED, "code": "not-allowed"}, 403)
        if not pvc and preview_barred(request, tok):
            return JSONResponse({"error": NOT_ALLOWED, "detail": NOT_ALLOWED, "code": "not-allowed"}, 403)
        key = core.windows.admin_key(tok) if tok and alive(tok) else None   # this console's open admin window, for this one request only
        ctx = WINDOW_KEY.set(key)
        pctx = PREVIEW_CTX.set(pvc)
        t0 = time.monotonic()
        try:
            r = await call_next(request)
            if pvc and r.status_code == 200 and request.url.path.rstrip("/") in (previewgate.REDACTED if request.method == "GET" else previewgate.REDACTED_POST if request.method == "POST" else ()):
                body = b"".join([c async for c in r.body_iterator])            # what it is shown has the other people's and the other machines' parts cut out
                r = Response(previewgate.redact_body(request.url.path, body, core.previewer.view(pvc)), 200, media_type="application/json")
        finally:
            WINDOW_KEY.reset(ctx)
            PREVIEW_CTX.reset(pctx)
        took = time.monotonic() - t0
        if took >= core.cfg.slow_request_s:
            note_slow(request.url.path, took)
        r.headers.update({"Cache-Control": "no-cache" if request.url.path.startswith(PUBLIC_FILES) else "no-store", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                          "X-Content-Type-Options": "nosniff", "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
                          **({"Strict-Transport-Security": "max-age=31536000"} if request.headers.get("x-forwarded-proto") == "https" or request.url.scheme == "https" else {}),
                          "Content-Security-Policy": (
                              # The Smart SCRUM board is one self-contained internal page (admin only): it needs its own inline script and styles, and the brand font and post/media thumbnails it loads from fixed hosts. Scoped to /scrum alone.
                              "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                              "img-src 'self' data: blob: https://static.metricool.com https://yado-media.pages.dev https://yado-media-2.pages.dev; "
                              "media-src 'self' https://yado-media.pages.dev https://yado-media-2.pages.dev; font-src 'self' https://cdn.jsdelivr.net; "
                              "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
                          ) if request.url.path == "/scrum" else
                          "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
        return r

    if core.cfg.staging:
        from .stagemode import PreviewMark
        app.add_middleware(PreviewMark)                                                 # PREVIEW across every page it serves
    app.add_middleware(Squeeze)                                                         # outermost: text and JSON go out gzipped when the browser accepts it

    def alive(tok):
        """Is this console signed in right now? (Does not count as use.) A lock window keeps it signed in past the idle time."""
        exp = sessions.get(tok or "")
        return bool(exp) and core.vault.unlocked and (exp > time.time() or core.windows.lock_open(tok))

    def valid_token(tok):
        exp = sessions.get(tok or "")
        if not exp or not core.vault.unlocked:
            return False
        if exp < time.time() and not core.windows.lock_open(tok):
            core.windows.forget(tok, "expired")
            return False
        sessions[tok] = time.time() + core.cfg.session_idle_s
        lk = linked.get(tok)
        if lk:                                  # an administrator's console lasts only while their own sign-in does, and only while they are still one
            s = portal.sessions.get(lk)
            try:
                if not s:
                    raise PortalAuth("signed out")
                portal.session(lk, live=False)
                if (s.kind != "admin" and not core.previewer.is_preview(s.uid)) or s.pending:
                    raise PortalAuth("not an administrator")
            except PortalAuth:
                sessions.pop(tok, None)
                linked.pop(tok, None)
                core.windows.forget(tok, "signed-out")
                return False
        return True

    def session(request: Request):
        tok = request.cookies.get(CK)
        if not valid_token(tok):
            raise HTTPException(401, "locked")
        return tok

    S = [Depends(session)]

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    # The How-To Guide (built by tools/build_guide.py): pages for every screen plus the whole guide as a PDF. Public on purpose, so it can be read
    # from the sign-in and unlock pages too; it holds documentation only.
    app.mount("/guide", StaticFiles(directory=STATIC / "guide", html=True), name="guide")

    @app.get("/")
    def home(request: Request):
        # The main address is for people: it goes straight to the sign-in page. It keeps the console's own screens only where they are needed: the first set-up, unlocking a sealed Yado One,
        # and an administrator who is already signed in. /admin below always opens them.
        # A paired phone's app opens the console at this address with its own pass (vmos_dev): it is not sent to the portal, whose pages the phone gate does not allow.
        if core.initialised() and core.vault.unlocked and not alive(request.cookies.get(CK)) and not request.cookies.get("vmos_dev"):
            return RedirectResponse("/preview" if (core.previewer.enabled() or not core.signup.portal_open()) else "/portal", status_code=302, headers={"Cache-Control": "no-store"})
        return FileResponse(STATIC / "index.html")

    @app.get("/admin")
    def admin_door():
        return FileResponse(STATIC / "index.html")

    @app.get("/scrum")
    def scrum_board(request: Request):
        # The Smart SCRUM board: the living record of the build (dev, marketing, documentation), opened in its own tab from the Developers page.
        # It holds internal material (whitepapers, exec summaries), so it is for a signed-in administrator's console only, never the Public Preview, and never the public.
        tok = request.cookies.get(CK)
        if not valid_token(tok) or pv_console(tok):
            return RedirectResponse("/admin", status_code=302, headers={"Cache-Control": "no-store"})
        return FileResponse(Path(__file__).parent / "scrumboard.html", headers={"Cache-Control": "no-store"})

    # The certificate, for a PC that should stop warning about it (vmos/trust.py). Public like the guide: it is the certificate every visitor is shown anyway, never the key.
    @app.get("/trust", response_class=HTMLResponse)
    def trust_page(request: Request):
        path = os.environ.get("VMOS_TLS_CERT", "")
        return HTMLResponse(trust.page(trust.info(path, request.headers.get("host", "")) if path else None))

    @app.get("/trust/" + trust.FILE_NAME)
    def trust_file():
        raw = trust.der(os.environ.get("VMOS_TLS_CERT", "") or "/nonexistent")
        if raw is None:
            raise HTTPException(404, "Yado One is not using HTTPS here, so there is no certificate to download.")
        return Response(raw, media_type="application/x-x509-ca-cert", headers={"Content-Disposition": f'attachment; filename="{trust.FILE_NAME}"'})

    # The apps for computers (vmos/desktop.py): open like /trust, for the same reason. They hold nothing but what every visitor is shown anyway: the installers (no secret in them), this
    # server's public certificate and a signed notice. They work while the vault is locked, from files made earlier.
    def _dk_host(request: Request) -> str:
        return request.headers.get("host", "")

    @app.get("/desktop/info")
    def desktop_info(request: Request):
        return desktopmod.public_info(core.cfg.desktop_dir, os.environ.get("VMOS_TLS_CERT", ""), _dk_host(request), core.cfg.staging)

    @app.get("/desktop/download/{kind}")
    def desktop_download(kind: str):
        plat = {"win": "win", "deb": "linux"}.get(kind)
        r = desktopmod.ready_file(core.cfg.desktop_dir, plat) if plat else None
        if not r:
            raise HTTPException(404, "That app is not ready yet." if plat else "There is no such download.")
        path, _ = r
        name = "Yado-One-Setup.exe" if plat == "win" else "yado.deb"
        return FileResponse(path, media_type="application/vnd.microsoft.portable-executable" if plat == "win" else "application/vnd.debian.binary-package", filename=name)

    @app.get("/desktop/install.sh")
    def desktop_script(request: Request):
        text = desktopmod.install_script(core.cfg.desktop_dir, os.environ.get("VMOS_TLS_CERT", ""), _dk_host(request))
        if text is None:
            raise HTTPException(404, "The Ubuntu app is not ready yet, or this address is not one of the server's.")
        return Response(text, media_type="text/x-shellscript")

    @app.get("/desktop/api/latest")
    def desktop_latest(platform: str = ""):
        r = desktopmod.ready_file(core.cfg.desktop_dir, platform) if platform in desktopmod.PLATFORMS else None
        if not r:
            raise HTTPException(404, "No update notice for that system.")
        return JSONResponse(r[1]["notice"])

    def _secure(request: Request):
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].strip("[]")
        return request.url.scheme == "https" or host in ("localhost", "127.0.0.1", "::1") or os.environ.get("VMOS_COOKIE_SECURE") == "1"

    @app.get("/api/system/info")
    def sys_info(request: Request):
        tok = request.cookies.get(CK)
        unlocked = valid_token(tok)
        person, pv = None, None
        try:
            ps = portal.session(request.cookies.get(CKU), live=False)
            person = {"name": ps.name, "kind": ps.kind}
            if core.previewer.is_preview(ps.uid):
                pv = {"id": ps.uid, "name": ps.name}              # the Public Preview's own console: the page hides what it may not use, and offers only itself as the person to give a machine to
        except (PortalAuth, PortalLocked, PortalMustChange):
            pass
        # Every visitor needs this much to decide what to show (setup, unlock, sign-in, or the console) -
        # nothing here says more than the page itself already renders for anyone who looks.
        # A paired phone app (its pass cookie present) signs in to the console with its authenticator code alone: the unlock page then asks for the code, not the volume password.
        # Only when the vault is open and two-factor is enrolled - a sealed vault still needs the volume password, and the app falls back to that screen.
        app_device = app_finger = False
        if core.vault.unlocked and core.phone and not core.cfg.staging and core.vault.totp_enrolled():
            try:
                dev = core.phone.pass_device(request.cookies.get("vmos_dev"), visitor.client_ip(request))
                app_device, app_finger = bool(dev), bool(dev and dev.get("auth") is True)
            except Exception:                                                          # noqa: BLE001  (a read-only hint; never let it break /api/system/info)
                app_device = app_finger = False
        info = {"preview_self": pv, "initialised": core.initialised(), "setup_code_required": bool(core.cfg.setup_code),
                "unlocked": unlocked, "secure": _secure(request), "person": person, "preview": core.previewer.enabled(),
                "phone_approval": False, "staging": bool(core.cfg.staging), "app_device": app_device, "app_finger": app_finger,
                "totp": core.vault.totp_enrolled()}            # the sign-in page shows the authenticator-code field when this is on
        # The exact version and git commit are not needed to render anything (nothing in the front end reads
        # them from here - the nav rail's "vX.Y.Z" comes from the authenticated /api/overview instead), so they
        # stay out of the anonymous answer: no reason to hand a precise build fingerprint to every visitor.
        if unlocked:
            info["version"] = __import__("vmos").__version__
            info["build"] = build_info()
            try:
                info["disk"] = core.disk_status()          # so the console can warn before the drive fills up and takes things down
            except OSError:
                pass
        return info

    @app.get("/api/system/check")
    def sys_check(request: Request):
        if core.initialised() and not valid_token(request.cookies.get(CK)):
            raise HTTPException(401, "locked")
        checks = syscheck.run(core.cfg, _secure(request))
        return {"checks": checks, "ready": not any(c["blocking"] for c in checks)}

    @app.get("/api/status")
    def status(request: Request):
        tok = request.cookies.get(CK)
        return {"initialised": core.initialised(), "unlocked": alive(tok)}

    @app.post("/api/init")
    def init(b: InitIn, response: Response):
        need = core.cfg.setup_code
        if need and not hmac.compare_digest(b.setup_code.strip().upper().encode(), need.strip().upper().encode()):
            raise AuthError("That setup code is not right. It was printed in the terminal when Yado One was installed.")
        recovery = []
        if b.totp_secret:                                                    # the new deployment chose to set up an authenticator: prove the code before committing it
            from . import totp as T
            if not T.verify(b.totp_secret, b.totp_code):
                raise AuthError("That authenticator code did not match. Scan the QR code with Microsoft or Google Authenticator and type the current 6-digit code.")
            recovery = T.recovery_codes()
            core.init(b.volume_password, b.admin_password, totp_secret=b.totp_secret, recovery_hashes=[T.recovery_hash(c) for c in recovery])
        else:
            core.init(b.volume_password, b.admin_password)
        out = _login(response)
        if recovery:
            out["recovery"] = recovery                                       # shown once in the set-up wizard, to save for a lost phone
        return out

    @app.get("/api/setup/totp")
    def setup_totp():
        """A fresh authenticator secret + QR for the first-run wizard, before the vault exists. Useless on its own: it only takes effect if /api/init enrolls it."""
        if core.initialised():
            raise HTTPException(404, "not found")
        from . import totp as T
        from .fw.vpn import qr_data_uri
        secret = T.new_secret()
        uri = T.uri(secret, account="administrator")
        return {"secret": secret, "uri": uri, "qr": qr_data_uri(uri)}

    def _cookie(response, tok, seconds):
        response.set_cookie(CK, tok, httponly=True, samesite="strict", secure=bool(os.environ.get("VMOS_TLS_CERT") or os.environ.get("VMOS_COOKIE_SECURE") == "1"), max_age=seconds)

    def _login(response, link=None):
        portal.start()
        tok = secrets.token_urlsafe(32)
        sessions[tok] = time.time() + core.cfg.session_idle_s
        if link:
            linked[tok] = link
        _cookie(response, tok, core.cfg.session_idle_s)
        return {"ok": True}

    @app.post("/api/unlock")
    def unlock(b: UnlockIn, response: Response):
        if not core.vault.unlocked:
            core.unlock(b.volume_password, b.code)
        else:
            core.vault.unlock(b.volume_password, b.code)        # re-verify when another browser session logs in
        return _login(response)

    @app.post("/api/app/unlock")
    def app_unlock(request: Request, b: AppUnlockIn, response: Response):
        """Sign the paired phone app in to the console with its authenticator code alone, or with the fingerprint the app was just opened with. The app's pass cookie (vmos_dev) proves the enrolled phone; the code proves the second factor; together
        they stand in for the volume password. The vault must already be open - a sealed vault needs the volume password, and the app shows that screen instead (app_device is false)."""
        if core.cfg.staging or not core.phone:
            raise HTTPException(404, "not found")
        if not core.vault.unlocked:
            raise AuthError("Yado One is sealed. Unlock it with your volume password first.")
        if not core.vault.totp_enrolled():
            raise AuthError("Two-factor sign-in is not set up on this Yado One.")
        if b.finger:
            core.phone.finger_signin(request.cookies.get("vmos_dev"), visitor.client_ip(request))
            return _login(response)
        core.phone.app_signin(request.cookies.get("vmos_dev"), visitor.client_ip(request), (b.code or "").strip(), core.totp_verify)
        return _login(response)

    @app.post("/api/logout")
    def console_logout(request: Request, response: Response):
        """Sign out (the button at the top right of the console): this browser's console sign-in ends. Yado One stays unlocked and machines keep running (Lock is the button for that).
        If the administrator came in through the portal, that sign-in ends too, like the portal's own Sign out. Works even when the sign-in has already run out."""
        tok = request.cookies.get(CK)
        lk = linked.pop(tok or "", None)
        sessions.pop(tok or "", None)
        if tok:
            core.windows.forget(tok, "signed-out")
        response.delete_cookie(CK)
        if lk:
            portal.logout(lk)
            for k in [k for k, v in linked.items() if v == lk]:
                linked.pop(k, None)
                sessions.pop(k, None)
                core.windows.forget(k, "signed-out")
            response.delete_cookie(CKU)
        if core.audit and core.vault.unlocked:
            try:
                core.audit.log("console.signout", linked=bool(lk))
            except Exception:
                pass
        return {"ok": True}

    @app.post("/api/lock", dependencies=S)
    def lock():
        portal.stop()                    # everyone signed in to the portal is signed out and their machines are frozen first
        core.lock()
        sessions.clear()
        linked.clear()
        core.windows.clear("locked")
        return {"ok": True}

    # ---- admin window and lock window (see adminwin.py)
    def _window_view(tok):
        v = core.windows.status(tok)
        v["normal_minutes"] = max(1, core.cfg.session_idle_s // 60)
        v["totp"] = core.totp_enrolled()  # the console asks for the authenticator code when it opens a window
        v["phone_approval"] = False      # phone approval retired: TOTP is the second factor now
        return v

    @app.get("/api/window", dependencies=S)
    def window_status(request: Request):
        return _window_view(request.cookies.get(CK))

    @app.post("/api/window/start", dependencies=S)
    def window_start(b: WindowStart, request: Request, response: Response):
        tok = request.cookies.get(CK)
        if b.minutes not in WINDOW_CHOICES:
            raise ValueError("Choose 15 minutes, 30 minutes, 1 hour or 24 hours.")
        if core.totp_enrolled() and not core.totp_verify(b.code):          # two-factor for an admin/lock window, once an authenticator is enrolled
            raise AuthError("Type the current 6-digit code from your authenticator app.")
        if b.kind == "admin":                              # always the real password: a window is never opened by another window
            key = core.admin(b.admin_password, "window.admin", strict=True, minutes=b.minutes)
            core.windows.start("admin", tok, b.minutes, key)
        else:                                              # loosening the idle lock needs the admin password too (or an open admin window)
            core.admin(b.admin_password, "window.lock", minutes=b.minutes)
            core.windows.start("lock", tok, b.minutes)
            _cookie(response, tok, max(core.cfg.session_idle_s, b.minutes * 60))
        return _window_view(tok)

    @app.post("/api/window/end", dependencies=S)
    def window_end(b: WindowEnd, request: Request, response: Response):
        tok = request.cookies.get(CK)
        had_lock = core.windows.lock_open(tok)
        core.windows.end(tok, None if b.kind == "all" else b.kind, "reverted")        # tightening never needs a password
        if had_lock and b.kind in ("lock", "all"):
            _cookie(response, tok, core.cfg.session_idle_s)           # normal again: the sign-in lasts the usual time, counted from now
        return _window_view(tok)

    # ---- VMs
    @app.get("/api/vms", dependencies=S)
    def vms():
        core.reap()
        out = []
        names = {u["id"]: u["name"] for u in core.accounts.list(hidden=True)}
        tpls = {t["vm_id"]: t for t in core.templates()}
        for v in core.index.vms():
            if v["name"] == selftest.NAME or (v["id"] in tpls and core.is_template_copy(v["id"])):
                continue                                                                    # a template that is a copy lives on the Templates page, not in Machines
            v["template"] = v["id"] in tpls
            v["made_from"] = core.index.kv_get(f"madefrom:{v['id']}") or ""
            v["template_label"] = tpls[v["id"]]["label"] if v["id"] in tpls else ""
            v["private"] = core.accounts.keyed(v["id"])
            v["given_to_preview"] = core.previewer.is_given(v["id"])                          # shared with the Public Preview person (Assign to Preview)
            v["preview_held"] = core.previewer.held(v["id"]) if v["given_to_preview"] else ""      # why visitors are kept out of it, if they are
            if core.previewer.until(v["id"]):                                                    # made by a visitor: when it is deleted, and (for the administrator) by whom
                v["preview_until"], v["preview_by"] = core.previewer.until(v["id"]), "" if PREVIEW_CTX.get() else core.previewer.maker(v["id"])
            v["drivers"] = bool(core.index.kv_get(f"drivers:{v['id']}"))                    # the Windows drivers disc is attached to it
            v["display"] = "virtio" if core.index.kv_get(f"display:{v['id']}") == "virtio" else "std"
            v["disk"] = "virtio" if core.index.kv_get(f"disk:{v['id']}") == "virtio" else "std"
            v["offline"] = bool(core.index.kv_get(f"offline:{v['id']}"))                    # no network at all
            dm = core.index.kv_get(f"dbmaint:{v['id']}")                                    # a database that belongs to this machine is being looked after (see database.py)
            if dm:
                try:
                    v["db_maint"] = json.loads(dm)
                except ValueError:
                    pass
            b = core.domacc.bound(v["id"]) if core.domacc else None
            v["domain"] = b["computer"] if b else None                                      # it is a computer of the Active Directory domain: only domain users are given it
            v["awake"] = core.is_running(v["id"])                                           # it is awake now (several machines can be)
            v["has_thumb"] = not v["private"] and (v["awake"] or (core._vmdir(v["id"]) / "thumb.enc").exists())
            if v["private"]:
                v["owners"] = [names.get(u, "?") for u in core.accounts.holders(v["id"])]
                v["recovery"] = core.accounts.has_recovery(v["id"])
            job = core._assigning.get(v["id"])
            if job and job["status"] == "copying":
                v["assigning"] = {"to": job["to_name"], "pct": job["pct"]}
            rj = core._rolling.get(v["id"])
            if rj and rj["status"] == "running":
                v["rolling"] = {"pct": rj["pct"], "eta": rj["eta"]}
            out.append(v)
        return {"vms": out, "active": core.runtime.active, "awake": core.running_ids(), "several": core.multi_on(), "last": core.index.kv_get("last_workspace"), "now": core.previewer.now(), "preview_minutes": MADE_MINUTES,
                "preview_person": {"exists": bool(core.previewer.uid()), "on": core.previewer.enabled()}}

    @app.post("/api/vms", dependencies=S)
    def create(b: CreateIn, request: Request):
        iso = str(core.image_path(b.iso_image)) if b.iso_image else None
        if PREVIEW_CTX.get():                                          # a visitor: a small machine of their own, for a short while (whatever else was asked for is not looked at)
            return core.create_for_visitor(PREVIEW_CTX.get(), b.name, b.size_gb, b.mem_mb, b.cpus, iso, b.profile)
        return core.create_vm(b.name, b.size_gb, b.mem_mb, b.cpus, iso, b.profile, owner=b.owner, recovery=b.recovery, internet=b.internet)

    @app.post("/api/vms/import", dependencies=S)
    def imp(b: ImportIn):
        return core.import_image(str(core.image_path(b.image)), b.name, b.mem_mb, b.cpus, b.profile)

    @app.post("/api/vms/{vid}/open", dependencies=S)
    def open_(vid: str):
        try:
            return core.open_vm(vid)
        except NoRoom:
            if not PREVIEW_CTX.get():
                raise
            raise VMOSError("The server is running as many machines as it can right now. Please try again in a few minutes.") from None      # the full reason names other people's machines

    @app.post("/api/workspace/suspend", dependencies=S)
    def suspend(vm: str = ""):
        return {"vm": core.suspend_active(vm or None)}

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
        return core.update_vm(vid, b.name, b.mem_mb, b.cpus, b.profile, drivers=b.drivers, display=b.display, internet=b.internet, disk=b.disk)

    @app.get("/api/drivers", dependencies=S)
    def drivers_status():
        return core.drivers.status()

    @app.post("/api/drivers/download", dependencies=S)
    def drivers_download():
        core.drivers.start()
        return core.drivers.status()

    @app.get("/api/vms/{vid}/thumb", dependencies=S)
    def thumb(vid: str):
        png = core.thumbnail(vid)
        return Response(png, media_type="image/png") if png else Response(status_code=204)

    @app.post("/api/workspace/shutdown", dependencies=S)
    def shutdown(vm: str = ""):
        return {"vm": core.shutdown_active(vm or None)}

    @app.post("/api/workspace/poweroff", dependencies=S)
    def poweroff(vm: str = ""):
        return {"vm": core.stop_active(vm or None)}

    # ---- files from the person's own computer into the machine that is awake (drag and drop, or paste a copied file)
    async def drop_receive(request: Request, batch: str, name: str, actor=None, expect=None):
        want = int(request.headers.get("content-length") or 0)
        path, room = core.drop_path(batch, name, want, actor=actor, expect=expect)
        size = 0
        try:
            with open(path, "wb") as f:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > room:
                        raise VMOSError(f"That is more than the {core.cfg.max_drop_mb} MB Yado One sends into a machine at once. Send fewer files at a time.")
                    f.write(chunk)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return {"size": size}

    # ---- File transfer: browse a machine's disk, upload files into a folder of it, download a file
    @app.get("/api/vms/{vid}/fs", dependencies=S)
    def fs_volumes(vid: str):
        return core.fs_volumes(vid)

    @app.get("/api/vms/{vid}/fs/list", dependencies=S)
    def fs_list(vid: str, volume: str, path: str = "/"):
        return core.fs_list(vid, volume, path)

    @app.get("/api/vms/{vid}/fs/download", dependencies=S)
    def fs_download(vid: str, volume: str, path: str):
        name, size, chunks = core.fs_open(vid, volume, path)
        return StreamingResponse(chunks, media_type="application/octet-stream", headers={"Content-Length": str(size), "Content-Disposition": "attachment; filename*=UTF-8''" + quote(name)})

    @app.put("/api/vms/{vid}/fs/upload/{batch}", dependencies=S)
    async def fs_upload_put(vid: str, batch: str, request: Request):
        want = int(request.headers.get("content-length") or 0)
        path, room = core.xfer_path(vid, batch, want)
        size = 0
        try:
            with open(path, "wb") as f:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > room:
                        raise VMOSError(f"That is more than the {core.cfg.max_upload_mb} MB Yado One puts into a machine at once. Upload fewer files at a time.")
                    f.write(chunk)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return {"size": size}

    @app.post("/api/vms/{vid}/fs/upload/{batch}/finish", dependencies=S)
    def fs_upload_finish(vid: str, batch: str, b: UploadFinish):
        return core.xfer_finish(vid, batch, b.volume, b.folder, b.names, b.replace, b.admin_password)

    @app.delete("/api/vms/{vid}/fs/upload/{batch}", dependencies=S)
    def fs_upload_cancel(vid: str, batch: str):
        core.xfer_cancel(vid, batch)
        return {}

    @app.put("/api/drop/{batch}", dependencies=S)
    async def drop_put(batch: str, name: str, request: Request):
        return await drop_receive(request, batch, name)

    @app.post("/api/drop/{batch}/finish", dependencies=S)
    def drop_finish(batch: str, b: DropFinish):
        return core.drop_finish(batch, b.names)

    @app.delete("/api/drop/{batch}", dependencies=S)
    def drop_cancel(batch: str):
        core.drop_cancel(batch)
        return {"ok": True}

    @app.get("/api/console", dependencies=S)
    def console(vm: str = ""):
        c = core.console_info(vid=vm or None)
        return {"vm": c["vm"], "password": c["password"]} if c else {"vm": None}

    @app.websocket("/api/console/ws")
    async def console_ws(ws: WebSocket):
        if tailnet_refusal(ws.client.host if ws.client else "", ws.cookies.get("vmos_dev"), "/api/console/ws"):
            return await ws.close(code=4403)
        if not valid_token(ws.cookies.get(CK)):
            return await ws.close(code=4401)
        origin = ws.headers.get("origin")
        if origin and urlparse(origin).netloc != ws.headers.get("host"):          # cross-site pages may not drive the console
            return await ws.close(code=4403)
        if (who := pv_console(ws.cookies.get(CK))) and not core.previewer.owns(ws.query_params.get("vm") or "", who):       # the Public Preview sees its own machine's screen and no one else's
            return await ws.close(code=4403)
        info = core.console_info(vid=ws.query_params.get("vm") or None)
        if not info:
            return await ws.close(code=4404)
        await ws.accept(subprotocol="binary" if "binary" in (ws.scope.get("subprotocols") or []) else None)
        try:
            reader, writer = await asyncio.open_connection(info["host"], info["port"], limit=RELAY_CHUNK)
        except OSError:
            return await ws.close(code=1011)

        pump = RfbPump()                                     # asks QEMU for the next picture without waiting for the viewer's round trip

        async def up():
            while True:
                msg = await ws.receive()
                if msg["type"] == "websocket.disconnect":
                    return
                data = msg.get("bytes") or (msg.get("text") or "").encode()
                if data:
                    pump.client_data(data)
                    writer.write(data)
                    await writer.drain()

        async def down():
            while True:
                data = await reader.read(RELAY_CHUNK)
                if not data:
                    return
                more = pump.server_data(data)
                if more:
                    writer.write(more)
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
        if PREVIEW_CTX.get():                                          # visitors share one forced scan every ten minutes: the vendors' sites are not theirs to hammer
            core.catalog.scan(force=refresh and core.previewer.lim.allow("catalog", 1, 600))
            return core.previewer.catalog_for(core.catalog.snapshot())
        core.catalog.scan(force=refresh)
        return core.catalog.snapshot()

    @app.post("/api/downloads", dependencies=S)
    def dl_start(b: DownloadIn):
        if PREVIEW_CTX.get():                                          # a visitor: a system from the list only, never an address of their own
            e = core.catalog.get(b.entry_id)
            if not e:
                raise VMOSError("Pick a system from the list. If it was there a moment ago, press Rescan.")
            j = core.previewer.start_download(PREVIEW_CTX.get(), e, b.name, b.size_gb, b.mem_mb, b.cpus, b.profile)
            return {k: v for k, v in j.items() if k != "by"}
        if b.entry_id == "custom":
            if not b.url:
                raise VMOSError("Paste the https:// address of the installer.")
            e = {"id": "custom", "family": "custom", "label": "Custom link", "version": "", "edition": b.url.rsplit("/", 1)[-1][:60] or "installer",
                 "url": b.url, "sha256": "", "size": 0, "guided": False}
        else:
            e = core.catalog.get(b.entry_id)
            if not e:
                raise VMOSError("That operating system is no longer in the list. Refresh the list and pick it again.")
        return core.downloads.start(e, b.name, b.size_gb, b.mem_mb, b.cpus, b.profile, url=b.url, sha256=b.sha256, keep_iso=b.keep_iso, win11_bypass=b.win11_bypass,
                                  owner=b.owner, recovery=b.recovery, internet=b.internet)

    @app.get("/api/downloads", dependencies=S)
    def dl_list():
        me, out = PREVIEW_CTX.get(), []
        for j in core.downloads.list():
            by = j.pop("by", "")
            if me and by != me:
                continue                                                # a visitor sees their own downloads and nobody else's
            out.append(j if me or not by else {**j, "visitor": core.previewer.members().get(by, {}).get("email", "a visitor")})
        return {"jobs": out}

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
        return {"images": core.images_list(), "folder": str(core.cfg.images_dir), "max_gb": core.cfg.max_upload_gb, "kiosk": core.kiosk_status(),
                "incoming": str(core.cfg.images_incoming_dir), "lan_ip": core.lan_ip()}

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
                def write_chunk(data):                             # off the event loop: a multi-GB upload must not block other machines' screens or other requests while it writes and hashes
                    f.write(data)
                    h.update(data)
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > cap:
                        raise VMOSError("Upload exceeded the size limit")
                    await asyncio.to_thread(write_chunk, chunk)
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

    @app.get("/api/multi", dependencies=S)
    def multi_get():
        """Several machines awake at once: is it on, what the awake machines take, and how much room is left (see capacity.py)."""
        return core.capacity()

    @app.post("/api/multi", dependencies=S)
    def multi_set(b: MultiIn):
        return core.set_multi(b.enabled, b.admin_password)

    @app.get("/api/vmcare", dependencies=S)
    def vmcare_overview():
        return core.vmcare.overview() if core.vmcare else {"on": False, "ran": 0.0, "machines": [], "counts": {}}

    @app.post("/api/vmcare", dependencies=S)
    def vmcare_set(b: VmCareIn):
        core.vmcare.set_enabled(b.on, b.admin_password)
        return core.vmcare.overview()

    @app.post("/api/vmcare/auto", dependencies=S)
    def vmcare_auto(b: VmCareIn):
        core.vmcare.set_auto(b.on, b.admin_password)
        return core.vmcare.overview()

    @app.post("/api/vmcare/fix", dependencies=S)
    def vmcare_fix(b: VmCareFixIn):
        return core.vmcare.fix(b.vid, b.condition, b.admin_password)

    @app.get("/api/vmcare/log/download", dependencies=S)
    def vmcare_log_download(start: str = "", end: str = ""):
        if not core.vmcare:
            return Response("", media_type="text/plain")
        today = core.vmcare.journal.today()
        frm, to = (start or today), (end or start or today)
        if frm > to:
            frm, to = to, frm
        text = core.vmcare.log_export(frm, to)
        name = f"vmcare-log-{frm}.txt" if frm == to else f"vmcare-log-{frm}_to_{to}.txt"
        return Response(text, media_type="text/plain; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})

    @app.post("/api/vmcare/log/delete", dependencies=S)
    def vmcare_log_delete(b: VmCareLogDeleteIn):
        return core.vmcare.log_delete(b.day) if core.vmcare else {"ok": True}

    @app.get("/api/performance", dependencies=S)
    def performance(since: float = 0.0):
        return core.performance(since)

    @app.get("/api/performance/cores", dependencies=S)
    def performance_cores():
        """Just the processor grid, read fresh every call: the Performance page polls this far more often than /api/performance itself."""
        return core.cpu_cores()

    @app.get("/api/storage", dependencies=S)
    def storage(refresh: bool = False):
        return core.storage.report(force=refresh)

    @app.post("/api/storage/clean", dependencies=S)
    def storage_clean(b: CleanIn):
        return core.storage.clean(b.ids, b.admin_password)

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
    @app.get("/api/vms/{vid}/qemu-log", dependencies=S)
    def vm_qemu_log(vid: str):
        return {"log": core.qemu_log_tail(vid)}

    @app.get("/api/vms/{vid}/snapshots", dependencies=S)
    def snaps(vid: str):
        return {"snapshots": core.snapshots(vid)}

    @app.post("/api/vms/{vid}/snapshots/check", dependencies=S)
    def snaps_check(vid: str):
        return {"snapshots": core.verify_snapshots(vid)}

    @app.post("/api/vms/{vid}/snapshots", dependencies=S)
    def snap(vid: str):
        return core.snapshot(vid)

    @app.post("/api/vms/{vid}/snapshots/{sid}/delete", dependencies=S)
    def snap_delete(vid: str, sid: str, b: Pw):
        return core.delete_snapshot(vid, sid, b.admin_password)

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

    @app.post("/api/vms/{vid}/snapshots/{sid}/rollback", dependencies=S)
    def rollback(vid: str, sid: str):
        return {"job": core.restore_start(vid, sid)}

    @app.get("/api/vms/{vid}/rollback", dependencies=S)
    def rollback_status(vid: str):
        return {"job": core.roll_status(vid)}

    @app.post("/api/vms/{vid}/rollback/clear", dependencies=S)
    def rollback_clear(vid: str):
        core.roll_clear(vid)
        return {"ok": True}

    @app.post("/api/pending/retry", dependencies=S)
    def pending_retry():
        return core.retry_waiting()

    @app.get("/api/pending", dependencies=S)
    def pending():
        return core.pending()

    # ---- gateway / transfers / audit / backup / credentials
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

    @app.post("/api/backup/dr-runbook/email", dependencies=S)
    def backup_dr_runbook_email(b: RunbookEmailIn):
        core.email_dr_runbook(b.admin_password, b.to)
        return {"ok": True}

    @app.post("/api/backup/delete", dependencies=S)
    def backup_delete(b: ArchiveNameIn):
        return core.delete_system_backup(b.admin_password, b.name)

    # ---- Archive Backups: once a month, move the (now small) weekly backup folder to a chosen Storage destination to save disk space ---------
    @app.get("/api/backuparchive/status", dependencies=S)
    def backuparchive_status():
        return core.archive_status()

    @app.get("/api/backuparchive/destinations", dependencies=S)
    def backuparchive_destinations():
        return {"destinations": core.archive_destinations()}

    @app.post("/api/backuparchive/destination", dependencies=S)
    def backuparchive_destination(b: ArchiveDestIn):
        core.archive_destination_set(b.admin_password, b.id)
        return {"ok": True}

    @app.post("/api/backuparchive/cleanup-ack", dependencies=S)
    def backuparchive_cleanup_ack():
        core.archive_cleanup_ack()
        return {"ok": True}

    @app.post("/api/backuparchive/run", dependencies=S)
    def backuparchive_run(b: Pw):
        return core.archive_run(b.admin_password)

    @app.post("/api/backuparchive/cancel", dependencies=S)
    def backuparchive_cancel(b: Pw):
        core.archive_cancel(b.admin_password)
        return {"ok": True}

    @app.post("/api/backuparchive/list", dependencies=S)
    def backuparchive_list(b: Pw):
        return {"archives": core.archive_list(b.admin_password)}

    @app.post("/api/backuparchive/delete", dependencies=S)
    def backuparchive_delete(b: ArchiveNameIn):
        core.archive_delete(b.admin_password, b.name)
        return {"ok": True}

    @app.post("/api/backuparchive/restore/sources", dependencies=S)
    def backuparchive_restore_sources(b: Pw):
        return core.archive_restore_sources(b.admin_password)

    @app.post("/api/backuparchive/restore/stage", dependencies=S)
    def backuparchive_restore_stage(b: ArchiveRestoreStageIn):
        return core.archive_restore_stage(b.admin_password, b.name)

    @app.post("/api/backuparchive/restore/check", dependencies=S)
    def backuparchive_restore_check(b: ArchiveRestoreCheckIn):
        return app.state.dev.archive_restore_check({"kind": b.kind, "name": b.name, "stage": b.stage}, b.volume_password)

    @app.post("/api/backuparchive/restore/apply", dependencies=S)
    def backuparchive_restore_apply(b: ArchiveRestoreApplyIn):
        return app.state.dev.archive_restore_apply(b.token, b.approved)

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

    # ---- people (operator side): accounts, who is signed in, break-glass recovery
    @app.get("/api/users", dependencies=S)
    def users():
        return {"users": core.users(), "sessions": portal.overview()}

    @app.post("/api/users", dependencies=S)
    def user_add(b: UserIn):
        return core.create_user(b.name, b.password, b.role, b.admin_password)

    @app.patch("/api/users/{uid}", dependencies=S)
    def user_patch(uid: str, b: UserPatch):
        u = core.set_user(uid, b.admin_password, b.disabled, b.role)
        if b.disabled:
            for s in list(portal.sessions.values()):      # a disabled person is signed out and their machine frozen at once, not at their next click
                if s.uid == uid:
                    try:
                        portal.session(s.token, live=False)
                    except PortalAuth:
                        pass
        return u

    @app.post("/api/users/{uid}/delete", dependencies=S)
    def user_del(uid: str, b: Pw):
        for s in list(portal.sessions.values()):
            if s.uid == uid:
                portal.end_by_sid(s.sid)
        core.delete_user(uid, b.admin_password)
        return {"ok": True}

    @app.post("/api/users/sessions/{sid}/end", dependencies=S)
    def session_end(sid: str, b: Pw):
        core.admin(b.admin_password, "portal.end_session", sid=sid)
        return {"ended": portal.end_by_sid(sid)}

    @app.post("/api/vms/{vid}/assign", dependencies=S)
    def assign(vid: str, b: AssignIn):
        return core.assign_vm(vid, b.user, b.recovery, b.admin_password)

    @app.post("/api/vms/{vid}/preview", dependencies=S)
    def give_preview(vid: str, b: Pw):
        core.give_to_preview(vid, b.admin_password)
        return {"ok": True}

    @app.post("/api/vms/{vid}/preview/take", dependencies=S)
    def take_preview(vid: str, b: Pw):
        return core.take_from_preview(vid, b.admin_password)

    @app.get("/api/vms/{vid}/assign", dependencies=S)
    def assign_progress(vid: str):
        r = core.assign_status(vid, take_code=True)
        if r is None:
            raise HTTPException(404, "Nothing is being handed over for this machine.")
        return r

    @app.delete("/api/vms/{vid}/assign", dependencies=S)
    def assign_done(vid: str):
        core.assign_clear(vid)
        return {"ok": True}

    @app.post("/api/vms/{vid}/recover", dependencies=S)
    def recover(vid: str, b: RecoverIn):
        core.recover_vm(vid, b.code, b.user, b.admin_password)
        return {"ok": True}

    # ---- inviting people, roles and templates (the administrator's console)
    @app.post("/api/people", dependencies=S)
    def person_add(b: PersonIn):
        r = core.invite_person(b.name, b.role, b.password, b.display, b.recovery, b.admin_password, sites=b.sites)
        return {**r, "sign_in": "/portal", "days": 7}

    @app.post("/api/people/{uid}/sites", dependencies=S)
    def person_sites(uid: str, b: SitesIn):
        return core.set_sites(uid, b.sites, b.admin_password)

    @app.post("/api/people/{uid}/reinvite", dependencies=S)
    def person_reinvite(uid: str, b: ReinviteIn):
        return {**core.reinvite(uid, b.password, b.admin_password), "sign_in": "/portal", "days": 7}

    @app.post("/api/people/invite-email", dependencies=S)
    def person_invite_email(b: InviteEmailIn):
        """Create a local account and e-mail the new person a one-time link (one hour) to choose their own password."""
        return core.staff_invite.invite(b.name, b.role, b.email, b.admin_password, display=b.display, recovery=b.recovery)

    @app.post("/api/people/{uid}/invite-resend", dependencies=S)
    def person_invite_resend(uid: str, b: Pw):
        """Send a fresh one-hour link to someone who was invited by e-mail but has not finished setting up yet."""
        return core.staff_invite.resend(uid, b.admin_password)

    @app.post("/api/people/{uid}/provision", dependencies=S)
    def person_provision(uid: str, b: Pw):
        u = core.accounts.get(uid, visible=True)
        core.admin(b.admin_password, "person.provision", user=u["name"])
        return core.provision(uid)

    @app.get("/api/roles", dependencies=S)
    def roles_list():
        return {"roles": core.roles(), "templates": core.templates(), "kiosk": core.kiosk_status()}

    def _role_fields(b: RoleIn) -> dict:
        f = b.model_dump(exclude_none=True, exclude={"admin_password", "name", "mem_mb"})
        if b.mem_mb is not None:
            f["mem"] = b.mem_mb
        return f

    @app.post("/api/roles", dependencies=S)
    def role_add(b: RoleIn):
        return core.save_role(b.name, _role_fields(b), b.admin_password, True)

    @app.patch("/api/roles/{name}", dependencies=S)
    def role_patch(name: str, b: RoleIn):
        return core.save_role(name, _role_fields(b), b.admin_password, False)

    @app.post("/api/roles/{name}/delete", dependencies=S)
    def role_del(name: str, b: Pw):
        core.delete_role(name, b.admin_password)
        return {"ok": True}

    @app.get("/api/templates", dependencies=S)
    def templates_list():
        return {"templates": core.templates(), "jobs": core.template_jobs()}

    @app.post("/api/templates", dependencies=S)
    def template_add(b: TemplateIn):
        return core.make_template(b.vm, b.label, b.note, b.admin_password, wait=False)

    @app.post("/api/templates/{vid}/machine", dependencies=S)
    def template_machine(vid: str, b: FromTemplateIn):
        if PREVIEW_CTX.get():                                          # a visitor makes their own machine from an offered Windows template: a quick copy, no admin password, auto-deletes
            return core.previewer.make_from_template(PREVIEW_CTX.get(), vid, b.name)
        return core.make_machine(vid, b.name, b.mem_mb, b.cpus, b.admin_password, wait=False)

    @app.post("/api/templates/jobs/{jid}/dismiss", dependencies=S)
    def template_job_dismiss(jid: str):
        core.dismiss_template_job(jid)
        return {"ok": True}

    @app.post("/api/templates/{vid}/delete", dependencies=S)
    def template_del(vid: str, b: Pw):
        core.drop_template(vid, b.admin_password)
        return {"ok": True}

    # ---- the user portal: each person signs in with their own password and lands on their own machine
    def psession(request: Request):
        return portal.session(request.cookies.get(CKU))

    def psession_any(request: Request):
        return portal.session(request.cookies.get(CKU), live=False)

    @app.get("/portal")
    def portal_page(request: Request):
        # While the portal sign-in page is switched off (Developers page) it is not shown: the visitor goes to the Public Preview page. Someone already signed in as a Preview visitor still gets
        # the page (that is where their machine is), and /admin is always the administrator's door.
        if core.vault.unlocked and core.index and not core.signup.portal_open():
            try:
                ps = portal.session(request.cookies.get(CKU), live=False)
            except (PortalAuth, PortalLocked, PortalMustChange):
                ps = None
            if not ps or not core.previewer.is_preview(ps.uid):
                return RedirectResponse("/preview", status_code=302, headers={"Cache-Control": "no-store"})
        return FileResponse(STATIC / "portal.html")

    @app.get("/preview")
    def preview_page():
        return FileResponse(STATIC / "preview.html")

    @app.get("/api/preview/page")
    def preview_page_info():
        return core.signup.page()

    @app.post("/api/preview/signup")
    def preview_signup(b: SignupIn, request: Request):
        """A visitor asks for a one-time link by e-mail. The answer is the same whatever the address (see vmos/signup.py)."""
        try:
            return core.signup.request_link(b.email, visitor.who(request)[0], b.website)
        except SignupError as e:
            raise HTTPException(429, str(e)) from None

    @app.post("/api/preview/claim")
    def preview_claim(b: ClaimIn, request: Request):
        try:
            return core.signup.claim(b.token, b.password, visitor.who(request)[0])
        except SignupError as e:
            raise HTTPException(400, str(e)) from None

    @app.post("/api/preview/queue")
    def preview_queue(b: QueueIn, response: Response):
        """A waiting visitor's sign-in page asks for its place in line. When a slot opens and it is their turn, we set their session cookie here and they go on to their machine."""
        kind, payload = core.pvqueue.poll(b.ticket)
        if kind == "admitted":
            tok = payload
            response.set_cookie(CKU, tok, httponly=True, samesite="strict", max_age=core.cfg.portal_max_s,
                                secure=bool(os.environ.get("VMOS_TLS_CERT") or os.environ.get("VMOS_COOKIE_SECURE") == "1"))
            _login(response, link=tok)                                             # the limited Preview console, the same as an ordinary admission (see portal_login)
            return {"admitted": True}
        if kind == "gone":
            return {"gone": True}
        return {"waiting": True, **payload}

    @app.post("/api/preview/heartbeat")
    def preview_heartbeat(b: HeartbeatIn, request: Request):
        """The signed-in page checks in every few seconds: it keeps the visitor's slot, and says whether they actually did anything (for the idle kick). A visitor whose slot was freed while their
        browser was briefly away is re-admitted if there is room, else told the Preview is full so their page sends them to the queue."""
        try:
            s = portal.session(request.cookies.get(CKU), live=False)
        except (PortalAuth, PortalLocked, PortalMustChange):
            return {"ok": False}
        if not core.previewer.is_preview(s.uid):
            return {"ok": True}
        return core.pvqueue.beat(s, bool(b.active))

    @app.get("/join")
    def join_page():
        return FileResponse(STATIC / "join.html")

    @app.get("/api/join/page")
    def join_page_info():
        return core.staff_invite.page()

    @app.post("/api/join/claim")
    def join_claim(b: ClaimIn, request: Request):
        """A newly-invited person opens their one-time link and chooses their own password."""
        try:
            return core.staff_invite.claim(b.token, b.password, visitor.who(request)[0])
        except StaffInviteError as e:
            raise HTTPException(400, str(e)) from None

    @app.get("/manifest.webmanifest")
    def web_manifest():
        # What lets Edge or Chrome install the sign-in page as an app of its own. That app is the browser itself, so there is no installer for Windows' Smart App Control to block.
        # Open like the sign-in page: the browser asks for it before anyone has signed in.
        return JSONResponse({"name": "Yado One", "short_name": "Yado One", "description": "Your Yado One server: machines, files and the administrator console.", "id": "/portal", "start_url": "/portal", "scope": "/",
                             "display": "standalone", "background_color": "#12182a", "theme_color": "#12182a",
                             "icons": [{"src": "/static/img/app-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
                                       {"src": "/static/img/app-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"}]}, media_type="application/manifest+json")

    @app.get("/api/portal/info")
    def portal_info(request: Request):
        return {"open": core.vault.unlocked, "secure": _secure(request), "version": __import__("vmos").__version__}

    @app.post("/api/portal/login")
    def portal_login(b: LoginIn, request: Request, response: Response):
        ip = visitor.who(request)[0]
        if not login_lim.allow(f"f:{ip}", 15, 600, record=False):               # one network address that keeps failing is held back, whichever names it tries
            raise Throttled("Too many failed attempts from your network. Try again in a few minutes.")
        try:
            name = core.signup.login_name(b.name) if core.vault.unlocked and core.accounts is not None else b.name
            s = portal.login(name, b.password)
            pvw = core.previewer.is_preview(s.uid)
            shared = pvw and s.uid == core.previewer.uid()            # the shared Preview account itself: removed as an access route, whatever its password is
            if (pvw and not core.previewer.enabled()) or (not pvw and not core.signup.portal_open()) or shared:     # a closed Preview, or the portal page is switched off: the same answer as a wrong password
                portal.logout(s.token)
                core.audit.log("portal.login_refused", why="closed")
                raise LoginError("Wrong user name or password.")
        except (LoginError, Throttled):
            login_lim.allow(f"f:{ip}", 15, 600)
            raise
        if core.previewer.is_preview(s.uid) and s.kind != "user":              # never: whatever its role has become, the Preview sign-in does not get to be an administrator or an auditor
            portal.logout(s.token)
            raise HTTPException(403, NOT_ALLOWED)
        if core.previewer.is_preview(s.uid):
            try:
                core.previewer.record_visit(*visitor.who(request), who=s.name)     # the visitor log on the Developers page: when, from which address, and where Cloudflare says that is
            except Exception:                                                      # a line that cannot be written never stops a visitor signing in
                pass
            verdict = core.pvqueue.admit(s)                                        # at most Max Preview Users at once (Developers page); the rest wait in a queue and are let in as slots free (vmos/pvqueue.py)
            if verdict.get("queued"):
                return {"queued": True, "ticket": verdict["ticket"], "position": verdict["position"], "max": verdict["max"]}
            if verdict.get("full"):
                portal.logout(s.token)
                raise HTTPException(503, "The Public Preview is busy right now. Please try again in a few minutes.")
        response.set_cookie(CKU, s.token, httponly=True, samesite="strict", max_age=core.cfg.portal_max_s,
                            secure=bool(os.environ.get("VMOS_TLS_CERT") or os.environ.get("VMOS_COOKIE_SECURE") == "1"))
        if (s.kind == "admin" or core.previewer.is_preview(s.uid)) and not s.pending:
            _login(response, link=s.token)                    # one sign-in: an administrator's own password also opens the console (the Public Preview's opens its limited one: see previewgate.py)
        return portal.state(s)

    @app.post("/api/portal/first-password")
    def portal_first_password(b: FirstPw, request: Request, response: Response):
        s = portal.first_password(request.cookies.get(CKU), b.old_password, b.new_password)
        if s.kind == "admin":
            _login(response, link=s.token)
        return portal.state(s)

    @app.post("/api/portal/comments")
    def portal_comment(b: NoteIn, request: Request, s=Depends(psession)):
        """A comment or an improvement idea from whoever is signed in at the portal (the Public Preview person's visitors). Only while the Public Preview is on."""
        return core.previewer.add_note(s.name, b.kind, b.text, b.name, key=s.sid, page=b.page, **dict(zip(("ip", "place"), visitor.who(request))))

    @app.post("/api/preview/comments", dependencies=S)
    def console_comment(b: NoteIn, request: Request):
        """The same window on the administrator console's Home page."""
        ip, place = visitor.who(request)
        pv = PREVIEW_CTX.get()                           # a visitor using the Preview's own console (limited), not the administrator
        return core.previewer.add_note("Preview" if pv else "Administrator", b.kind, b.text, b.name, key=f"console-{ip}" if pv else "console", ip=ip, place=place, page=b.page)

    @app.get("/api/portal/audit")
    def portal_audit(s=Depends(psession)):
        if s.kind not in ("auditor", "admin"):
            raise HTTPException(403, "Only auditors and administrators can read the audit log.")
        core.audit.log("audit.read", actor=s.uid)
        return core.audit_view(300)

    @app.get("/api/portal/me")
    def portal_me(s=Depends(psession_any)):
        st = portal.state(s)
        if s.locked:                                  # a locked session shows who it is and nothing else
            return {"locked": True, "user": {"name": st["user"]["name"]}}
        return st

    @app.post("/api/portal/enter")
    def portal_enter(b: EnterIn, s=Depends(psession)):
        return portal.enter(s, b.vm)

    @app.post("/api/portal/backup")
    def portal_backup(b: EnterIn, s=Depends(psession)):
        return portal.backup(s, b.vm)

    @app.post("/api/portal/cancel")
    def portal_cancel(s=Depends(psession)):
        portal.cancel(s)
        return portal.state(s)

    @app.post("/api/portal/shutdown")
    def portal_shutdown(b: ShutIn, s=Depends(psession)):
        return portal.shutdown(s, b.force)

    @app.post("/api/portal/active")
    def portal_active(s=Depends(psession)):
        portal.touch(s)
        return {"ok": True}

    @app.post("/api/portal/lock")
    def portal_lock(s=Depends(psession_any)):
        portal.lock(s)
        return {"locked": True}

    @app.post("/api/portal/unlock")
    def portal_unlock(b: OnlyPw, request: Request):
        s = portal.unlock(request.cookies.get(CKU), b.password)
        return portal.state(s)

    @app.post("/api/portal/logout")
    def portal_logout(request: Request, response: Response):
        tok = request.cookies.get(CKU)
        s = portal.sessions.get(tok or "")                           # before the session is gone: a Public Preview visitor who leaves has their machine and downloads scrubbed at once
        uid = s.uid if s else ""
        portal.logout(tok)
        if uid and core.previewer.is_preview(uid):
            try:
                core.previewer.scrub(uid)
            except Exception:
                pass
        gone = [k for k, v in linked.items() if v == tok]            # the console they opened with this sign-in closes too
        for k in gone:
            linked.pop(k, None)
            sessions.pop(k, None)
            core.windows.forget(k, "signed-out")
        response.delete_cookie(CKU)
        if gone:
            response.delete_cookie(CK)
        return {"ok": True}

    @app.post("/api/portal/password")
    def portal_password(b: OwnPwChange, s=Depends(psession)):
        if s.domain:
            raise HTTPException(400, "Your password belongs to the domain. Change it on your computer (press Ctrl+Alt+Del, then Change a password), not here.")
        if core.previewer.is_preview(s.uid):
            raise HTTPException(400, "Public Preview sign-ins do not change their password here. Ask for a new link from the Public Preview page if you need one.")
        core.accounts.change_password(s.uid, b.old_password, b.new_password)
        core.index.save()
        core.audit.log("portal.password_changed", actor=s.uid)
        return {"ok": True}

    @app.put("/api/portal/drop/{batch}")
    async def portal_drop_put(batch: str, name: str, request: Request, s=Depends(psession)):
        return await drop_receive(request, batch, name, actor=s.uid, expect=portal.state(s)["awake"])

    @app.post("/api/portal/drop/{batch}/finish")
    def portal_drop_finish(batch: str, b: DropFinish, s=Depends(psession)):
        return core.drop_finish(batch, b.names, actor=s.uid, expect=portal.state(s)["awake"])

    @app.delete("/api/portal/drop/{batch}")
    def portal_drop_cancel(batch: str, s=Depends(psession)):
        core.drop_cancel(batch, actor=s.uid, expect=portal.state(s)["awake"])
        return {"ok": True}

    @app.get("/api/portal/console")
    def portal_console(s=Depends(psession)):
        st = portal.state(s)
        c = core.console_info(actor=s.uid, vid=st["awake"]) if st["awake"] else None
        return {"vm": c["vm"], "password": c["password"]} if c and c["vm"] == st["awake"] else {"vm": None}

    @app.websocket("/api/portal/console/ws")
    async def portal_console_ws(ws: WebSocket):
        if tailnet_refusal(ws.client.host if ws.client else "", ws.cookies.get("vmos_dev"), "/api/portal/console/ws"):
            return await ws.close(code=4403)
        tok = ws.cookies.get(CKU)
        try:
            s = portal.session(tok)
        except (PortalAuth, PortalLocked):
            return await ws.close(code=4401)
        origin = ws.headers.get("origin")
        if origin and urlparse(origin).netloc != ws.headers.get("host"):
            return await ws.close(code=4403)
        st = portal.state(s)
        info = core.console_info(actor=s.uid, vid=st["awake"]) if st["awake"] else None
        if not info or info["vm"] != st["awake"]:
            return await ws.close(code=4404)                 # only the screen of the machine this person woke, never anyone else's
        await ws.accept(subprotocol="binary" if "binary" in (ws.scope.get("subprotocols") or []) else None)
        try:
            reader, writer = await asyncio.open_connection(info["host"], info["port"], limit=RELAY_CHUNK)
        except OSError:
            return await ws.close(code=1011)

        pump = RfbPump()                                     # asks QEMU for the next picture without waiting for the viewer's round trip

        async def up():
            while True:
                msg = await ws.receive()
                if msg["type"] == "websocket.disconnect":
                    return
                data = msg.get("bytes") or (msg.get("text") or "").encode()
                if data:
                    pump.client_data(data)
                    writer.write(data)
                    await writer.drain()

        async def down():
            while True:
                data = await reader.read(RELAY_CHUNK)
                if not data:
                    return
                more = pump.server_data(data)
                if more:
                    writer.write(more)
                await ws.send_bytes(data)

        async def watch():                                   # the screen closes the moment the session locks, ends or loses the machine
            while True:
                await asyncio.sleep(1.5)
                cur = portal.sessions.get(tok)
                if not cur or cur.locked or portal.runs.get(tok) != info["vm"]:
                    return

        tasks = [asyncio.create_task(up()), asyncio.create_task(down()), asyncio.create_task(watch())]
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

    app.state.portal = portal
    if core.vault.unlocked:
        portal.start()

    if core.cfg.host not in ("127.0.0.1", "localhost", "::1") and not core.cfg.setup_code and not core.initialised():
        alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"                 # no look-alike characters
        code = "".join(secrets.choice(alphabet) for _ in range(8))
        core.cfg.setup_code = f"{code[:4]}-{code[4:]}"
        print(f"\n  Yado One setup code: {core.cfg.setup_code}\n  (enter it in the browser to create your vault)\n", file=sys.stderr, flush=True)
    app.state.core = core
    from . import dbapi, devapi, dirapi, fwapi, healthapi, hubapi, jobsapi, phoneapi, smartapi, storapi, vmbackupapi, vulnapi
    fwapi.register(app, core, S)
    hubapi.register(app, core, S)
    def dev_ws_guard(sock):
        """The Developers page's terminal WebSocket: only a signed-in console, from a page of this same site, and not over a Tailscale/VPN address that has no pass."""
        if tailnet_refusal(sock.client.host if sock.client else "", sock.cookies.get("vmos_dev"), sock.url.path):
            return None
        tok = sock.cookies.get(CK)
        if not valid_token(tok) or pv_console(tok):                  # the Public Preview's console never gets the Developers page, even if a check further in were missed
            return None
        origin = sock.headers.get("origin")
        if origin and urlparse(origin).netloc != sock.headers.get("host"):
            return None
        return tok
    devapi.register(app, core, S, CK, {"guard": dev_ws_guard, "alive": alive, "touch": valid_token})
    vulnapi.register(app, core, S)
    phoneapi.register(app, core, S)
    dirapi.register(app, core, S)
    dbapi.register(app, core, S, CK)
    storapi.register(app, core, S)
    vmbackupapi.register(app, core, S)
    healthapi.register(app, core, S)
    smartapi.register(app, core, S)
    jobsapi.register(app, core, S)

    return app
