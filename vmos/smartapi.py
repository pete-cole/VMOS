"""Web API of SmartSecurity (vmos/smartsec/).

For a signed-in administrator: the page (/api/smart), the pop-up (/api/smart/alert), settings, the Horizon Brief, the sensor's install commands, quarantine release, "this is normal for us", Quiet Swap and a
safe drill. Changes need the administrator's password. Quarantine itself never waits for anyone (see smartsec/service.py).

The three doors the machines use (/smart/sensor/..., /smart/enrol, /smart/report) are open: each proves itself, with a one-time code or with the key the machine was given when it enrolled, and a
report is only believed from the machine's own address. They answer machines that reach this server directly, on their own network. A request that was passed on by something else (a
tunnel, a proxy) is refused, because what it says about where it came from is only what the sender wrote. And nothing a stranger sends is read before the stranger has proved who it is:
the key is checked first, the body is read after."""
from __future__ import annotations

import os

from fastapi import Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import agent as AG
from .crypto import PolicyError
from .healthapi import server_info
from .smartsec import sensor as SN
from .smartsec.service import SmartError
from .visitor import PASSED_ON

MAX_BODY = 1 << 20                     # a report: a few hundred kilobytes at the most
MAX_ENROL = 4096                       # the enrolment message: one code


class Pw(BaseModel):
    admin_password: str = ""


class SettingsIn(Pw):
    features: dict | None = None
    sensitivity: str | None = None
    learn_hours: int | None = None
    maintenance_hours: float | None = None
    notify_email: str | None = None
    notify_suspicious: bool | None = None
    user_email_domain: str | None = None
    ai_ok: list[str] | None = None
    exclude: list[str] | None = None


class KeyIn(Pw):
    key: str = Field("", max_length=80)


class CodeIn(Pw):
    kind: str = Field(pattern="^(windows|linux)$")
    host: str = Field("", max_length=253)


class LearnIn(Pw):
    learn: bool = False
    scope: str = Field("machine", pattern="^(machine|all)$")


class UnteachIn(Pw):
    sig: str = Field(pattern="^[0-9a-f]{12}$")
    vid: str = Field("", max_length=64)


def register(app, core, S):
    def sm():
        if not core.smart:
            raise PolicyError("SmartSecurity is not available here (the vault is locked).")
        return core.smart

    @app.exception_handler(SmartError)
    async def _smart_err(_, e):
        return JSONResponse({"error": str(e)}, e.status)

    # ---- the administrator's page ------------------------------------------------------------------------------------------------------------------------
    @app.get("/api/smart", dependencies=S)
    def smart_overview():
        return sm().overview()

    @app.get("/api/smart/alert", dependencies=S)
    def smart_alert():
        return sm().alert() if core.smart else {"flags": [], "newest": 0, "total": 0}

    @app.post("/api/smart/flag/{fid}/ack", dependencies=S)
    def smart_ack(fid: str):
        return sm().ack(fid)

    @app.post("/api/smart/settings", dependencies=S)
    def smart_settings(b: SettingsIn):
        raw = {k: v for k, v in b.model_dump().items() if k != "admin_password" and v is not None}
        return sm().set_cfg(b.admin_password, raw)

    @app.post("/api/smart/key", dependencies=S)
    def smart_key(b: KeyIn):
        return sm().set_key(b.admin_password, b.key)

    @app.post("/api/smart/refresh", dependencies=S)
    def smart_refresh():
        return sm().refresh_intel(force=True)

    @app.post("/api/smart/door", dependencies=S)
    def smart_door(b: Pw):
        return sm().open_door(b.admin_password)

    @app.post("/api/smart/machine/{vid}/code", dependencies=S)
    def smart_code(vid: str, b: CodeIn, request: Request):
        info = server_info(core, request)
        host = (b.host or info["host"]).strip()
        if not host:
            raise SmartError("Say which address this server has on your local network, so that the machine knows where to report.")
        url = f"{info['scheme']}://{host}:{info['port']}"
        r = sm().new_code(b.admin_password, vid, url)
        r["commands"] = SN.commands(b.kind, url, r["code"], info["pins"])
        r["pinned"] = info["tls"]
        return r

    @app.get("/api/smart/machine/{vid}/picture", dependencies=S)
    def smart_picture(vid: str):
        return sm().picture(vid)

    @app.post("/api/smart/untaught", dependencies=S)
    def smart_untaught(b: UnteachIn):
        return sm().untaught(b.admin_password, b.sig, b.vid)

    @app.post("/api/smart/machine/{vid}/release", dependencies=S)
    def smart_release(vid: str, b: LearnIn):
        return sm().release(b.admin_password, vid, b.learn, b.scope)

    @app.post("/api/smart/machine/{vid}/drill", dependencies=S)
    def smart_drill(vid: str, b: Pw):
        return sm().drill(b.admin_password, vid)

    @app.post("/api/smart/flag/{fid}/dismiss", dependencies=S)
    def smart_dismiss(fid: str, b: LearnIn):
        return sm().dismiss(b.admin_password, fid, b.learn, b.scope)

    @app.get("/api/smart/flag/{fid}/swap", dependencies=S)
    def smart_swap_plan(fid: str):
        f = sm()._flag_by(fid)
        return sm().swap_plan(f["vid"], f.get("since_clean") or f["at"])

    @app.post("/api/smart/flag/{fid}/swap", dependencies=S)
    def smart_swap(fid: str, b: Pw):
        f = sm()._flag_by(fid)
        return sm().swap(b.admin_password, f["vid"], fid)

    @app.post("/api/smart/flag/{fid}/quarantine", dependencies=S)
    def smart_quarantine(fid: str, b: Pw):
        f = sm()._flag_by(fid)
        core.admin(b.admin_password, "smart.quarantine", vm=f["vid"])
        return sm().quarantine(f["vid"], fid, manual=True)

    # ---- the machines themselves -------------------------------------------------------------------------------------------------------------------------
    def ip_of(request: Request) -> str:
        """Where the request came from. Only believed of a request that reached this server directly: one that was passed on (it carries the marks a tunnel or a proxy adds, and the web
        server would then take the address from what the sender wrote) is refused, so nobody outside can pass as a machine's own address."""
        if any(h in request.headers for h in PASSED_ON):
            raise SmartError("The watcher reports from inside your own network, straight to this server, not through its public address.", 403)
        return request.client.host if request.client else ""

    async def body_of(request: Request, most: int = MAX_BODY) -> dict:
        """The body of an open door, read in pieces and never past the limit: a body with no stated length (or a false one) must not be able to fill the memory."""
        try:
            stated = int(request.headers.get("content-length") or 0)
        except ValueError:
            raise SmartError("That is not a report.") from None
        if stated > most:
            raise SmartError("That report is too large.", 413)
        parts, size = [], 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > most:
                raise SmartError("That report is too large.", 413)
            parts.append(chunk)
        raw = b"".join(parts)
        try:
            import json
            d = json.loads(raw or b"{}")
        except (ValueError, RecursionError):
            raise SmartError("That is not a report.") from None
        if not isinstance(d, dict):
            raise SmartError("That is not a report.")
        return d

    @app.get("/smart/sensor/{kind}/{code}")
    def smart_sensor_script(kind: str, code: str, request: Request):
        if kind not in SN.KINDS:
            raise SmartError("That code is not valid, was already used, or has expired. Ask the administrator for a new one.", 403)
        sm().code_info(code, ip_of(request))                    # (refuses a code that is not valid: the watcher is only handed to whoever holds one)
        pins = AG.pins(os.environ.get("VMOS_TLS_CERT", "")) if os.environ.get("VMOS_TLS_CERT") else {}
        info = server_info(core, request)
        # The watcher pins THIS server's own certificate, which only matches on the server's own address on the
        # local network: a public name in front of it (a Cloudflare tunnel, say) serves a different certificate and
        # the pin would (correctly) refuse it. So the enrolment command always points at the LAN address, whatever
        # address the administrator happened to be browsing; only when the server cannot tell its own LAN address do
        # we fall back to the browsed host.
        host = info.get("host")
        url = f"{info['scheme']}://{host}:{info['port']}" if host else f"{info['scheme']}://{request.headers.get('host') or ''}"
        try:
            text = SN.render(kind, url, code.strip().upper(), pins)
        except ValueError:
            text = SN.render(kind, f"{info['scheme']}://{request.headers.get('host') or info['host']}", code.strip().upper(), pins)
        return PlainTextResponse(text, headers={"Cache-Control": "no-store", "Content-Disposition": f'inline; filename="{SN.FILES[kind][1]}"', "X-Content-Type-Options": "nosniff"})

    @app.post("/smart/enrol")
    async def smart_enrol(request: Request):
        ip = ip_of(request)
        b = await body_of(request, MAX_ENROL)
        return sm().agent_enrol(str(b.get("code") or "")[:64], ip)

    @app.post("/smart/enrol/auto")
    async def smart_enrol_auto(request: Request):
        ip = ip_of(request)                                 # ip_of refuses a request passed on by a tunnel or proxy: only a machine reaching this server directly, over its own connection, gets here
        b = await body_of(request, MAX_ENROL)
        return sm().auto_enrol(ip, str(b.get("os") or "")[:40])

    @app.post("/smart/report")
    async def smart_report(request: Request):
        import anyio
        tok = request.headers.get("authorization") or ""
        if not tok.lower().startswith("bearer ") or len(tok) > 200:
            raise SmartError("This machine is not recognised. Ask the administrator for a new one-time code.", 401)
        vid = await anyio.to_thread.run_sync(sm().admit, tok[7:].strip(), ip_of(request))     # who it is, from where, and not too soon: all before one byte of the report is read
        b = await body_of(request)
        return await anyio.to_thread.run_sync(sm().accept, vid, b)
