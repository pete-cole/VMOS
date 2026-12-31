"""Web API of the health check for computers outside VMOS (the Seclusion tab of Firewall).

For a signed-in administrator: the list, enrolling (a one-time code and the commands for the computer), Begin Remediation, letting a computer back in, cutting one off, removing one, and the
settings. Changes need the administrator's password. EXCEPT that a computer is cut off automatically, at any hour: that does not wait for anyone (see health.py).

The few doors the computers themselves use (/agent/...) are open: each proves itself, with a one-time code (the program and the first request) or with the key the computer was given when it enrolled.
They are open to anybody who can reach this server, the public address included, so: a check-in's key is looked at before a byte of what was sent is read, what is sent is read in pieces and
never past its limit, and the address a request seems to come from is told apart from one that was only reported by whatever passed the request on (visitor.arrival, Health._moved):
what comes in through the public address can neither enrol a computer nor move one's record.
A request that was passed on is NOT refused here (SmartSecurity's own doors do refuse it). A computer whose check-ins are turned away cannot say that it has been fixed: one that is cut off
would stay cut off, and one with a warning would run out of its days. So nothing a check-in program sends is turned away that was answered before; only what its address is taken for has changed."""
from __future__ import annotations

import os

from fastapi import Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import agent as AG
from .crypto import PolicyError
from .dirmodel import DirError
from .health import HealthError, MAX_BODY, KINDS
from .visitor import arrival

MAX_ENROL = 4096                        # the first message of a computer: a code and its name


class Pw(BaseModel):
    admin_password: str = ""


class EnrolIn(Pw):
    name: str = Field(min_length=1, max_length=40)
    ip: str = Field(min_length=7, max_length=15)
    kind: str = Field(pattern="^(windows|linux|mac)$")
    host: str = Field("", max_length=253)


class RemediateIn(Pw):
    restart: bool = False


class ReleaseIn(Pw):
    hours: int = Field(24, ge=1, le=168)


class SecludeIn(Pw):
    why: str = Field("", max_length=160)


class SettingsIn(Pw):
    auto: bool | None = None
    grace_days: int | None = None
    silent_days: int | None = None
    require_av: bool | None = None
    require_fw: bool | None = None
    av_max_age_days: int | None = None
    auto_fix: bool | None = None


def server_info(core, request: Request | None = None) -> dict:
    """How a computer reaches this server: its address on the local network, the web port, and the certificate's pins."""
    from .fw.outside import host_lan_ip
    cert = os.environ.get("VMOS_TLS_CERT", "")
    pins = AG.pins(cert) if cert else {}
    host = host_lan_ip(core.cfg.egress_if) or ""
    if not host and request is not None:
        host = (request.url.hostname or "")
    return {"host": host, "port": core.cfg.port, "tls": bool(pins), "scheme": "https" if pins else "http", "pins": pins}


def register(app, core, S):
    def hl():
        if not core.health:
            raise PolicyError("The health check is not available here (the vault is locked, or this is the preview).")
        return core.health

    @app.exception_handler(HealthError)
    async def _health_err(_, e):
        return JSONResponse({"error": str(e)}, e.status)

    # ---- the administrator's page ----------------------------------------------------------------------------------------------------
    @app.get("/api/health", dependencies=S)
    def health_overview(request: Request):
        d = hl().overview()
        d["server"] = {k: v for k, v in server_info(core, request).items() if k != "pins"}
        d["domain"] = hl().domain_info()
        return d

    @app.post("/api/health/domain/setup", dependencies=S)
    def health_domain_setup(b: Pw, request: Request):
        secret = hl().domain_secret_new(b.admin_password)["secret"]          # (re)generates the secret; shown once, with the deployment script built from it
        info = server_info(core, request)
        url = f"{info['scheme']}://{info['host']}:{info['port']}" if info.get("host") else f"{info['scheme']}://{request.headers.get('host') or ''}"
        pins = info.get("pins") or {}
        pin = pins.get("sha256", "")
        script = AG.gpo_deploy_script(url, pin, secret)
        installers = [AG.domain_deploy(k, url, pins, secret) for k in ("windows", "linux", "mac")]      # one-computer installers for pre-existing machines (skip if installed, repair with force)
        steps = ["In Group Policy Management on your domain, create a new policy (for example \u201cYado One health check\u201d) and link it to the computers to cover.",
                 "Edit it: Computer Configuration \u2192 Policies \u2192 Windows Settings \u2192 Scripts (Startup/Shutdown) \u2192 Startup \u2192 PowerShell Scripts.",
                 "Add the script below (save it as the file name shown and place it where the policy keeps its scripts).",
                 "The computers must be able to reach this server on its local-network address; the script checks the server\u2019s own certificate.",
                 "At their next start-up the program installs itself. A computer that already has it is left alone, and no per-computer code is needed."]
        return {"url": url, "pin": pin, "script": script, "filename": "Yado-One-health-deploy.ps1", "steps": steps, "installers": installers}

    @app.post("/api/health/domain/deploy-gpo", dependencies=S)
    def health_domain_deploy_gpo(b: Pw, request: Request):
        # Automatic path for computers on Yado One's OWN Active Directory: turn on the domain secret and write the deploy GPO
        # (start-up PowerShell script + psscripts.ini + Scripts CSE) straight into SYSVOL, so there is no manual GPMC paste.
        d = getattr(core, "directory", None)
        if d is None or not (d.conf() or {}).get("domain"):
            raise DirError("Yado One is not running its own Active Directory, so it cannot write the policy for you. Use the Group Policy script steps below instead.")
        info = server_info(core, request)
        url = f"{info['scheme']}://{info['host']}:{info['port']}" if info.get("host") else f"{info['scheme']}://{request.headers.get('host') or ''}"
        pins = info.get("pins") or {}
        secret = hl().domain_secret_new(b.admin_password)["secret"]          # (re)generates the secret and embeds it in the script the GPO deploys
        script = AG.gpo_deploy_script(url, pins.get("sha256", ""), secret)
        return d.deploy_health_agent(b.admin_password, script)

    @app.post("/api/health/domain/clear", dependencies=S)
    def health_domain_clear(b: Pw):
        return hl().domain_secret_clear(b.admin_password)

    @app.post("/api/health/enrol", dependencies=S)
    def health_enrol(b: EnrolIn, request: Request):
        info = server_info(core, request)
        host = (b.host or info["host"]).strip()
        if not host:
            raise HealthError("Say which address this server has on your local network, so that the computer knows where to report.")
        url = f"{info['scheme']}://{host}:{info['port']}"
        r = hl().enrol(b.admin_password, b.name, b.ip, b.kind, url)
        r["commands"] = AG.commands(b.kind, url, r["code"], info["pins"])
        r["pinned"] = info["tls"]
        return r

    @app.get("/api/health/{cid}", dependencies=S)
    def health_computer(cid: str):
        return hl().computer(cid)

    @app.post("/api/health/{cid}/remove", dependencies=S)
    def health_remove(cid: str, b: Pw):
        hl().remove(b.admin_password, cid)
        return {"ok": True}

    @app.post("/api/health/{cid}/remediate", dependencies=S)
    def health_remediate(cid: str, b: RemediateIn):
        return hl().remediate(b.admin_password, cid, b.restart)

    @app.post("/api/health/{cid}/release", dependencies=S)
    def health_release(cid: str, b: ReleaseIn):
        return hl().release(b.admin_password, cid, b.hours)

    @app.post("/api/health/{cid}/seclude", dependencies=S)
    def health_seclude(cid: str, b: SecludeIn):
        return hl().seclude(b.admin_password, cid, b.why)

    @app.post("/api/health/settings", dependencies=S)
    def health_settings(b: SettingsIn):
        raw = {k: v for k, v in b.model_dump().items() if k != "admin_password" and v is not None}
        return hl().set_policy(b.admin_password, raw)

    # ---- the computers themselves ----------------------------------------------------------------------------------------------------
    def ip_of(request: Request) -> str:
        return (request.client.host if request.client else "") or ""

    def not_public(request: Request) -> str:
        """Enrolling is done from the administrator's own network. Through the public address it could never work (the address shown there is one on the Internet, never the one the code was
        made for), so it is turned away at once: before the limiter keeps a line for each address that tries, before the log is written to, before anything is read. Returns how the
        request did arrive."""
        how = arrival(request)
        if how == "public":
            raise HealthError("A computer is enrolled from your own network, straight to this server, not through the server's public address.", 403)
        return how

    @app.get("/agent/script/{kind}/{code}")
    def agent_script(kind: str, code: str, request: Request):
        not_public(request)
        if kind not in KINDS:
            raise HealthError("That code is not valid, was already used, or has expired. Ask the administrator for a new one.", 403)
        info = hl().code_info(code, kind, ip_of(request))
        pins = AG.pins(os.environ.get("VMOS_TLS_CERT", "")) if os.environ.get("VMOS_TLS_CERT") else {}
        text = AG.render(kind, info["url"], code.strip().upper(), pins)
        return PlainTextResponse(text, headers={"Cache-Control": "no-store", "Content-Disposition": f'inline; filename="{AG.FILES[kind][1]}"', "X-Content-Type-Options": "nosniff"})

    async def body_of(request: Request, most: int = MAX_BODY) -> dict:
        """What was sent to an open door, read in pieces and never past the limit: something with no stated length (or a false one) must not be able to fill the memory."""
        try:
            stated = int(request.headers.get("content-length") or 0)
        except ValueError:
            raise HealthError("That is not a report.") from None
        if stated > most:
            raise HealthError("That report is too large.", 413)
        parts, size = [], 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > most:
                raise HealthError("That report is too large.", 413)
            parts.append(chunk)
        try:
            import json
            d = json.loads(b"".join(parts) or b"{}")
        except (ValueError, RecursionError):
            raise HealthError("That is not a report.") from None
        if not isinstance(d, dict):
            raise HealthError("That is not a report.")
        return d

    @app.post("/agent/enrol")
    async def agent_enrol(request: Request):
        how = not_public(request)
        b = await body_of(request, MAX_ENROL)
        return hl().agent_enrol(str(b.get("code") or ""), ip_of(request), str(b.get("host") or ""), b.get("v") if isinstance(b.get("v"), int) else 1, how)

    @app.post("/agent/domain")
    async def agent_domain(request: Request):
        how = not_public(request)
        b = await body_of(request, MAX_ENROL)
        info = server_info(core, request)                           # the computer reaches this server on its LAN address, where the pinned certificate matches (not a public name)
        url = f"{info['scheme']}://{info['host']}:{info['port']}" if info.get("host") else f"{info['scheme']}://{request.headers.get('host') or ''}"
        return hl().domain_code(str(b.get("domain") or ""), ip_of(request), str(b.get("host") or ""), str(b.get("kind") or ""), url, how)

    @app.post("/agent/checkin")
    async def agent_checkin(request: Request):
        tok = request.headers.get("authorization") or ""
        if not tok.lower().startswith("bearer "):
            raise HealthError("This computer is not recognised. Ask the administrator for a new one-time code.", 401)
        import anyio
        key = tok[7:].strip()
        await anyio.to_thread.run_sync(hl().known, key)                         # whose key it is: before one byte of what was sent is read
        b = await body_of(request)
        # hl() again, not the one from before: what was sent can take as long as its sender likes, and the vault may have been locked and opened since. A health check from before that
        # knows nothing of what was decided after, and would save its own state over it.
        return await anyio.to_thread.run_sync(hl().checkin, key, ip_of(request), b, arrival(request))
