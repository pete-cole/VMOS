"""Web API of the phone app (the APP page). The page and everything that changes something is for a signed-in administrator, and changes also need the
administrator's password. The few doors the phone itself uses (/app/i/... and /app/api/...) are open: each proves itself (a one-time QR code, or a signature
only the paired phone can make), and they are the only paths a phone can reach over Tailscale without a pass."""
from __future__ import annotations

import html
import json
import time

from fastapi import Body, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from . import visitor
from .phoneapp.service import PhoneError

PLAY = "https://play.google.com/store/apps/details?id=com.tailscale.ipn"


class Pw(BaseModel):
    admin_password: str = ""


class OnIn(Pw):
    on: bool


class AuthIn(Pw):
    require_auth: bool


class ScreenIn(Pw):
    block: bool


class PublicIn(Pw):
    host: str = Field("", max_length=253)                          # the public name phones can use from anywhere (for example yado.one); empty clears it


class KeyIn(Pw):
    key: str = Field(min_length=1, max_length=300)


class InviteIn(Pw):
    label: str = Field("", max_length=60)
    host: str = Field("", max_length=253)
    app: str = Field("tailscale", max_length=12)                   # "tailscale" (the VMOS app) or "vpn" (the Yado One VPN app)


class BindIn(Pw):
    ip: str = Field(min_length=7, max_length=15)


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>VMOS for Android</title>
<style>
body{{margin:0;font:16px/1.5 system-ui,sans-serif;background:#0f1216;color:#e8ecf1}}
main{{max-width:34rem;margin:0 auto;padding:24px 18px 48px}}
h1{{font-size:1.4rem;margin:.2rem 0 1rem}} p,li{{color:#c4ccd6}} li{{margin:.5rem 0}}
.btn{{display:block;text-align:center;background:#f2c230;color:#161200;font-weight:700;text-decoration:none;padding:16px;border-radius:12px;margin:1.2rem 0}}
.box{{background:#171c23;border:1px solid #2a323d;border-radius:12px;padding:12px 16px;margin:1rem 0}} a{{color:#8ec5ff}} small{{color:#8e99a8}}
</style></head><body><main>{body}</main></body></html>"""


def page(body: str, status=200) -> HTMLResponse:
    return HTMLResponse(PAGE.format(body=body), status, headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex"})


def register(app, core, S):
    @app.exception_handler(PhoneError)
    async def _phone_err(_, e):
        return JSONResponse({"error": str(e), "code": e.code}, e.status)

    def svc():
        if core.cfg.staging:
            raise PhoneError("The phone app is not part of the Hot Staging Zone: it never talks to Tailscale. Open this page on the live site.", 400, "staging")
        if not core.phone:
            raise PhoneError("VMOS is locked. Unlock it at the computer first.", 423, "locked")
        return core.phone

    def ip_of(request: Request) -> str:
        """The address a phone door counts a visitor by. Through the Cloudflare tunnel every visitor reaches Yado One from the same local address (cloudflared on this server), so one person
        trying QR codes would use up everyone's allowance: for a request that arrives from this server itself, the public address Cloudflare saw is used instead. Only a public address is
        taken, never a Tailscale or VPN one, so it can change how often someone may try but never who a phone is."""
        return visitor.client_ip(request)

    # ---- the administrator's page ------------------------------------------------------------------------------------------------
    @app.get("/api/app", dependencies=S)
    def app_overview():
        return svc().overview()

    @app.post("/api/app/enable", dependencies=S)
    def app_enable(b: OnIn):
        return svc().set_enabled(b.on, b.admin_password)

    @app.post("/api/app/security", dependencies=S)
    def app_security(b: AuthIn):
        return svc().set_require_auth(b.require_auth, b.admin_password)

    @app.post("/api/app/screenshots", dependencies=S)
    def app_screenshots(b: ScreenIn):
        return svc().set_block_screenshots(b.block, b.admin_password)

    @app.post("/api/app/public", dependencies=S)
    def app_public(b: PublicIn):
        return svc().set_public_host(b.host, b.admin_password)

    @app.post("/api/app/tailscale/login", dependencies=S)
    def app_ts_login(b: Pw):
        return svc().ts_login(b.admin_password)

    @app.post("/api/app/tailscale/key", dependencies=S)
    def app_ts_key(b: KeyIn):
        return svc().ts_login_key(b.key, b.admin_password)

    @app.post("/api/app/tailscale/logout", dependencies=S)
    def app_ts_logout(b: Pw):
        return svc().ts_logout(b.admin_password)

    @app.post("/api/app/invite", dependencies=S)
    def app_invite(b: InviteIn):
        return svc().new_invite(b.label, b.host, b.admin_password, b.app)

    @app.post("/api/app/invite/{iid}/cancel", dependencies=S)
    def app_invite_cancel(iid: str, b: Pw):
        return svc().revoke_invite(iid, b.admin_password)

    @app.post("/api/app/device/{did}/bind", dependencies=S)
    def app_bind(did: str, b: BindIn):
        return svc().bind(did, b.ip, b.admin_password)

    @app.post("/api/app/device/{did}/approvals/arm", dependencies=S)
    def app_appr_arm(did: str, b: Pw):
        return svc().approvals_arm(did, b.admin_password)

    @app.post("/api/app/device/{did}/update-notice", dependencies=S)
    def app_update_notice(did: str):
        return svc().update_notice(did)

    @app.post("/api/app/device/{did}/approvals/off", dependencies=S)
    def app_appr_off(did: str):
        return svc().approvals_off(did)

    @app.post("/api/app/device/{did}/remove", dependencies=S)
    def app_remove(did: str, b: Pw):
        return svc().remove(did, b.admin_password)

    # ---- the QR code lands here, on the phone's browser --------------------------------------------------------------------------
    @app.get("/app/i/{token}")
    def app_landing(token: str, request: Request):
        try:
            p = svc()
            p._limit(ip_of(request), 30)
            info = p.landing(token)
        except PhoneError as e:
            hint = "<p>Make a new QR code on the APP page of VMOS and scan that one.</p>" if e.status in (404, 410) else ""
            return page(f"<h1>VMOS for Android</h1><div class=box><p>{html.escape(str(e))}</p></div>{hint}", e.status)
        mins = max(1, int((info["expires"] - time.time()) // 60))
        if info.get("app") == "vpn":
            pair_step = ("<li>Open the <b>Yado One VPN</b> app on any connection, home or away: it pairs this phone with the server through the public address and makes the phone's own tunnel key. If it asks you to set a fingerprint or screen lock first, do that in Android Settings.</li>"
                         if info.get("public") else
                         "<li>Stay on your home Wi-Fi for this first step. Open the <b>Yado One VPN</b> app: it pairs this phone with the server and makes the phone's own tunnel key. If it asks you to set a fingerprint or screen lock first, do that in Android Settings.</li>")
            body = (f"<h1>Yado One VPN for Android</h1><p>This app was made for <b>{html.escape(info['label'])}</b>, and only for it. It stops working if you remove the phone in VMOS.</p>"
                    f"<a class=btn href='/app/i/{html.escape(token)}/VMOS.apk' download='VMOS-VPN.apk'>Download the Yado One VPN app</a>"
                    "<ol><li>Open the downloaded file. If Android asks, allow your browser to install apps. This is needed once, because the app does not come from the Play Store.</li>"
                    "<li>If Play Protect asks, choose <b>More details</b>, then <b>Install anyway</b>. VMOS signs this app itself, so Google has not seen it.</li>"
                    f"{pair_step}"
                    "<li>Tap <b>Connect</b>. Android asks once to allow a VPN connection: allow it. After that the app reaches VMOS from anywhere, through your cloud hub, with nothing opened in your router and no Tailscale.</li></ol>"
                    "<div class=box><small>This VPN carries only this app's traffic to VMOS. Android allows one VPN at a time, so while the Yado One VPN app is connected the Tailscale VPN on the same phone is off, and the other way round.</small></div>"
                    f"<div class=box><small>This QR code stops working in about {mins} minutes, or as soon as one phone has used it.</small></div>")
            return page(body)
        body = (f"<h1>VMOS for Android</h1><p>This app was made for <b>{html.escape(info['label'])}</b>, and only for it. It stops working if you remove the phone in VMOS.</p>"
                f"<a class=btn href='/app/i/{html.escape(token)}/VMOS.apk' download='VMOS.apk'>Download the VMOS app</a>"
                "<ol><li>Open the downloaded file. If Android asks, allow your browser to install apps. This is needed once, because the app does not come from the Play Store.</li>"
                "<li>If Play Protect asks, choose <b>More details</b>, then <b>Install anyway</b>. VMOS signs this app itself, so Google has not seen it.</li>"
                f"<li>Keep <b>Tailscale</b> switched on (from the <a href='{PLAY}'>Play Store</a>, signed in with the same Tailscale account as the VMOS server). Tailscale offers Google and Apple sign-in on its own page.</li>"
                "<li>Open the <b>VMOS</b> app. It pairs this phone with the server by itself. If it asks you to set a fingerprint or screen lock first, do that in Android Settings: VMOS locks its key behind it.</li></ol>"
                f"<div class=box><small>This QR code stops working in about {mins} minutes, or as soon as one phone has used it.</small></div>")
        return page(body)

    @app.get("/app/i/{token}/VMOS.apk")
    def app_download(token: str, request: Request):
        try:
            p = svc()
            p._limit(ip_of(request), 12)
            data = p.build_apk(token)
        except PhoneError as e:
            return page(f"<h1>VMOS for Android</h1><div class=box><p>{html.escape(str(e))}</p></div>", e.status)
        return Response(data, media_type="application/vnd.android.package-archive", headers={"Content-Disposition": 'attachment; filename="VMOS.apk"', "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

    @app.post("/app/api/update")
    def app_update(request: Request, body: dict = Body(...)):
        return svc().update_info(small(body), ip_of(request), request.cookies.get("vmos_dev"))

    @app.get("/app/api/update/apk/{code}")
    def app_update_apk(code: int, request: Request):
        data = svc().update_apk(code, ip_of(request), request.cookies.get("vmos_dev"))
        return Response(data, media_type="application/vnd.android.package-archive", headers={"Content-Disposition": 'attachment; filename="VMOS-update.apk"', "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

    # ---- what the app itself says ------------------------------------------------------------------------------------------------
    def small(body):
        if not isinstance(body, dict) or len(json.dumps(body)) > 8192:
            raise PhoneError("That request is not valid.", 400, "bad-request")
        return body

    @app.post("/app/api/enroll")
    def app_enroll(request: Request, body: dict = Body(...)):
        return svc().enroll(small(body), ip_of(request))

    @app.post("/app/api/approvals/enable")
    def app_appr_enable(request: Request, body: dict = Body(...)):
        return svc().approvals_enable(small(body), ip_of(request), request.cookies.get("vmos_dev"))

    @app.post("/app/api/approvals/state")
    def app_appr_state(request: Request, body: dict = Body(default=None)):
        return svc().approvals_state(ip_of(request), request.cookies.get("vmos_dev"), small(body) if isinstance(body, dict) else None)

    @app.post("/app/api/approvals/disable")
    def app_appr_disable(request: Request):
        return svc().approvals_disable(ip_of(request), request.cookies.get("vmos_dev"))

    @app.post("/app/api/challenge")
    def app_challenge(request: Request, body: dict = Body(...)):
        return svc().challenge(small(body), ip_of(request))

    @app.post("/app/api/session")
    def app_session(request: Request, body: dict = Body(...)):
        return svc().session(small(body), ip_of(request))
