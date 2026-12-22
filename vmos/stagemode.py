"""The Hot Staging Zone: a second copy of VMOS that runs the changes waiting for your approval, so you can use them before they reach the live site.

It is the same program, started with VMOS_STAGING=1, on its own port, with its own vault, its own folders and its own user (deploy/vmos-staging.service). What this module adds:

  * a large, semi-transparent PREVIEW written diagonally across every page it serves, so nobody can mistake it for the live site;
  * a "clone": the live site's people, roles, settings and machine list are copied in (never the machines' contents: every machine gets an empty disk of the same size),
    so the preview has your real screens to look at;
  * the things that would reach outside it are switched off (the machine network, the phone app, the firewall and VPN changes), see config.py and core.py.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

MARK_ID = "vmos-preview-mark"
MARK_CSS = (
    "#vmos-preview-mark{position:fixed;inset:0;z-index:2147483646;pointer-events:none;user-select:none;"
    "background-image:url(\"data:image/svg+xml;utf8,"
    "<svg xmlns='http://www.w3.org/2000/svg' width='440' height='300' viewBox='0 0 440 300'>"
    "<g font-family='Arial,Helvetica,sans-serif' font-weight='800' font-size='46' text-anchor='middle' letter-spacing='4' fill='rgb(244,63,94)' fill-opacity='0.2' stroke='rgb(244,63,94)' stroke-opacity='0.14' stroke-width='1'>"
    "<text x='110' y='95' transform='rotate(-28 110 95)'>PREVIEW</text>"
    "<text x='330' y='245' transform='rotate(-28 330 245)'>PREVIEW</text></g></svg>\");background-repeat:repeat}"
    "#vmos-preview-badge{position:fixed;right:12px;bottom:10px;z-index:2147483646;pointer-events:none;padding:5px 10px;border-radius:999px;font:700 12px/1.2 Arial,Helvetica,sans-serif;"
    "letter-spacing:.06em;text-transform:uppercase;background:rgba(225,29,72,.92);color:#fff;box-shadow:0 2px 8px rgba(0,0,0,.35)}"
)
MARK_HTML = (f'<style id="vmos-preview-css">{MARK_CSS}</style><div id="{MARK_ID}" aria-hidden="true"></div>'
             '<div id="vmos-preview-badge" aria-hidden="true">Hot Staging Zone · Preview</div><script src="/static/js/preview-mark.js"></script>')
_BODY_END = re.compile(rb"</body\s*>", re.I)


def inject(html: bytes) -> bytes:
    """The page with the PREVIEW layer added just before </body> (once)."""
    if MARK_ID.encode() in html:
        return html
    mark = MARK_HTML.encode("utf-8")
    hits = list(_BODY_END.finditer(html))
    if not hits:
        return html + mark
    i = hits[-1].start()
    return html[:i] + mark + html[i:]


class PreviewMark:
    """ASGI middleware: every HTML page that goes out gets the PREVIEW layer. Other responses (data, files, the machine screen's WebSocket) pass through untouched."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        held, chunks, through = [None], [], [False]

        async def out(msg):
            if msg["type"] == "http.response.start":
                ct = next((v for k, v in msg.get("headers", []) if k.lower() == b"content-type"), b"")
                if b"text/html" in ct and msg.get("status") == 200 and scope.get("method") != "HEAD":
                    held[0] = msg
                    return
                through[0] = True
                return await send(msg)
            if through[0] or held[0] is None:
                return await send(msg)
            if msg["type"] != "http.response.body":                         # something unusual (a file handed to the server to send): let it go as it is
                start, held[0] = held[0], None
                await send(start)
                return await send(msg)
            chunks.append(msg.get("body", b""))
            if msg.get("more_body"):
                return
            body = inject(b"".join(chunks))
            start, held[0] = held[0], None
            headers = [(k, v) for k, v in start.get("headers", []) if k.lower() != b"content-length"] + [(b"content-length", str(len(body)).encode())]
            await send({**start, "headers": headers})
            await send({"type": "http.response.body", "body": body})

        await self.app(scope, receive, out)


def build_info(app_dir: Path | None = None) -> dict | None:
    """Which version of the program is this (VERSION.json, written by the installer next to the program), or None when it was not installed by the installer."""
    d = Path(app_dir) if app_dir else Path(__file__).resolve().parent.parent
    try:
        raw = json.loads((d / "VERSION.json").read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict) or not re.match(r"^[0-9a-f]{40}\Z", str(raw.get("commit", ""))):
        return None
    return {"commit": raw["commit"], "short": raw["commit"][:7], "subject": str(raw.get("subject", ""))[:200], "at": raw.get("at"), "branch": str(raw.get("branch", ""))[:40], "pending": bool(raw.get("pending"))}


# ---- the clone ------------------------------------------------------------------------------------------------------------------------------------
MARKER = ".cloned"


def after_open(core) -> bool:
    """Called when the preview's vault has just been opened. If the root helper has just copied the live site's index in (it leaves a marker), make it safe and usable here:
    machines the live site keeps private to a person are left out, every other machine gets an empty disk of the same size, search and file work are dropped (they describe
    contents that are not here), and secrets that belong to the live site only (the GitHub key) are removed. Returns True when it did the work."""
    c = core
    marker = Path(c.cfg.vault_dir) / MARKER
    if not marker.exists():
        return False
    from .core import VMOSError
    idx = c.index
    private = {r["vm_id"] for r in idx.q("SELECT DISTINCT vm_id FROM keywraps")}
    for vid in private:
        try:
            c._purge_vm(vid)
        except Exception:
            idx.delete_vm(vid)
    for r in idx.q("SELECT k FROM kv WHERE k LIKE 'dev:%' OR k LIKE 'guestpw:%' OR k LIKE 'stor:%'"):      # stor: the live site's pools and volumes are real drives; the preview has made-up ones
        idx.kv_del(r["k"])
    idx.x("DELETE FROM keywraps")
    idx.x("DELETE FROM files")
    idx.x("DELETE FROM fts")
    idx.x("DELETE FROM overlay")
    idx.x("DELETE FROM favorites WHERE kind='file'")
    made = skipped = 0
    for vm in idx.vms():
        vid = vm["id"]
        try:
            size = max(1 << 20, int(vm["size"] or (1 << 30)))
            if (c._vmdir(vid) / "disk0").exists():
                import shutil
                shutil.rmtree(c._vmdir(vid), ignore_errors=True)
            c._new_store(vid, size)
            c._forget_key(vid)
            idx.x("UPDATE vms SET has_cdrom=0, state='dormant' WHERE id=?", vid)
            for k in (f"install:{vid}", f"unattend:{vid}", f"autoeject:{vid}", f"drivers:{vid}", f"display:{vid}", f"disk:{vid}", f"offline:{vid}"):
                idx.kv_del(k)
            if idx.kv_get(f"uefi:{vid}"):
                idx.kv_del(f"uefi:{vid}")
                try:
                    c._make_nvram(vid)
                    c._forget_key(vid)
                except Exception:
                    pass
            made += 1
        except (OSError, VMOSError, ValueError):
            skipped += 1
            try:
                c._purge_vm(vid)
            except Exception:
                idx.delete_vm(vid)
    idx.kv_set("staging:cloned_at", str(int(time.time())))
    idx.save()
    try:
        marker.unlink()
    except OSError:
        pass
    c.audit.log("staging.cloned", machines=made, left_out=len(private) + skipped)
    return True
