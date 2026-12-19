"""What the Public Preview sign-in may do in the admin console (the person is made in previewer.py).

The Preview person is a shared sign-in for visitors. It is let into the administrator's pages, but only to look and to work on its own things:

* **Deny by default.** Only the requests listed here get through. Everything else (creating people or roles, the firewall, the activity log, the Developers page, locking Yado One, other
  people's machines, changing a setting) answers "This Action is Not Allowed".
* **Look, but not change.** Settings pages are read-only. What names other people or other machines is cut out of what it is shown (see `redact`).
* **Its own machines.** A machine it made, or was given, can be started, watched, searched, restored and deleted. Any other machine id is refused.
* **No admin password.** It does not know it. The few actions it may take that ask for the password (core.PREVIEW_ACTIONS) go through without one, and any other action that asks for it is refused
  by core.admin() as well, so a route missed here still cannot do harm.
"""
from __future__ import annotations

import json
import re

from .previewer import NOT_ALLOWED  # noqa: F401  (the one message, also used by the callers)

# read-only: what the pages show (a few of them are cut down by redact() on the way out)
OPEN_GET = (
    "/api/system/info", "/api/status", "/api/window", "/api/overview", "/api/journey", "/api/pending", "/api/images", "/api/catalog", "/api/downloads", "/api/drivers", "/api/multi",
    "/api/performance", "/api/storage", "/api/selftest", "/api/system/check", "/api/roles", "/api/templates", "/api/vms", "/api/search", "/api/favorites", "/api/vuln",
    "/api/vuln/summary", "/api/vuln/job", "/api/fw", "/api/fw/stats", "/api/fw/filter", "/api/fw/hub", "/api/fw/threat", "/api/fw/vpn", "/api/fw/wizard", "/api/directory", "/api/app",
)
# the few things that are done with no machine in them
OPEN_POST = ("/api/logout", "/api/portal/active", "/api/portal/logout", "/api/preview/comments", "/api/vms", "/api/fw/wizard/plan", "/api/fw/test")

V = r"^/api/vms/(?P<v>[^/]+)"
# (method, pattern): the machine id in the path has to be one of its own
OWN = (
    ("PATCH", V + r"$"),
    ("POST", V + r"/(open|delete|install-done|reindex|assign|snapshots|snapshots/override|rollback/clear)$"),
    ("POST", V + r"/snapshots/[^/]+/(restore|rollback)$"),
    ("GET", V + r"/(thumb|fs|fs/list|fs/download|snapshots|rollback|assign)$"),
    ("PUT", V + r"/fs/upload/[^/]+$"), ("DELETE", V + r"/fs/upload/[^/]+$"), ("POST", V + r"/fs/upload/[^/]+/finish$"),
)
# (method, path): the machine is named in the query (`?vm=`), and has to be its own. Without one these would act on whichever machine is in front, which may be somebody else's.
OWN_QUERY = (("GET", "/api/console"), ("GET", "/api/preview"), ("POST", "/api/workspace/suspend"), ("POST", "/api/workspace/shutdown"), ("POST", "/api/workspace/poweroff"))
# the phone app: the QR codes and phones it made itself (see phoneapp/service.py: owner)
PHONE = (("POST", r"^/api/app/invite$"), ("POST", r"^/api/app/invite/[^/]+/cancel$"), ("POST", r"^/api/app/device/[^/]+/(remove|bind)$"))

# the answers that are cut down on their way out (see redact)
REDACTED = frozenset({"/api/vms", "/api/overview", "/api/pending", "/api/search", "/api/journey", "/api/vuln", "/api/vuln/summary", "/api/fw", "/api/fw/vpn", "/api/app", "/api/multi", "/api/storage"})

_OWN = [(m, re.compile(p)) for m, p in OWN]
_PHONE = [(m, re.compile(p)) for m, p in PHONE]


def decide(method: str, path: str, query, pv) -> bool:
    """May the Preview sign-in make this request? `pv` is the Previewer (for which machines are its own)."""
    method = method.upper()
    p = path.rstrip("/") or "/"
    if p.startswith("/api/portal/"):
        return True                                                       # the portal is the person's own: its machines, comments and screen (the routes check who they belong to)
    if method in ("GET", "HEAD") and p in OPEN_GET:
        return True
    if method == "POST" and p in OPEN_POST:
        return True
    for m, rx in _OWN:
        if m == method and (g := rx.match(p)):
            return pv.owns(g.group("v"))
    for m, q in OWN_QUERY:
        if m == method and p == q:
            return pv.owns(query.get("vm") or "")
    for m, rx in _PHONE:
        if m == method and rx.match(p):
            return True                                                   # whose phone it is, is checked where the phone is looked up
    return False


# ---- what it is shown: other machines and other people are left out -----------------------------------------------------------------------------------------------
def _vids(pv):
    return pv.own_ids()


def redact(path: str, data, pv):
    """The JSON an allowed read answers with, with everything that is not the Preview person's own taken out. Anything it does not know how to cut is left as it is only for the settings."""
    own = _vids(pv)
    p = path.rstrip("/")
    if not isinstance(data, dict):
        return data
    if p == "/api/vms":
        data = {**data, "vms": [v for v in data.get("vms", []) if v.get("id") in own], "awake": [i for i in data.get("awake", []) if i in own], "last": None}
        if data.get("active") not in own:
            data["active"] = None
    elif p == "/api/overview":
        data = {**data, "machines": len(own), "awake": [i for i in data.get("awake", []) if i in own], "last_backup": None, "pending_edits": 0, "library": 0}
        if data.get("active") not in own:
            data["active"] = None
    elif p == "/api/pending":
        data = {"items": []}
    elif p == "/api/search":
        data = {"hits": [h for h in data.get("hits", []) if (h.get("vm") or h.get("vid") or h.get("vm_id")) in own]}
    elif p == "/api/journey":
        data = {"machine": bool(own), "started": False, "checked": False, "restore_point": False, "backup": False}
    elif p in ("/api/vuln", "/api/vuln/summary"):
        data = _vuln(data, own)
    elif p == "/api/fw":
        data = {**data, "people": []}
    elif p == "/api/fw/vpn":
        data = {**data, "people": [], "devices": [], "sites": []}
    elif p == "/api/app":
        data = _app(data, pv)
    elif p == "/api/multi":
        data = {**data, "machines": [m for m in data.get("machines", []) if (m.get("id") or m.get("vid")) in own]}
    elif p == "/api/storage":
        data = {**data, "uses": [u for u in data.get("uses", []) if u.get("key") != "backups"]}
    return data


def _vuln(d, own):
    d = dict(d)
    s = d.get("summary") if "summary" in d else d
    if isinstance(s, dict):
        s = {**s, "machines": len(own), "uncovered": 0, "alert": {"machines": [], "total": 0, "newest": 0, "fixable": 0, "patchable": []}}
        if "summary" in d:
            d["summary"] = s
        else:
            d = s
    if isinstance(d.get("machines"), list):
        d["machines"] = [m for m in d["machines"] if (m.get("vid") or m.get("id")) in own]
    for k in ("cves", "notes", "kb", "history"):
        if isinstance(d.get(k), list):
            d[k] = [x for x in d[k] if not isinstance(x, dict) or (x.get("vid") or x.get("vm")) in own or not (x.get("vid") or x.get("vm"))]
    return d


def _app(d, pv):
    """Its own QR codes and phones only; the administrator's phones, the Tailscale account and the VPN's phones are not shown."""
    d = dict(d)
    mine = "preview"
    for k in ("devices", "invites"):
        if isinstance(d.get(k), list):
            d[k] = [x for x in d[k] if x.get("owner") == mine]
    d["enrolling"] = []
    ts = dict(d.get("tailscale") or {})
    for k in ("account", "tailnet", "me", "auth_url", "operator_cmd", "install_cmd", "installer_cmd"):
        if k in ts:
            ts[k] = None if k == "me" else ""
    d["tailscale"] = ts
    vpn = dict(d.get("vpn") or {})
    if "phones" in vpn:
        vpn["phones"] = [x for x in vpn["phones"] if x.get("owner") == mine]
    d["vpn"] = vpn
    return d


def redact_body(path: str, body: bytes, pv) -> bytes:
    try:
        data = json.loads(body)
    except ValueError:
        return body
    return json.dumps(redact(path, data, pv), separators=(",", ":")).encode()
