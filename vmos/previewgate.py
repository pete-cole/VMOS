"""What the Public Preview sign-in may do in the admin console (the person is made in previewer.py).

The Preview person is a shared sign-in for visitors. It is let into the administrator's pages, but only to look and to work on its own things:

* **Deny by default.** Only the requests listed here get through. Everything else (creating people or roles, the firewall, the activity log, the Developers page, locking Yado One, other
  people's machines, changing a setting) answers "This Action is Not Allowed".
* **Look, but not change.** Settings pages are read-only. What names other people or other machines is cut out of what it is shown (see `redact`).
* **Its own machines.** The shared machine the administrator gave the Preview, and the one this visitor made (deleted after previewer.MADE_MINUTES). Any other machine id is refused, another
  visitor's included.
* **No phone app.** It cannot open the Phone app page, make a QR code or pair a phone, and a phone one of its visitors paired before this was closed is refused and removed (phoneapp/service.py).
* **No admin password.** It does not know it. The few actions it may take that ask for the password (core.PREVIEW_ACTIONS) go through without one, and any other action that asks for it is refused
  by core.admin() as well, so a route missed here still cannot do harm.
"""
from __future__ import annotations

import hashlib
import json
import re

from .previewer import NOT_ALLOWED  # noqa: F401  (the one message, also used by the callers)

# read-only: what the pages show (a few of them are cut down by redact() on the way out)
OPEN_GET = (
    "/api/system/info", "/api/status", "/api/window", "/api/overview", "/api/journey", "/api/pending", "/api/images", "/api/catalog", "/api/downloads", "/api/drivers", "/api/multi",
    "/api/performance", "/api/storage", "/api/selftest", "/api/system/check", "/api/roles", "/api/templates", "/api/vms", "/api/search", "/api/favorites", "/api/vuln",
    "/api/vuln/summary", "/api/vuln/job", "/api/fw", "/api/fw/vpn", "/api/fw/wizard", "/api/directory",
    # Backups shows (empty) on the Vulnerability Patching page, which a visitor may review; redact() blanks it. SmartSecurity, Storage, VM Backup, VM Care and Jobs are NOT here: on a
    # live server those pages show the administrator's real machines, drives and infrastructure with no preview/demo data to stand in, so they are kept out of the preview (menu hidden in
    # main.js) until a safe demo view exists -- unlike Directory Services and Databases, which do have made-up data.
    "/api/backups",
)
# the few things that are done with no machine in them
OPEN_POST = ("/api/logout", "/api/portal/active", "/api/portal/logout", "/api/preview/comments", "/api/vms", "/api/downloads", "/api/fw/wizard/plan", "/api/fw/test")

V = r"^/api/vms/(?P<v>[^/]+)"
# (method, pattern): the machine id in the path has to be one of its own
OWN = (
    ("PATCH", V + r"$"),
    ("POST", V + r"/(open|delete|reindex|snapshots|snapshots/override|rollback/clear)$"),
    ("POST", V + r"/snapshots/[^/]+/(restore|rollback)$"),
    ("GET", V + r"/(thumb|fs|fs/list|fs/download|snapshots|rollback)$"),
    ("PUT", V + r"/fs/upload/[^/]+$"), ("DELETE", V + r"/fs/upload/[^/]+$"), ("POST", V + r"/fs/upload/[^/]+/finish$"),
)
# the same, but only for a machine this visitor made: on the shared one it would throw the installer disc away for everybody
MADE = (("POST", V + r"/install-done$"),)
# a download: only the visitor's own
DOWNLOAD = (("POST", r"^/api/downloads/(?P<j>[^/]+)/cancel$"), ("DELETE", r"^/api/downloads/(?P<j>[^/]+)$"))
# (method, path): the machine is named in the query (`?vm=`), and has to be its own. Without one these would act on whichever machine is in front, which may be somebody else's.
OWN_QUERY = (("GET", "/api/console"), ("GET", "/api/preview"), ("POST", "/api/workspace/suspend"), ("POST", "/api/workspace/shutdown"), ("POST", "/api/workspace/poweroff"))

# the answers that are cut down on their way out (see redact)
REDACTED = frozenset({"/api/vms", "/api/overview", "/api/pending", "/api/search", "/api/journey", "/api/vuln", "/api/vuln/summary", "/api/fw", "/api/fw/vpn", "/api/fw/wizard", "/api/directory", "/api/multi", "/api/templates", "/api/roles", "/api/images", "/api/storage", "/api/performance", "/api/favorites"})
# the two POSTs it may make whose answers can name addresses: only the addresses are replaced (see scrub_addresses)
REDACTED_POST = frozenset({"/api/fw/wizard/plan", "/api/fw/test"})

_OWN = [(m, re.compile(p)) for m, p in OWN]
_MADE = [(m, re.compile(p)) for m, p in MADE]
_DOWNLOAD = [(m, re.compile(p)) for m, p in DOWNLOAD]
_TPL = [("POST", re.compile(r"^/api/templates/[^/]+/machine$"))]        # a visitor makes a machine from an offered Windows template
_DIR = [("GET", re.compile(r"^/api/directory(/.*)?$"))]                  # a visitor may read every Directory Services tab (the data is the made-up one, see directory._demo)
# Databases: every step of the setup up until the actual create. The data is the made-up one (database.preview under PREVIEW_CTX); the create/build/modify POSTs are NOT here, so they stay denied.
_DB = [("GET", re.compile(r"^/api/db/(gate|summary|status|catalog|certificate|certificate\.crt)$")),
       ("GET", re.compile(r"^/api/db/machines/[^/]+/apps$")),
       ("GET", re.compile(r"^/api/db/databases/[^/]+/instructions$")),
       ("POST", re.compile(r"^/api/db/plan$")),
       ("POST", re.compile(r"^/api/db/machines/[^/]+/scan$"))]


def decide(method: str, path: str, query, pv) -> bool:
    """May the Preview sign-in make this request? `pv` is that visitor (previewer.Visitor: which machines are theirs)."""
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
    for m, rx in _MADE:
        if m == method and (g := rx.match(p)):
            return pv.made(g.group("v"))
    for m, rx in _DOWNLOAD:
        if m == method and (g := rx.match(p)):
            return pv.downloading(g.group("j"))
    for m, rx in _TPL:                                                     # making a machine from a template: the handler enforces "an offered (Windows) template only"
        if m == method and rx.match(p):
            return True
    for m, rx in _DIR:                                                     # VIEW every Directory Services tab (users, groups, computers, policy, terminal catalog, advanced); only reads (GET), not the actions that change it
        if m == method and rx.match(p):
            return True
    for m, rx in _DB:                                                      # Databases: walk the setup wizard (reads, plan, scan) on made-up data, but not the create/build/modify POSTs
        if m == method and rx.match(p):
            return True
    for m, q in OWN_QUERY:
        if m == method and p == q:
            return pv.owns(query.get("vm") or "")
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
        data = _firewall(data, own)
    elif p == "/api/fw/vpn":
        data = scrub_addresses({**data, "people": [], "devices": [], "sites": []})
    elif p == "/api/fw/wizard":
        data = _wizard(data, own)
    elif p == "/api/directory":
        data = _directory(data)
    elif p == "/api/multi":
        data = {**data, "machines": [m for m in data.get("machines", []) if (m.get("id") or m.get("vid")) in own], "blocked": "There is no room for another machine right now." if data.get("blocked") else ""}
    elif p == "/api/performance":                                            # whose machine is running is nobody's business here
        data = {**data, "uses": [{**u, "label": "A machine"} if u.get("kind") == "machine" else u for u in data.get("uses", [])]}
    elif p == "/api/favorites":
        data = {"favorites": [f for f in data.get("favorites", []) if f.get("vm_id") in own]}
    elif p == "/api/storage":                                                # how full the disk is and with what kind of thing; not which machines, discs and folders there are
        data = {**data, "path": "", "uses": [u for u in data.get("uses", []) if u.get("key") != "backups"], "machines": [m for m in data.get("machines", []) if m.get("id") in own],
                "cleanup": {"items": [], "safe_bytes": 0}}
    elif p == "/api/templates":
        jobs = [j for j in (data.get("jobs") or []) if j.get("by") == pv.uid]   # the visitor's own copy-in-progress, so they see its percentage; never anyone else's
        data = {"templates": _templates(data.get("templates")), "jobs": jobs}
    elif p == "/api/backups":
        data = {"backups": []}                                               # the Vulnerability Patching page reads this; a visitor has no backups and never sees the administrator's
    elif p == "/api/roles":                                                  # the built-in roles only: yours are named after your people's work
        data = {**data, "roles": [r for r in data.get("roles", []) if r.get("builtin")], "templates": _templates(data.get("templates"))}
        data["roles"] = [{**r, "template": "", "template_label": ""} for r in data["roles"]]
    elif p == "/api/images":
        data = {**data, "lan_ip": ""}
    return data


# ---- the network and the directory: shown as a made-up network, never the real one ------------------------------------------------------------------------------------
_IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(/\d{1,2})?(?![\w.])")
_DOC = ("192.0.2", "198.51.100", "203.0.113")                             # the address ranges set aside for examples
_FAKE_NAMES = (("fqdn", "dc1.demo.example.test"), ("domain", "demo.example.test"), ("netbios", "DEMO"), ("host", "dc1"))


def _fake_ip(m):
    ip = m.group(1)
    octets = [int(x) for x in ip.split(".")]
    if any(o > 255 for o in octets) or octets[0] in (0, 127, 255):         # a mask, "any" and the loopback say nothing about the network
        return m.group(0)
    h = int.from_bytes(hashlib.sha256(ip.encode()).digest()[:4], "big")
    return f"{_DOC[h % 3]}.{(h // 3) % 254 + 1}{m.group(2) or ''}"


def scrub_addresses(o):
    """Every IPv4 address (and network, /24) in the answer becomes an address from the example ranges. The same address always becomes the same one, so the page still makes sense."""
    if isinstance(o, str):
        return _IPV4.sub(_fake_ip, o)
    if isinstance(o, list):
        return [scrub_addresses(x) for x in o]
    if isinstance(o, dict):
        return {k: scrub_addresses(v) for k, v in o.items()}
    return o


def _templates(items):
    """The templates a visitor sees. A Windows template is auto-offered: its real name and note are kept and `offered` is set, so the visitor can make their own machine from it.
    Every other template keeps its made-up name (the real ones say what you run and which machine each was copied from)."""
    out = []
    for i, t in enumerate(items or [], 1):
        if t.get("windows"):
            out.append({**t, "from_name": "", "roles": [], "offered": True})               # keep the real label and note; hide which machine it came from and any roles
        else:
            out.append({**t, "label": f"Example template {i}", "vm_name": f"Example template {i}", "note": "", "from_name": "a machine" if t.get("from_name") else "", "roles": [], "offered": False})
    return out


def _only_own(items, own):
    return [m for m in items if isinstance(m, dict) and (m.get("vid") or m.get("id")) in own]


def _firewall(d, own):
    """The zones with only its own machines in them, the built-in rules only (what the administrator added may name people and machines), and no real addresses."""
    d = {**d, "people": []}
    ov = dict(d.get("overview") or {})
    if isinstance(ov.get("zones"), list):
        ov["zones"] = [{**z, "machines": _only_own(z.get("machines") or [], own)} for z in ov["zones"] if isinstance(z, dict)]
    d["overview"] = ov
    pol = dict(d.get("policy") or {})
    for k in ("rules", "nat", "addresses", "services"):
        if isinstance(pol.get(k), list):
            pol[k] = [x for x in pol[k] if isinstance(x, dict) and (x.get("system") or x.get("origin") == "system" or str(x.get("id", "")).startswith("sys-"))]
    for k in ("names_local", "names_forward", "setups", "bw_assign", "web_profiles", "schedules", "bw_classes"):
        if k in pol:
            pol[k] = {} if isinstance(pol[k], dict) else []
    d["policy"] = pol
    return scrub_addresses(d)


def _wizard(d, own):
    """The scenarios stay as they are; what it knows about the real network (machines, people, the directory, addresses) is cut down."""
    d = dict(d)
    c = dict(d.get("context") or {})
    if isinstance(c.get("machines"), list):
        c["machines"] = _only_own(c["machines"], own)
    c["people"] = []
    if isinstance(c.get("directory"), dict):
        c["directory"] = _directory(c["directory"])
    d["context"] = scrub_addresses(c)
    return d


def _directory(d):
    """The directory's page without its real names and addresses: the domain, the server's name and the join steps show made-up ones."""
    names = {}
    conf, kept = d.get("conf") or {}, d.get("kept") or {}
    for key, fake in _FAKE_NAMES:
        real = (conf.get(key) or kept.get(key) or "")
        if isinstance(real, str) and real:
            names[real] = fake
    def swap(o):
        if isinstance(o, str):
            for real in sorted(names, key=len, reverse=True):
                o = re.sub(re.escape(real), names[real], o, flags=re.I)
            return o
        if isinstance(o, list):
            return [swap(x) for x in o]
        if isinstance(o, dict):
            return {k: swap(v) for k, v in o.items()}
        return o
    return scrub_addresses(swap(d))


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


def redact_body(path: str, body: bytes, pv) -> bytes:
    try:
        data = json.loads(body)
    except ValueError:
        return body
    if path.rstrip("/") in REDACTED_POST:
        return json.dumps(scrub_addresses(data), separators=(",", ":")).encode()
    return json.dumps(redact(path, data, pv), separators=(",", ":")).encode()
