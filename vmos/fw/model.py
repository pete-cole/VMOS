"""The firewall's policy: zones, objects, schedules, rules and NAT. Plain data (JSON-able dicts) with strict validation, so that
what the administrator types, what is stored and what is compiled to nftables are the same thing and nothing odd can slip through.

Vocabulary (borrowed from the firewalls administrators already know):
  zone      an isolated segment ("VLAN") machines are placed in: a bridge with its own subnet and address service. Machines in one
            zone can talk to each other (if the zone allows it); everything else crosses the firewall.  Fixed zones: wan (the
            Internet), lan (private networks the server can reach), host (the VMOS server itself).
  object    a named address (host, range, network, web name, group) or service (protocol + ports, group), reused by rules.
  rule      allow / deny / discard for traffic from one zone to another, matched on address, service and (optionally) a schedule.
  NAT       masquerade / source NAT out of a zone, and port forwards (publish a service) in.
Rules made from people's roles are generated at compile time and are never stored here."""
from __future__ import annotations

import copy
import ipaddress
import re
import secrets

from ..crypto import PolicyError

PRIVATE_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"]
FIXED_ZONES = {"wan": "Internet", "lan": "Local network", "host": "VMOS server"}
RESERVED = set(FIXED_ZONES) | {"any", "none"}
ACTIONS = ("allow", "deny", "discard")
NAT_KINDS = ("masquerade", "snat", "dnat")
LIMITS = {"zones": 16, "addresses": 500, "services": 200, "rules": 500, "nat": 100, "schedules": 50, "names": 200, "forwarders": 50, "bandwidth": 30, "assignments": 200, "profiles": 4, "filter_domains": 500}
MAX_KBIT = 100_000_000                                          # 100 Gbit/s: a sanity bound, not a promise
ZONE_RE = re.compile(r"^[a-z][a-z0-9]{0,9}$")                  # the bridge is called vmz-<id>: 15 characters at most
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
FQDN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
DYNAMIC_RE = re.compile(r"^(role|machine|zone):[A-Za-z0-9_.-]{1,40}$")
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
ICMP_TYPES = ("echo-request", "echo-reply", "destination-unreachable", "time-exceeded", "any")


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(3)}"


def bridge_name(zone_id: str) -> str:
    return f"vmz-{zone_id}"


# ---- built-in objects ---------------------------------------------------------------------------------------------------

def _svc(sid, name, *entries, note=""):
    return {"id": sid, "name": name, "type": "single", "entries": list(entries), "members": [], "system": True, "note": note}


def _tcp(ports): return {"proto": "tcp", "ports": ports}
def _udp(ports): return {"proto": "udp", "ports": ports}


PRESET_SERVICES = [
    _svc("ping", "Ping", {"proto": "icmp", "icmp": "echo-request"}),
    _svc("http", "HTTP", _tcp("80")), _svc("https", "HTTPS", _tcp("443")),
    _svc("web", "Web (HTTP and HTTPS)", _tcp("80,443"), note="Ordinary web browsing."),
    _svc("dns", "DNS", _tcp("53"), _udp("53")), _svc("ntp", "Time (NTP)", _udp("123")),
    _svc("ssh", "SSH", _tcp("22")), _svc("rdp", "Remote Desktop (RDP)", _tcp("3389"), _udp("3389")),
    _svc("vnc", "VNC", _tcp("5900-5999")), _svc("smb", "Windows file sharing (SMB)", _tcp("445,139"), _udp("137,138")),
    _svc("smtp", "Mail sending (SMTP)", _tcp("25,465,587")), _svc("imap", "Mail (IMAP)", _tcp("143,993")), _svc("pop3", "Mail (POP3)", _tcp("110,995")),
    _svc("ftp", "FTP", _tcp("21")), _svc("ldap", "Directory (LDAP)", _tcp("389,636"), _udp("389")), _svc("kerberos", "Kerberos", _tcp("88"), _udp("88")),
    _svc("winrm", "Windows remote management", _tcp("5985-5986")), _svc("mssql", "SQL Server", _tcp("1433")),
    _svc("mysql", "MySQL", _tcp("3306")), _svc("postgres", "PostgreSQL", _tcp("5432")), _svc("quic", "QUIC (HTTP/3)", _udp("443")),
    _svc("all", "Everything", {"proto": "ip"}, note="Any protocol and port."),
]


def _addr(aid, name, typ, value="", members=None, system=True, note=""):
    return {"id": aid, "name": name, "type": typ, "value": value, "members": members or [], "system": system, "note": note}


PRESET_ADDRESSES = [
    _addr("private", "Private networks", "group", members=["pn10", "pn172", "pn192", "pn169", "pn100"], note="Home and office address ranges (RFC 1918 and friends)."),
    _addr("pn10", "10.0.0.0/8", "network", "10.0.0.0/8"), _addr("pn172", "172.16.0.0/12", "network", "172.16.0.0/12"),
    _addr("pn192", "192.168.0.0/16", "network", "192.168.0.0/16"), _addr("pn169", "169.254.0.0/16", "network", "169.254.0.0/16"),
    _addr("pn100", "100.64.0.0/10", "network", "100.64.0.0/10"),
]


def default_policy(subnet: str = "10.77.0.0/24") -> dict:
    """What a fresh VMOS does: machines live in one zone, reach the Internet, and nothing else. Same as before the firewall had a screen."""
    zone = {"id": "machines", "name": "Machines", "kind": "bridge", "subnet": subnet, "dhcp": True, "intra": "allow", "lock": True,
            "host": {"dhcp": True, "dns": True, "ping": True}, "note": "Where machines live."}
    return {
        "version": 1,
        "zones": [zone],
        "addresses": copy.deepcopy(PRESET_ADDRESSES),
        "services": copy.deepcopy(PRESET_SERVICES),
        "schedules": [],
        "rules": [
            {"id": "sys-machines-wan", "name": "Machines may use the Internet", "enabled": True, "src_zone": "machines", "dst_zone": "wan", "src": "any", "dst": "any",
             "service": "all", "action": "allow", "log": False, "schedule": "", "comment": "The way VMOS has always worked.", "origin": "system", "pin": False},
        ],
        "nat": [
            {"id": "sys-masq-machines", "name": "Share the server's Internet connection with Machines", "enabled": True, "kind": "masquerade", "src_zone": "machines", "src": "any",
             "comment": "", "origin": "system"},
        ],
        "dns": ["9.9.9.9", "149.112.112.112"],
        "names_local": [], "names_forward": [], "bw_classes": [], "bw_assign": [], "web_profiles": [],
    }


# ---- validation ---------------------------------------------------------------------------------------------------------

def _text(v, what, lo=1, hi=60, allow_empty=False):
    s = re.sub(r"[\x00-\x1f\x7f]", "", str(v if v is not None else "")).strip()
    if not s and allow_empty:
        return ""
    if not lo <= len(s) <= hi:
        raise PolicyError(f"{what} must be {lo} to {hi} characters.")
    return s


def ports_ok(txt: str) -> str:
    """'80, 443,8000-8100' -> '80,443,8000-8100'. Raises PolicyError."""
    parts = []
    for p in re.split(r"[,\s]+", str(txt or "").strip()):
        if not p:
            continue
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", p)
        if not m:
            raise PolicyError(f"“{p}” is not a port or port range. Use something like 80, 443 or 8000-8100.")
        a, b = int(m.group(1)), int(m.group(2) or m.group(1))
        if not (1 <= a <= 65535 and 1 <= b <= 65535 and a <= b):
            raise PolicyError(f"“{p}” is outside 1 to 65535 (or backwards).")
        parts.append(str(a) if a == b else f"{a}-{b}")
    if not parts:
        raise PolicyError("Give at least one port.")
    if len(parts) > 40:
        raise PolicyError("A service entry can list up to 40 ports or ranges.")
    return ",".join(parts)


def host_ok(v) -> str:
    try:
        ip = ipaddress.ip_address(str(v).strip())
    except ValueError:
        raise PolicyError(f"“{str(v)[:40]}” is not an IP address.") from None
    if ip.version != 4:
        raise PolicyError("Only IPv4 addresses are supported (machines have no IPv6).")
    return str(ip)


def network_ok(v) -> str:
    try:
        n = ipaddress.ip_network(str(v).strip(), strict=False)
    except ValueError:
        raise PolicyError(f"“{str(v)[:40]}” is not a network. Use something like 10.1.0.0/16.") from None
    if n.version != 4:
        raise PolicyError("Only IPv4 networks are supported.")
    return str(n)


def range_ok(v) -> str:
    m = re.fullmatch(r"\s*([\d.]+)\s*-\s*([\d.]+)\s*", str(v or ""))
    if not m:
        raise PolicyError("A range looks like 10.1.0.20-10.1.0.60.")
    a, b = ipaddress.ip_address(host_ok(m.group(1))), ipaddress.ip_address(host_ok(m.group(2)))
    if a > b:
        raise PolicyError("The range runs backwards.")
    return f"{a}-{b}"


def fqdn_ok(v) -> str:
    s = str(v or "").strip().lower().rstrip(".")
    if not FQDN_RE.match(s) or "." not in s:
        raise PolicyError(f"“{str(v)[:60]}” is not a web name. Use something like intranet.example.com.")
    return s


def zone_net(z) -> ipaddress.IPv4Network:
    return ipaddress.ip_network(z["subnet"])


def zone_gateway(z) -> str:
    return str(next(zone_net(z).hosts()))


def bridge_zones(pol):
    return [z for z in pol["zones"] if z["kind"] == "bridge"]


def zone_ids(pol):
    return {z["id"] for z in pol["zones"]} | set(FIXED_ZONES)


def zone_name(pol, zid):
    if zid in FIXED_ZONES:
        return FIXED_ZONES[zid]
    for z in pol["zones"]:
        if z["id"] == zid:
            return z["name"]
    return zid


def _clean_zone(z, taken):
    zid = str(z.get("id") or "").strip().lower()
    if not ZONE_RE.match(zid) or zid in RESERVED:
        raise PolicyError("A zone's short name is lowercase letters and digits, starting with a letter, up to 10 characters (and not wan, lan, host, any or none).")
    net = ipaddress.ip_network(network_ok(z.get("subnet")))
    if not (net.is_private or net in ipaddress.ip_network("100.64.0.0/10")):
        raise PolicyError("A zone uses a private address range such as 10.20.0.0/24 or 192.168.50.0/24.")
    if not 20 <= net.prefixlen <= 28:
        raise PolicyError("A zone's network must be between /20 and /28 in size (a /24 holds 250 machines).")
    for other in taken:
        if net.overlaps(other):
            raise PolicyError(f"The network {net} overlaps another zone's ({other}).")
    host = z.get("host") or {}
    intra = z.get("intra", "allow")
    if intra not in ("allow", "deny"):
        raise PolicyError("Machines in a zone either may or may not talk to each other.")
    return {"id": zid, "name": _text(z.get("name") or zid, "A zone's name", 1, 40), "kind": "bridge", "subnet": str(net), "dhcp": bool(z.get("dhcp", True)), "intra": intra, "lock": bool(z.get("lock", True)),
            "host": {"dhcp": bool(host.get("dhcp", True)), "dns": bool(host.get("dns", True)), "ping": bool(host.get("ping", True))},
            "note": _text(z.get("note"), "The note", 0, 200, allow_empty=True)}, net


def _clean_entries(entries):
    out = []
    for e in entries or []:
        proto = str((e or {}).get("proto") or "").lower()
        if proto in ("tcp", "udp"):
            out.append({"proto": proto, "ports": ports_ok(e.get("ports"))})
        elif proto == "icmp":
            t = str(e.get("icmp") or "any").lower()
            if t not in ICMP_TYPES:
                raise PolicyError("That kind of ping/ICMP message is not supported.")
            out.append({"proto": "icmp", "icmp": t})
        elif proto == "ip":
            out.append({"proto": "ip"})
        else:
            raise PolicyError("A service entry is TCP, UDP, ICMP or any protocol.")
    if not out:
        raise PolicyError("A service needs at least one protocol entry.")
    if len(out) > 20:
        raise PolicyError("A service lists up to 20 entries.")
    return out


def clean(pol: dict) -> dict:
    """The whole policy, validated and normalised. Raises PolicyError with a sentence an administrator can act on."""
    if not isinstance(pol, dict):
        raise PolicyError("The policy is not valid.")
    out = {"version": 1, "dns": [], "schedules": []}
    # zones
    zones, nets, seen = [], [], set()
    for z in pol.get("zones") or []:
        if z.get("kind") not in (None, "bridge"):
            continue
        cz, n = _clean_zone(z, nets)
        if cz["id"] in seen:
            raise PolicyError(f"Two zones are called “{cz['id']}”.")
        seen.add(cz["id"]); nets.append(n); zones.append(cz)
    if len(zones) > LIMITS["zones"]:
        raise PolicyError(f"Up to {LIMITS['zones']} zones are supported.")
    out["zones"] = zones
    zids = seen | set(FIXED_ZONES)
    # addresses
    addrs, ids, names = [], set(), set()
    presets = {a["id"]: a for a in PRESET_ADDRESSES}
    for a in pol.get("addresses") or []:
        aid = str(a.get("id") or "")
        if aid in presets:
            addrs.append(copy.deepcopy(presets[aid])); ids.add(aid); continue
        if not ID_RE.match(aid) or aid in RESERVED or DYNAMIC_RE.match(aid):
            raise PolicyError("An address object has an invalid id.")
        typ = a.get("type")
        if typ not in ("host", "range", "network", "fqdn", "group"):
            raise PolicyError("An address is a host, range, network, web name or group.")
        name = _text(a.get("name"), "An address object's name", 1, 40)
        if name.lower() in names:
            raise PolicyError(f"Two address objects are called “{name}”.")
        names.add(name.lower())
        co = {"id": aid, "name": name, "type": typ, "value": "", "members": [], "system": False, "note": _text(a.get("note"), "The note", 0, 200, allow_empty=True)}
        if typ == "host": co["value"] = host_ok(a.get("value"))
        elif typ == "range": co["value"] = range_ok(a.get("value"))
        elif typ == "network": co["value"] = network_ok(a.get("value"))
        elif typ == "fqdn": co["value"] = fqdn_ok(a.get("value"))
        else: co["members"] = [str(m) for m in (a.get("members") or [])][:100]
        addrs.append(co); ids.add(aid)
    for p in PRESET_ADDRESSES:
        if p["id"] not in ids:
            addrs.append(copy.deepcopy(p)); ids.add(p["id"])
    for a in addrs:                                                 # group members must exist, and groups must not contain themselves
        if a["type"] == "group":
            for m in a["members"]:
                if m not in ids and not DYNAMIC_RE.match(m):
                    raise PolicyError(f"The group “{a['name']}” lists an address that no longer exists.")
    for a in addrs:
        _no_loop(addrs, a["id"], "address")
    if len(addrs) > LIMITS["addresses"]:
        raise PolicyError(f"Up to {LIMITS['addresses']} address objects are supported.")
    out["addresses"] = addrs
    # services
    svcs, sids, snames = [], set(), set()
    spresets = {s["id"]: s for s in PRESET_SERVICES}
    for s in pol.get("services") or []:
        sid = str(s.get("id") or "")
        if sid in spresets:
            svcs.append(copy.deepcopy(spresets[sid])); sids.add(sid); continue
        if not ID_RE.match(sid) or sid in RESERVED:
            raise PolicyError("A service has an invalid id.")
        name = _text(s.get("name"), "A service's name", 1, 40)
        if name.lower() in snames:
            raise PolicyError(f"Two services are called “{name}”.")
        snames.add(name.lower())
        typ = s.get("type", "single")
        if typ not in ("single", "group"):
            raise PolicyError("A service is a single entry list or a group.")
        co = {"id": sid, "name": name, "type": typ, "entries": [], "members": [], "system": False, "note": _text(s.get("note"), "The note", 0, 200, allow_empty=True)}
        if typ == "single": co["entries"] = _clean_entries(s.get("entries"))
        else: co["members"] = [str(m) for m in (s.get("members") or [])][:50]
        svcs.append(co); sids.add(sid)
    for p in PRESET_SERVICES:
        if p["id"] not in sids:
            svcs.append(copy.deepcopy(p)); sids.add(p["id"])
    for s in svcs:
        if s["type"] == "group":
            for m in s["members"]:
                if m not in sids:
                    raise PolicyError(f"The service group “{s['name']}” lists a service that no longer exists.")
    for s in svcs:
        _no_loop(svcs, s["id"], "service")
    if len(svcs) > LIMITS["services"]:
        raise PolicyError(f"Up to {LIMITS['services']} services are supported.")
    out["services"] = svcs
    # schedules
    sch, schids = [], set()
    for s in pol.get("schedules") or []:
        sid = str(s.get("id") or "")
        if not ID_RE.match(sid) or sid in schids:
            raise PolicyError("A schedule has an invalid id.")
        wins = []
        for w in s.get("windows") or []:
            days = sorted({int(d) for d in (w.get("days") or []) if str(d).isdigit() and 0 <= int(d) <= 6})
            a, b = str(w.get("start") or ""), str(w.get("end") or "")
            if not days or not TIME_RE.match(a) or not TIME_RE.match(b) or a == b:
                raise PolicyError("Each schedule window needs days and a start and end time (HH:MM) that differ.")
            wins.append({"days": days, "start": a, "end": b})
        if not wins:
            raise PolicyError("A schedule needs at least one window.")
        sch.append({"id": sid, "name": _text(s.get("name"), "A schedule's name", 1, 40), "windows": wins}); schids.add(sid)
    if len(sch) > LIMITS["schedules"]:
        raise PolicyError(f"Up to {LIMITS['schedules']} schedules are supported.")
    out["schedules"] = sch
    # rules
    rules, rids = [], set()
    for r in pol.get("rules") or []:
        cr = clean_rule(r, zids, ids, sids, schids)
        if cr["id"] in rids:
            raise PolicyError("Two rules share an id.")
        rids.add(cr["id"]); rules.append(cr)
    if len(rules) > LIMITS["rules"]:
        raise PolicyError(f"Up to {LIMITS['rules']} rules are supported.")
    out["rules"] = rules
    # nat
    nat, nids = [], set()
    for n in pol.get("nat") or []:
        cn = clean_nat(n, zids, ids, sids)
        if cn["id"] in nids:
            raise PolicyError("Two NAT policies share an id.")
        nids.add(cn["id"]); nat.append(cn)
    if len(nat) > LIMITS["nat"]:
        raise PolicyError(f"Up to {LIMITS['nat']} NAT policies are supported.")
    out["nat"] = nat
    # DNS handed to machines
    dns = []
    for d in pol.get("dns") or []:
        dns.append(host_ok(d))
    out["dns"] = dns[:4] or ["9.9.9.9"]
    out["names_local"] = _clean_local_names(pol.get("names_local"))
    out["names_forward"] = _clean_forwarders(pol.get("names_forward"))
    out["bw_classes"], out["bw_assign"] = _clean_bandwidth(pol, set(seen))
    out["web_profiles"] = _clean_profiles(pol.get("web_profiles"), set(seen), schids)
    _check_dnat(out)
    return out


# ---- DNS names and bandwidth ------------------------------------------------------------------------------------------
LABEL_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def name_ok(v) -> str:
    """A name machines can look up: a full web name (intranet.example.com) or a single word (fileserver)."""
    s = str(v or "").strip().lower().rstrip(".")
    if not LABEL_RE.match(s):
        raise PolicyError(f"“{str(v)[:60]}” is not a name. Use letters, digits and dashes, such as intranet.example.com or fileserver.")
    return s


def _clean_local_names(items) -> list[dict]:
    out, ids, names = [], set(), set()
    for n in items or []:
        nid = str(n.get("id") or "")
        if not ID_RE.match(nid) or nid in ids:
            raise PolicyError("A local name has an invalid id.")
        name = name_ok(n.get("name"))
        if name in names:
            raise PolicyError(f"The name “{name}” is listed twice.")
        ids.add(nid); names.add(name)
        out.append({"id": nid, "name": name, "ip": host_ok(n.get("ip")), "note": _text(n.get("note"), "The note", 0, 200, allow_empty=True)})
    if len(out) > LIMITS["names"]:
        raise PolicyError(f"Up to {LIMITS['names']} local names are supported.")
    return out


def _clean_forwarders(items) -> list[dict]:
    out, ids, doms = [], set(), set()
    for n in items or []:
        nid = str(n.get("id") or "")
        if not ID_RE.match(nid) or nid in ids:
            raise PolicyError("A name-server entry has an invalid id.")
        dom = name_ok(n.get("domain"))
        if dom in doms:
            raise PolicyError(f"The domain “{dom}” already has a name server.")
        ids.add(nid); doms.add(dom)
        out.append({"id": nid, "domain": dom, "server": host_ok(n.get("server")), "note": _text(n.get("note"), "The note", 0, 200, allow_empty=True)})
    if len(out) > LIMITS["forwarders"]:
        raise PolicyError(f"Up to {LIMITS['forwarders']} domain name servers are supported.")
    return out


VID_RE = re.compile(r"^[0-9a-f]{10}$")
ROLE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,29}$")


def _kbit(v, what) -> int:
    try:
        n = int(float(v or 0))
    except (TypeError, ValueError):
        raise PolicyError(f"{what} must be a number of kilobits per second.") from None
    if not 0 <= n <= MAX_KBIT:
        raise PolicyError(f"{what} must be between 0 (no limit) and {MAX_KBIT:,} kbit/s.")
    return n


def who_ok(who: str, zone_ids: set) -> bool:
    """Everyone, a role, a zone or one machine: the ways a speed limit or a web-filter profile is given out."""
    return who == "any" or bool(who.startswith("role:") and ROLE_NAME_RE.match(who[5:])) or bool(who.startswith("zone:") and who[5:] in zone_ids) \
        or bool(who.startswith("machine:") and VID_RE.match(who[8:]))


def _clean_bandwidth(pol: dict, zone_ids: set):
    classes, ids, names = [], set(), set()
    for c in pol.get("bw_classes") or []:
        cid = str(c.get("id") or "")
        if not ID_RE.match(cid) or cid in ids:
            raise PolicyError("A bandwidth limit has an invalid id.")
        name = _text(c.get("name"), "A bandwidth limit's name", 1, 40)
        if name.lower() in names:
            raise PolicyError(f"Two bandwidth limits are called “{name}”.")
        down, up = _kbit(c.get("down"), "Download speed"), _kbit(c.get("up"), "Upload speed")
        if not down and not up:
            raise PolicyError("A bandwidth limit needs a download or an upload speed (0 means no limit for that direction).")
        ids.add(cid); names.add(name.lower())
        classes.append({"id": cid, "name": name, "down": down, "up": up})
    if len(classes) > LIMITS["bandwidth"]:
        raise PolicyError(f"Up to {LIMITS['bandwidth']} bandwidth limits are supported.")
    assign, aids = [], set()
    for a in pol.get("bw_assign") or []:
        aid = str(a.get("id") or "")
        if not ID_RE.match(aid) or aid in aids:
            raise PolicyError("A bandwidth assignment has an invalid id.")
        cls, who = str(a.get("class") or ""), str(a.get("who") or "")
        if cls not in ids:
            raise PolicyError("A bandwidth assignment points at a limit that does not exist.")
        if not who_ok(who, zone_ids):
            raise PolicyError("A bandwidth limit applies to everyone, a role, a zone or one machine.")
        if any(x["who"] == who for x in assign):
            raise PolicyError("Each role, zone or machine can have only one bandwidth limit.")
        aids.add(aid); assign.append({"id": aid, "class": cls, "who": who})
    if len(assign) > LIMITS["assignments"]:
        raise PolicyError(f"Up to {LIMITS['assignments']} bandwidth assignments are supported.")
    return classes, assign


def _no_loop(items, start, what):
    by = {i["id"]: i for i in items}
    stack, seen = [(start, ())], 0
    while stack:
        cur, path = stack.pop()
        seen += 1
        if seen > 5000:
            break
        for m in by.get(cur, {}).get("members", []):
            if m == start or m in path:
                raise PolicyError(f"A {what} group contains itself (directly or through other groups).")
            if m in by:
                stack.append((m, path + (cur,)))


def _ref(v, ids, what, allow_any=True):
    v = str(v or "")
    if v in ("", "any"):
        if not allow_any:
            raise PolicyError(f"Pick {what}.")
        return "any"
    if v in ids or DYNAMIC_RE.match(v):
        return v
    raise PolicyError(f"The {what} “{v[:40]}” does not exist.")


def clean_rule(r: dict, zids, aids, sids, schids) -> dict:
    sz, dz = str(r.get("src_zone") or ""), str(r.get("dst_zone") or "")
    if sz not in zids or sz == "host":
        raise PolicyError("A rule's source is a zone (the VMOS server itself can't be a source).")
    if dz not in zids:
        raise PolicyError("A rule's destination is a zone.")
    if sz in ("wan", "lan") and dz in ("wan", "lan"):
        raise PolicyError("Traffic between the Internet and the local network doesn't pass through VMOS.")
    if sz in ("wan", "lan") and dz == "host":
        raise PolicyError("Access to the VMOS server from outside is controlled by the server's own firewall, not here.")
    action = r.get("action", "allow")
    if action not in ACTIONS:
        raise PolicyError("A rule allows, denies or discards.")
    sched = str(r.get("schedule") or "")
    if sched and sched not in schids:
        raise PolicyError("The rule's schedule does not exist.")
    rid = str(r.get("id") or "")
    if not ID_RE.match(rid):
        raise PolicyError("A rule has an invalid id.")
    origin = str(r.get("origin") or "manual")
    if origin not in ("manual", "system"):
        origin = "manual"
    return {"id": rid, "name": _text(r.get("name"), "A rule's name", 1, 80), "enabled": bool(r.get("enabled", True)), "src_zone": sz, "dst_zone": dz,
            "src": _ref(r.get("src"), aids, "source address"), "dst": _ref(r.get("dst"), aids, "destination address"),
            "service": _ref(r.get("service"), sids | {"any"}, "service"), "action": action, "log": bool(r.get("log", False)), "schedule": sched,
            "comment": _text(r.get("comment"), "The comment", 0, 200, allow_empty=True), "origin": origin, "pin": bool(r.get("pin", False))}


def clean_nat(n: dict, zids, aids, sids) -> dict:
    kind = n.get("kind")
    if kind not in NAT_KINDS:
        raise PolicyError("A NAT policy is masquerade, source NAT or a port forward.")
    nid = str(n.get("id") or "")
    if not ID_RE.match(nid):
        raise PolicyError("A NAT policy has an invalid id.")
    out = {"id": nid, "name": _text(n.get("name"), "A NAT policy's name", 1, 80), "enabled": bool(n.get("enabled", True)), "kind": kind,
           "comment": _text(n.get("comment"), "The comment", 0, 200, allow_empty=True), "origin": "system" if n.get("origin") == "system" else "manual"}
    if kind in ("masquerade", "snat"):
        sz = str(n.get("src_zone") or "")
        if sz not in zids or sz in FIXED_ZONES:
            raise PolicyError("Pick the zone whose traffic is translated.")
        out.update({"src_zone": sz, "src": _ref(n.get("src"), aids, "source address")})
        if kind == "snat":
            out["to_ip"] = host_ok(n.get("to_ip"))
    else:
        iz = str(n.get("in_zone") or "wan")
        if iz not in ("wan", "lan", "any"):
            raise PolicyError("A port forward comes in from the Internet, the local network or either.")
        sid = str(n.get("service") or "")
        if sid not in sids:
            raise PolicyError("Pick the service to publish.")
        to = _ref(n.get("to"), aids, "machine to forward to", allow_any=False)
        tp = n.get("to_port")
        if tp not in (None, "", 0):
            tp = int(tp)
            if not 1 <= tp <= 65535:
                raise PolicyError("The forwarded port is 1 to 65535.")
        else:
            tp = None
        out.update({"in_zone": iz, "service": sid, "to": to, "to_port": tp, "src": _ref(n.get("src"), aids, "source address"), "auto_rule": bool(n.get("auto_rule", True))})
    return out



INTERNET = ("inherit", "all", "web", "none")
PEERS = ("inherit", "role", "all", "none")


def clean_role_net(net, pol: dict) -> dict:
    """A role's network profile: which zone its machines live in, what they may reach, and who they may talk to. {} means 'follow the defaults'."""
    if not net:
        return {}
    if not isinstance(net, dict):
        raise PolicyError("The network profile is not valid.")
    bridges = [z["id"] for z in bridge_zones(pol)]
    zone = str(net.get("zone") or (bridges[0] if bridges else ""))
    if zone not in bridges:
        raise PolicyError("Pick a zone that exists for this role's machines.")
    internet = net.get("internet", "inherit")
    peers = net.get("peers", "inherit")
    if internet not in INTERNET:
        raise PolicyError("Internet access is everything, web only, or none.")
    if peers not in PEERS:
        raise PolicyError("Talking to other machines is: follow the zone, own role only, everyone, or nobody.")
    aids = {a["id"] for a in pol["addresses"]}
    sids = {s["id"] for s in pol["services"]}
    local = []
    for g in (net.get("local") or [])[:50]:
        dst, svc, gz = str(g.get("dst") or ""), str(g.get("service") or "all"), str(g.get("zone") or "lan")
        if dst not in aids:
            raise PolicyError("A local-network grant points at an address that does not exist.")
        if svc not in sids:
            raise PolicyError("A local-network grant points at a service that does not exist.")
        if gz not in ("lan", *bridges):
            raise PolicyError("A local-network grant reaches the local network or another zone.")
        local.append({"dst": dst, "service": svc, "zone": gz})
    return {"zone": zone, "internet": internet, "peers": peers, "local": local}


def _check_dnat(pol: dict):
    for n in pol["nat"]:
        if n["kind"] != "dnat":
            continue
        ents = service_entries(pol, n["service"])
        if not ents or any(e["proto"] not in ("tcp", "udp") for e in ents):
            raise PolicyError(f"“{n['name']}”: a port forward publishes TCP or UDP services only.")
        if n.get("to_port"):
            ports = {p for e in ents for p in e["ports"].split(",")}
            if len(ports) != 1 or "-" in next(iter(ports)):
                raise PolicyError(f"“{n['name']}”: to send traffic to a different port, publish a single port.")


# ---- reading the policy -------------------------------------------------------------------------------------------------

def who_label(pol, who: str) -> str:
    """Plain words for a speed-limit target: everyone, a role, a zone or one machine."""
    kind, _, v = str(who).partition(":")
    if who == "any":
        return "everyone"
    if kind == "role":
        return f"the role “{v}”"
    if kind == "zone":
        return f"the zone “{zone_name(pol, v)}”"
    return "one machine"


def by_id(items, key):
    return next((i for i in items if i["id"] == key), None)


def service_entries(pol, sid, _depth=0):
    """Every protocol entry a service (or group of services) stands for."""
    if sid in ("any", "", None):
        return [{"proto": "ip"}]
    s = by_id(pol["services"], sid)
    if not s or _depth > 8:
        return []
    if s["type"] == "single":
        return list(s["entries"])
    out = []
    for m in s["members"]:
        out += service_entries(pol, m, _depth + 1)
    return out


def describe_service(pol, sid) -> str:
    if sid in ("any", "", None):
        return "any service"
    s = by_id(pol["services"], sid)
    return s["name"] if s else sid


def describe_address(pol, aid) -> str:
    if aid in ("any", "", None):
        return "any address"
    if aid.startswith("role:"):
        return f"people in the role {aid[5:]}"
    if aid.startswith("machine:"):
        return "one machine"
    if aid.startswith("zone:"):
        return f"everything in {zone_name(pol, aid[5:])}"
    a = by_id(pol["addresses"], aid)
    return a["name"] if a else aid


def sentence(pol, r) -> str:
    verb = {"allow": "Allow", "deny": "Block (tell the sender)", "discard": "Silently drop"}[r["action"]]
    svc = describe_service(pol, r["service"])
    bits = [f"{verb} {svc}", f"from {zone_name(pol, r['src_zone'])}" + ("" if r["src"] == "any" else f" ({describe_address(pol, r['src'])})"),
            f"to {zone_name(pol, r['dst_zone'])}" + ("" if r["dst"] == "any" else f" ({describe_address(pol, r['dst'])})")]
    return " ".join(bits)


# ---- web filtering ------------------------------------------------------------------------------------------------------
# The categories an administrator can block. Each one is made from public lists of domain names (The Block List Project, public domain); "files" are the list
# names on that project. Blocking works on names: a machine that asks for a blocked name is told 0.0.0.0.
WEB_SOURCE = "https://raw.githubusercontent.com/blocklistproject/Lists/master/"
WEB_GROUPS = [("security", "Security"), ("privacy", "Privacy"), ("content", "Content"), ("social", "Social media and video")]
WEB_CATS = {
    "malware": {"group": "security", "label": "Malware", "files": ["malware"], "about": "Sites known to spread viruses and other harmful software."},
    "phishing": {"group": "security", "label": "Phishing", "files": ["phishing"], "about": "Fake sites that steal passwords and card numbers."},
    "ransomware": {"group": "security", "label": "Ransomware", "files": ["ransomware"], "about": "Servers used by ransomware."},
    "fraud": {"group": "security", "label": "Fraud and scams", "files": ["fraud", "scam"], "about": "Fake shops, prize scams and tech-support scams."},
    "abuse": {"group": "security", "label": "Abusive sites", "files": ["abuse"], "about": "Sites reported for abuse, spam and misleading behaviour."},
    "crypto": {"group": "security", "label": "Crypto mining", "files": ["crypto"], "about": "Scripts that use a visitor's computer to mine coins."},
    "redirect": {"group": "security", "label": "Redirect trickery", "files": ["redirect"], "about": "Domains that bounce visitors to other sites."},
    "ads": {"group": "privacy", "label": "Advertising", "files": ["ads"], "about": "Ad networks and banner servers."},
    "tracking": {"group": "privacy", "label": "Tracking", "files": ["tracking"], "about": "Analytics and tracking services."},
    "adult": {"group": "content", "label": "Adult content", "files": ["porn"], "about": "Pornography sites."},
    "gambling": {"group": "content", "label": "Gambling", "files": ["gambling"], "about": "Casinos and betting sites."},
    "drugs": {"group": "content", "label": "Drugs and vaping", "files": ["drugs", "vaping"], "about": "Sites selling or promoting drugs and vaping products."},
    "piracy": {"group": "content", "label": "Piracy and torrents", "files": ["piracy", "torrent"], "about": "File-sharing and pirated software and media."},
    "facebook": {"group": "social", "label": "Facebook and Instagram", "files": ["facebook"], "about": "Facebook, Instagram and Meta's own domains."},
    "tiktok": {"group": "social", "label": "TikTok", "files": ["tiktok"], "about": "TikTok."},
    "youtube": {"group": "social", "label": "YouTube", "files": ["youtube"], "about": "YouTube and its video servers."},
    "twitter": {"group": "social", "label": "X (Twitter)", "files": ["twitter"], "about": "X, formerly Twitter."},
    "whatsapp": {"group": "social", "label": "WhatsApp", "files": ["whatsapp"], "about": "WhatsApp."},
}
WEB_FILES = sorted({f for c in WEB_CATS.values() for f in c["files"]})
# Safe search: these names are answered with the search engine's own "family safe" address. Only the exact names listed are covered (not every country site).
GOOGLE_TLDS = ["com", "co.uk", "ca", "com.au", "de", "fr", "es", "it", "nl", "co.in", "com.br", "co.jp", "ru", "pl", "com.mx", "se", "ch", "at", "be", "ie", "co.nz", "co.za", "com.tr", "dk", "no", "fi", "pt", "gr", "cz", "hu", "ro", "com.ua"]
WEB_SAFE = {
    "forcesafesearch.google.com": [f"www.google.{t}" for t in GOOGLE_TLDS] + ["google.com"],
    "restrict.youtube.com": ["www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com"],
    "strict.bing.com": ["www.bing.com"],
    "safe.duckduckgo.com": ["duckduckgo.com", "www.duckduckgo.com"],
}
MAX_FILTER_ENTRIES = 4_000_000          # names loaded into one filter (about 100 bytes of memory each)


def _domains(items, what) -> list[str]:
    out, seen = [], set()
    for v in items or []:
        d = name_ok(v)
        if d not in seen:
            seen.add(d); out.append(d)
    if len(out) > LIMITS["filter_domains"]:
        raise PolicyError(f"Up to {LIMITS['filter_domains']} {what} are supported in one profile.")
    return out


def _clean_profiles(items, zone_ids: set, sched_ids: set) -> list[dict]:
    out, ids, names, used = [], set(), set(), {}
    for p in items or []:
        pid = str(p.get("id") or "")
        if not ID_RE.match(pid) or pid in ids:
            raise PolicyError("A web-filter profile has an invalid id.")
        name = _text(p.get("name"), "A web-filter profile's name", 1, 40)
        if name.lower() in names:
            raise PolicyError(f"Two web-filter profiles are called “{name}”.")
        cats = []
        for c in p.get("cats") or []:
            if c not in WEB_CATS:
                raise PolicyError(f"“{str(c)[:30]}” is not a category of websites.")
            if c not in cats:
                cats.append(c)
        who = []
        for w in p.get("who") or []:
            w = str(w)
            if not who_ok(w, zone_ids):
                raise PolicyError("A web-filter profile applies to everyone, a role, a zone or one machine.")
            if w in used:
                raise PolicyError("Each role, zone or machine can use only one web-filter profile.")
            used[w] = pid
            who.append(w)
        if not who:
            raise PolicyError("Choose who the web-filter profile applies to.")
        sch = str(p.get("schedule") or "")
        if sch and sch not in sched_ids:
            raise PolicyError("The schedule of a web-filter profile does not exist.")
        allow, block = _domains(p.get("allow"), "allowed websites"), _domains(p.get("block"), "blocked websites")
        both = sorted(set(allow) & set(block))
        if both:
            raise PolicyError(f"“{both[0]}” is on both the allowed and the blocked list of “{name}”.")
        ids.add(pid); names.add(name.lower())
        out.append({"id": pid, "name": name, "cats": cats, "allow": allow, "block": block, "safe": bool(p.get("safe")),
                    "force": bool(p.get("force", True)), "who": who, "schedule": sch, "note": _text(p.get("note"), "The note", 0, 200, allow_empty=True)})
    if len(out) > LIMITS["profiles"]:
        raise PolicyError(f"Up to {LIMITS['profiles']} web-filter profiles are supported.")
    return out
