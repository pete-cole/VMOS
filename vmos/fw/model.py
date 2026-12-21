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
FIXED_ZONES = {"wan": "Internet", "lan": "Local network", "host": "Yado One server"}
VPN_ZONE = "vpn"                                                 # the zone of people connecting from outside with WireGuard
VPN_IF = "vmos-wg"
PHONEVPN_SUBNET = ipaddress.ip_network("10.78.0.0/24")           # vmoshub0, the phone-VPN hub (fw/phonevpn.py): always reserved, never free for a zone
RESERVED = set(FIXED_ZONES) | {"any", "none", VPN_ZONE}
ACTIONS = ("allow", "deny", "discard")
NAT_KINDS = ("masquerade", "snat", "dnat")
LIMITS = {"zones": 16, "addresses": 500, "services": 200, "rules": 500, "nat": 100, "schedules": 50, "names": 200, "forwarders": 50, "bandwidth": 30, "assignments": 200, "profiles": 4, "filter_domains": 500, "exempt": 100, "vpn_devices": 250, "vpn_sites": 8, "vpn_nets": 20, "setups": 100}
MAX_KBIT = 100_000_000                                          # 100 Gbit/s: a sanity bound, not a promise
ZONE_RE = re.compile(r"^[a-z][a-z0-9]{0,9}$")                  # the bridge is called vmz-<id>: 15 characters at most
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
FQDN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
DYNAMIC_RE = re.compile(r"^((role|machine|zone):[A-Za-z0-9_.-]{1,40}|vpn:[A-Za-z0-9][A-Za-z0-9._@-]{2,39})\Z")      # vpn:<sign-in name> is that person's VPN devices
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
    _svc("nfs", "NFS file sharing", _tcp("2049"), _udp("2049"), note="NFS version 4 uses this one port."),
    _svc("smtp", "Mail sending (SMTP)", _tcp("25,465,587")), _svc("imap", "Mail (IMAP)", _tcp("143,993")), _svc("pop3", "Mail (POP3)", _tcp("110,995")),
    _svc("ftp", "FTP", _tcp("21")), _svc("ldap", "Directory (LDAP)", _tcp("389,636"), _udp("389")), _svc("kerberos", "Kerberos", _tcp("88"), _udp("88")),
    _svc("winrm", "Windows remote management", _tcp("5985-5986")), _svc("mssql", "SQL Server", _tcp("1433")),
    _svc("mysql", "MySQL", _tcp("3306")), _svc("postgres", "PostgreSQL", _tcp("5432")), _svc("redis", "Redis", _tcp("6379")), _svc("quic", "QUIC (HTTP/3)", _udp("443")),
    _svc("ad", "Active Directory (domain sign-in)", _tcp("53,88,135,389,445,464,636,3268,3269,49152-49251"), _udp("53,88,123,389,464"), {"proto": "icmp", "icmp": "echo-request"},
         note="What a computer needs to join a domain and sign in: names, Kerberos, LDAP, file sharing, password change and time. Used by the Directory page."),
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
             "service": "all", "action": "allow", "log": False, "schedule": "", "comment": "The way Yado One has always worked.", "origin": "system", "pin": False},
        ],
        "nat": [
            {"id": "sys-masq-machines", "name": "Share the server's Internet connection with Machines", "enabled": True, "kind": "masquerade", "src_zone": "machines", "src": "any",
             "comment": "", "origin": "system"},
        ],
        "dns": ["9.9.9.9", "149.112.112.112"],
        "names_local": [], "names_forward": [], "bw_classes": [], "bw_assign": [], "web_profiles": [], "threat": default_threat(),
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
    return {z["id"] for z in pol["zones"]} | set(FIXED_ZONES) | set(vpn_zone_ids(pol))


def zone_name(pol, zid):
    if zid in FIXED_ZONES:
        return FIXED_ZONES[zid]
    if zid == VPN_ZONE:
        return "VPN users"
    for z in pol["zones"]:
        if z["id"] == zid:
            return z["name"]
    for st in (pol.get("vpn") or {}).get("sites", []):
        if st["id"] == zid:
            return st["name"]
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
    zones, nets, seen = [], [PHONEVPN_SUBNET], set()             # the phone-VPN hub's own range is never free for a zone, even though it isn't a zone itself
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
    out["vpn"] = _clean_vpn(pol.get("vpn"), nets, seen)
    zids = seen | set(FIXED_ZONES) | set(vpn_zone_ids(out))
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
    out["threat"] = _clean_threat(pol.get("threat"), set(ids))
    out["setups"] = _clean_setups(pol.get("setups"), {"rules": rids, "nat": nids, "zones": seen, "services": sids, "addresses": ids, "schedules": schids, "sites": {s["id"] for s in out["vpn"]["sites"]}})
    _check_dnat(out)
    return out


# ---- guided set-ups (the "Start here" wizard, see wizard.py): what was asked, and which objects it made ----------------------------------
SETUP_ID_RE = re.compile(r"^[0-9a-f]{6}\Z")
SETUP_KINDS = ("rules", "nat", "zones", "services", "addresses", "schedules", "sites")


def clean_setup_answers(raw) -> dict:
    """The answers of a guided set-up as plain, bounded data (they are kept with it so that it can be opened and changed later)."""
    if not isinstance(raw, dict):
        raise PolicyError("The answers are not valid.")
    out = {}
    for k, v in list(raw.items())[:60]:
        if not re.fullmatch(r"[a-z_][a-z0-9_]{0,30}", str(k)):
            continue
        if isinstance(v, bool) or v is None:
            out[k] = v
        elif isinstance(v, (int, float)):
            out[k] = v
        elif isinstance(v, str):
            out[k] = v[:300]
        elif isinstance(v, list):
            out[k] = [str(x)[:90] for x in v[:60]]
    return out


def _clean_setups(items, have: dict) -> list[dict]:
    out, seen = [], set()
    for s in items or []:
        sid = str(s.get("id") or "")
        if not SETUP_ID_RE.match(sid) or sid in seen:
            continue
        scenario = str(s.get("scenario") or "")
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,29}", scenario):
            continue
        made = {}
        for k in SETUP_KINDS:
            made[k] = [str(i) for i in (s.get("made") or {}).get(k, []) if str(i) in have[k]][:200]
        checks = []
        for c in (s.get("checks") or [])[:12]:
            try:
                if c.get("expect") in ("allow", "deny"):
                    checks.append({"text": _text(c.get("text"), "A check", 1, 160), "src": str(ipaddress.ip_address(str(c["src"]))), "dst": str(ipaddress.ip_address(str(c["dst"]))),
                                   "proto": "udp" if c.get("proto") == "udp" else ("icmp" if c.get("proto") == "icmp" else "tcp"), "port": int(c.get("port") or 0), "expect": c["expect"]})
            except (ValueError, KeyError, TypeError, PolicyError):
                continue
        seen.add(sid)
        out.append({"id": sid, "scenario": scenario, "name": _text(s.get("name"), "A set-up's name", 1, 40), "answers": clean_setup_answers(s.get("answers") or {}), "made": made, "checks": checks,
                    "at": int(s.get("at") or 0), "enabled": bool(s.get("enabled", True))})
    if len(out) > LIMITS["setups"]:
        raise PolicyError(f"Up to {LIMITS['setups']} guided set-ups are kept. Remove one you no longer need.")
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
        raise PolicyError("A rule's source is a zone (the Yado One server itself can't be a source).")
    if dz not in zids:
        raise PolicyError("A rule's destination is a zone.")
    if sz in ("wan", "lan") and dz in ("wan", "lan"):
        raise PolicyError("Traffic between the Internet and the local network doesn't pass through Yado One.")
    if sz in ("wan", "lan") and dz == "host":
        raise PolicyError("Access to the Yado One server from outside is controlled by the server's own firewall, not here.")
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
VPN_MODES = ("none", "own", "zone")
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
        if gz not in ("lan", *bridges, *[st["id"] for st in pol["vpn"]["sites"]]):
            raise PolicyError("A local-network grant reaches the local network, another zone or a site tunnel.")
        local.append({"dst": dst, "service": svc, "zone": gz})
    vpn = net.get("vpn") if isinstance(net.get("vpn"), dict) else {}
    vmode, vsvc, vnet = vpn.get("mode", "none"), str(vpn.get("service") or "all"), vpn.get("internet", "none")
    if vmode not in VPN_MODES:
        raise PolicyError("Remote access (VPN) for a role is: none, their own machine, or their whole zone.")
    if vsvc not in sids and vsvc != "all":
        raise PolicyError("Remote access points at a service that does not exist.")
    if vnet not in ("none", "web", "all"):
        raise PolicyError("Internet through the VPN is everything, web only, or none.")
    return {"zone": zone, "internet": internet, "peers": peers, "local": local, "vpn": {"mode": vmode, "service": vsvc, "internet": vnet}}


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
    if aid.startswith("vpn:"):
        return f"the VPN devices of {aid[4:]}"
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



# ---- threat blocking: known-bad addresses, countries, floods -----------------------------------------------------------
THREAT_LISTS = {
    "ipsum5": {"group": "attackers", "label": "Most-reported attackers", "url": "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt", "licence": "Unlicense (public domain)",
               "about": "Addresses that five or more public blocklists report: scanners, brute-forcers and botnets (a few thousand). Rarely wrong."},
    "ipsum3": {"group": "attackers", "label": "Reported attackers", "url": "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt", "licence": "Unlicense (public domain)",
               "about": "Addresses that three or more public blocklists report (about 20,000). Wider than the one above; a few innocent addresses can be caught."},
    "feodo": {"group": "botnet", "label": "Banking-trojan control servers", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "licence": "CC0 (public domain)",
              "about": "Servers that run the Feodo/Emotet/QakBot family of banking trojans (abuse.ch Feodo Tracker). A machine that talks to one is infected."},
    "tor": {"group": "anonymizers", "label": "Tor exit nodes", "url": "https://check.torproject.org/torbulkexitlist", "licence": "published by the Tor Project for this use",
            "about": "Addresses that Tor traffic leaves from. Blocking them stops anonymous visitors reaching your published services, and Tor use from inside."},
}
THREAT_REFRESH_S = {"attackers": 6 * 3600, "botnet": 6 * 3600, "anonymizers": 12 * 3600, "country": 7 * 86400}
THREAT_GEO_URL = "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/{cc}/ipv4-aggregated.txt"
MAX_THREAT_ENTRIES = 600_000                                    # networks loaded into the firewall in all (about 100 bytes of kernel memory each)
RESERVED_NETS = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
                 "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"]     # never blockable by a downloaded list: the local network and the server
_COUNTRIES = (
    "AD:Andorra;AE:United Arab Emirates;AF:Afghanistan;AG:Antigua and Barbuda;AI:Anguilla;AL:Albania;AM:Armenia;AO:Angola;AQ:Antarctica;AR:Argentina;AS:American Samoa;AT:Austria;AU:Australia;"
    "AW:Aruba;AX:Åland Islands;AZ:Azerbaijan;BA:Bosnia and Herzegovina;BB:Barbados;BD:Bangladesh;BE:Belgium;BF:Burkina Faso;BG:Bulgaria;BH:Bahrain;BI:Burundi;BJ:Benin;"
    "BL:Saint Barthélemy;BM:Bermuda;BN:Brunei;BO:Bolivia;BQ:Caribbean Netherlands;BR:Brazil;BS:Bahamas;BT:Bhutan;BV:Bouvet Island;BW:Botswana;BY:Belarus;BZ:Belize;CA:Canada;"
    "CC:Cocos (Keeling) Islands;CD:Congo (Democratic Republic);CF:Central African Republic;CG:Congo (Republic);CH:Switzerland;CI:Côte d’Ivoire;CK:Cook Islands;CL:Chile;"
    "CM:Cameroon;CN:China;CO:Colombia;CR:Costa Rica;CU:Cuba;CV:Cabo Verde;CW:Curaçao;CX:Christmas Island;CY:Cyprus;CZ:Czechia;DE:Germany;DJ:Djibouti;DK:Denmark;DM:Dominica;"
    "DO:Dominican Republic;DZ:Algeria;EC:Ecuador;EE:Estonia;EG:Egypt;EH:Western Sahara;ER:Eritrea;ES:Spain;ET:Ethiopia;FI:Finland;FJ:Fiji;FK:Falkland Islands;FM:Micronesia;"
    "FO:Faroe Islands;FR:France;GA:Gabon;GB:United Kingdom;GD:Grenada;GE:Georgia;GF:French Guiana;GG:Guernsey;GH:Ghana;GI:Gibraltar;GL:Greenland;GM:Gambia;GN:Guinea;"
    "GP:Guadeloupe;GQ:Equatorial Guinea;GR:Greece;GS:South Georgia and the South Sandwich Islands;GT:Guatemala;GU:Guam;GW:Guinea-Bissau;GY:Guyana;HK:Hong Kong;HM:Heard Island and McDonald Islands;HN:Honduras;HR:Croatia;HT:Haiti;HU:Hungary;ID:Indonesia;"
    "IE:Ireland;IL:Israel;IM:Isle of Man;IN:India;IO:British Indian Ocean Territory;IQ:Iraq;IR:Iran;IS:Iceland;IT:Italy;JE:Jersey;JM:Jamaica;JO:Jordan;JP:Japan;KE:Kenya;"
    "KG:Kyrgyzstan;KH:Cambodia;KI:Kiribati;KM:Comoros;KN:Saint Kitts and Nevis;KP:North Korea;KR:South Korea;KW:Kuwait;KY:Cayman Islands;KZ:Kazakhstan;LA:Laos;LB:Lebanon;"
    "LC:Saint Lucia;LI:Liechtenstein;LK:Sri Lanka;LR:Liberia;LS:Lesotho;LT:Lithuania;LU:Luxembourg;LV:Latvia;LY:Libya;MA:Morocco;MC:Monaco;MD:Moldova;ME:Montenegro;"
    "MF:Saint Martin;MG:Madagascar;MH:Marshall Islands;MK:North Macedonia;ML:Mali;MM:Myanmar;MN:Mongolia;MO:Macao;MP:Northern Mariana Islands;MQ:Martinique;MR:Mauritania;"
    "MS:Montserrat;MT:Malta;MU:Mauritius;MV:Maldives;MW:Malawi;MX:Mexico;MY:Malaysia;MZ:Mozambique;NA:Namibia;NC:New Caledonia;NE:Niger;NF:Norfolk Island;NG:Nigeria;"
    "NI:Nicaragua;NL:Netherlands;NO:Norway;NP:Nepal;NR:Nauru;NU:Niue;NZ:New Zealand;OM:Oman;PA:Panama;PE:Peru;PF:French Polynesia;PG:Papua New Guinea;PH:Philippines;"
    "PK:Pakistan;PL:Poland;PM:Saint Pierre and Miquelon;PR:Puerto Rico;PS:Palestine;PT:Portugal;PW:Palau;PY:Paraguay;QA:Qatar;RE:Réunion;RO:Romania;RS:Serbia;RU:Russia;"
    "RW:Rwanda;SA:Saudi Arabia;SB:Solomon Islands;SC:Seychelles;SD:Sudan;SE:Sweden;SG:Singapore;SH:Saint Helena;SI:Slovenia;SJ:Svalbard and Jan Mayen;SK:Slovakia;"
    "SL:Sierra Leone;SM:San Marino;SN:Senegal;SO:Somalia;SR:Suriname;SS:South Sudan;ST:São Tomé and Príncipe;SV:El Salvador;SX:Sint Maarten;SY:Syria;SZ:Eswatini;"
    "TC:Turks and Caicos Islands;TD:Chad;TF:French Southern Territories;TG:Togo;TH:Thailand;TJ:Tajikistan;TK:Tokelau;TL:Timor-Leste;TM:Turkmenistan;TN:Tunisia;TO:Tonga;TR:Türkiye;TT:Trinidad and Tobago;"
    "TV:Tuvalu;TW:Taiwan;TZ:Tanzania;UA:Ukraine;UG:Uganda;UM:U.S. Minor Outlying Islands;US:United States;UY:Uruguay;UZ:Uzbekistan;VA:Vatican City;VC:Saint Vincent and the Grenadines;VE:Venezuela;"
    "VG:British Virgin Islands;VI:U.S. Virgin Islands;VN:Vietnam;VU:Vanuatu;WF:Wallis and Futuna;WS:Samoa;XK:Kosovo;YE:Yemen;YT:Mayotte;ZA:South Africa;ZM:Zambia;ZW:Zimbabwe")
COUNTRIES = dict(x.split(":", 1) for x in _COUNTRIES.split(";"))
FLOOD_LEVELS = {"standard": {"machine_new": 200, "machine_conns": 20000, "source_new": 100, "icmp": 50, "ban_min": 5},
                "strict": {"machine_new": 60, "machine_conns": 5000, "source_new": 30, "icmp": 10, "ban_min": 15}}
FLOOD_LABELS = {"machine_new": "New connections per machine", "machine_conns": "Open connections per machine", "source_new": "New connections per outside address", "icmp": "Pings per address", "ban_min": "Quarantine minutes"}
FLOOD_BOUNDS = {"machine_new": (10, 100_000), "machine_conns": (100, 500_000), "source_new": (5, 100_000), "icmp": (1, 10_000), "ban_min": (0, 1440)}


def default_threat() -> dict:
    return {"known": {"lists": [], "out": True, "in": True}, "geo": {"mode": "block", "codes": [], "out": True, "in": True}, "exempt": [],
            "flood": {"level": "off", **FLOOD_LEVELS["standard"]}}


def geo_file(code: str) -> str:
    return "cc-" + code.lower()


def threat_files(pol: dict) -> list[str]:
    """The downloaded files this policy needs (the lists of known-bad addresses, one per chosen country)."""
    t = pol["threat"]
    return sorted(set(t["known"]["lists"]) | {geo_file(c) for c in t["geo"]["codes"]})


def _clean_exempt(items, ids) -> list[str]:
    out = []
    for v in items or []:
        v = str(v or "").strip()
        if not v:
            continue
        if v in ids:
            c = v
        elif re.fullmatch(r"[\d.]+", v):
            c = host_ok(v)
        elif "-" in v:
            c = range_ok(v)
        elif "/" in v:
            c = network_ok(v)
        else:
            raise PolicyError(f"“{v[:40]}” is neither a saved address nor an address such as 203.0.113.7, 203.0.113.0/24 or 203.0.113.5-203.0.113.20.")
        if c not in out:
            out.append(c)
    if len(out) > LIMITS["exempt"]:
        raise PolicyError(f"Up to {LIMITS['exempt']} “never block” addresses are supported.")
    return out


def _clean_threat(t, ids: set) -> dict:
    t = t if isinstance(t, dict) else {}
    base = default_threat()
    k, g, f = (t.get(x) if isinstance(t.get(x), dict) else {} for x in ("known", "geo", "flood"))
    lists = []
    for x in k.get("lists") or []:
        if x not in THREAT_LISTS:
            raise PolicyError(f"“{str(x)[:30]}” is not a list of known-bad addresses.")
        if x not in lists:
            lists.append(x)
    known = {"lists": lists, "out": bool(k.get("out", True)), "in": bool(k.get("in", True))}
    codes = []
    for c in g.get("codes") or []:
        c = str(c).upper()
        if c not in COUNTRIES:
            raise PolicyError(f"“{c[:10]}” is not a country code.")
        if c not in codes:
            codes.append(c)
    mode = g.get("mode", "block")
    if mode not in ("block", "only"):
        raise PolicyError("Countries are either blocked, or the only ones allowed.")
    geo = {"mode": mode, "codes": sorted(codes), "out": bool(g.get("out", True)), "in": bool(g.get("in", True))}
    level = f.get("level", "off")
    if level not in ("off", "standard", "strict", "custom"):
        raise PolicyError("Flood protection is off, standard, strict or custom.")
    nums = dict(FLOOD_LEVELS["standard"])
    if level in FLOOD_LEVELS:
        nums = dict(FLOOD_LEVELS[level])
    else:
        for key, (lo, hi) in FLOOD_BOUNDS.items():
            raw = f.get(key, nums[key])
            try:
                n = int(raw)
            except (TypeError, ValueError):
                raise PolicyError("Flood limits are whole numbers.") from None
            if not lo <= n <= hi:
                raise PolicyError(f"“{FLOOD_LABELS[key]}” must be between {lo:,} and {hi:,}.")
            nums[key] = n
    return {"known": known, "geo": geo, "exempt": _clean_exempt(t.get("exempt", base["exempt"]), ids), "flood": {"level": level, **nums}}


# ---- VPN (WireGuard) ----------------------------------------------------------------------------------------------------
# Two kinds of tunnel, both of them ordinary zones to the rules: "VPN users" (people's own devices connecting from outside, one interface, one address each) and one zone per
# site-to-site tunnel (another office's network). Only public keys are kept in the policy. The server's own private keys are kept apart (fw/store.py), and a device's private key
# is shown once, when the device is made, and never stored.
VPN_ROUTES = ("split", "full")
PERSON_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{2,39}\Z")       # a person's sign-in name (accounts.NAME_RE)
KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=\Z")      # 32 bytes in base64: the last letter only carries two bits
SITE_RE = re.compile(r"^[a-z][a-z0-9]{0,9}\Z")                      # the tunnel interface is vs-<id>: 13 characters at most
VPN_PORT_MIN = 1024                                                  # below that the name and address services of the zones may be listening


def site_if(sid: str) -> str:
    return "vs-" + sid


def default_vpn() -> dict:
    return {"enabled": False, "port": 51820, "subnet": "10.99.0.0/24", "endpoint": "", "dns": [], "route": "split", "intra": "deny", "ping": True, "portal": True, "devices": [], "sites": []}


def vpn_zone_ids(pol) -> list[str]:
    v = pol.get("vpn") or {}
    return [VPN_ZONE] + [s["id"] for s in v.get("sites", [])]


def vpn_nets(pol, zid) -> list:
    """The networks that are on the far side of a VPN zone: the VPN's own address range, or a site's networks."""
    v = pol.get("vpn") or default_vpn()
    if zid == VPN_ZONE:
        return [ipaddress.ip_network(v["subnet"])]
    for s in v["sites"]:
        if s["id"] == zid:
            return [ipaddress.ip_network(n) for n in s["nets"]]
    return []


def key_ok(v, what="key") -> str:
    """A WireGuard key as `wg genkey` and `wg pubkey` print it: 32 bytes in base64 (44 characters ending in =)."""
    import base64
    k = str(v or "").strip()
    if not KEY_RE.match(k):
        raise PolicyError(f"The {what} is not a WireGuard key (44 characters ending in =).")
    raw = base64.b64decode(k, validate=True)
    if len(raw) != 32 or raw == bytes(32):
        raise PolicyError(f"The {what} is not a usable WireGuard key.")
    return k


def _vpn_port(v, what) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise PolicyError(f"{what} must be a number.") from None
    if not VPN_PORT_MIN <= n <= 65535:
        raise PolicyError(f"{what} must be between {VPN_PORT_MIN} and 65535 (the usual one is 51820).")
    return n


def _free_vpn_subnet(taken) -> ipaddress.IPv4Network:
    for c in ("10.99.0.0/24", "10.98.0.0/24", "10.97.0.0/24", "172.29.99.0/24", "172.28.99.0/24", "192.168.199.0/24", "192.168.198.0/24"):
        n = ipaddress.ip_network(c)
        if not any(n.overlaps(t) for t in taken):
            return n
    raise PolicyError("No free private network is left for the VPN. Choose one by hand.")


def _vpn_endpoint(v, with_port: bool) -> str:
    """Where to reach the server (a name or address; the port is added when needed) or, for a site, where to reach the other end (name or address, then a port)."""
    s = str(v or "").strip().lower()
    if not s:
        return ""
    host, port = s, ""
    if with_port:
        host, _, port = s.rpartition(":")
        if not host or not port.isdigit() or not 1 <= int(port) <= 65535:
            raise PolicyError(f"“{str(v)[:60]}” should look like vpn.example.com:51820 or 203.0.113.5:51820.")
        port = f":{int(port)}"
    if re.fullmatch(r"[\d.]+", host):
        host = host_ok(host)
    else:
        host = fqdn_ok(host)
    return host + port


def _clean_vpn(v, bridge_nets, bridge_ids) -> dict:
    v = v if isinstance(v, dict) else {}
    base = default_vpn()
    enabled = bool(v.get("enabled", False))
    port = _vpn_port(v.get("port", base["port"]), "The VPN port")
    net = ipaddress.ip_network(network_ok(v["subnet"])) if v.get("subnet") else _free_vpn_subnet(bridge_nets)       # an upgraded policy has none yet: pick one that is free
    if not (net.is_private or net in ipaddress.ip_network("100.64.0.0/10")) or not 16 <= net.prefixlen <= 28:
        raise PolicyError("The VPN's network is a private range between /16 and /28 in size, such as 10.99.0.0/24.")
    for other in bridge_nets:
        if net.overlaps(other):
            raise PolicyError(f"The VPN's network {net} overlaps the zone network {other}.")
    route, intra = v.get("route", "split"), v.get("intra", "deny")
    if route not in VPN_ROUTES:
        raise PolicyError("A device sends either only the networks it needs through the VPN, or everything.")
    if intra not in ("allow", "deny"):
        raise PolicyError("Devices either may or may not talk to each other.")
    dns = []
    for d in v.get("dns") or []:
        d = host_ok(d)
        if d not in dns:
            dns.append(d)
    if len(dns) > 3:
        raise PolicyError("Give at most three DNS servers for VPN devices.")
    server = next(net.hosts())
    devices, ids, keys, ips = [], set(), set(), set()
    for d in v.get("devices") or []:
        did = str(d.get("id") or "")
        if not ID_RE.match(did) or did in ids:
            raise PolicyError("A VPN device has an invalid id.")
        person = str(d.get("person") or "")
        if person and not PERSON_RE.match(person):
            raise PolicyError("A VPN device belongs to a person's sign-in name, or to nobody.")
        pub = key_ok(d.get("pub"), "device key")
        ip = ipaddress.ip_address(host_ok(d.get("ip")))
        if ip not in net or ip == server or ip == net.network_address or ip == net.broadcast_address:
            raise PolicyError("A VPN device's address is outside the VPN's network.")
        if pub in keys or str(ip) in ips:
            raise PolicyError("Two VPN devices share a key or an address.")
        try:
            made = int(d.get("created") or 0)
        except (TypeError, ValueError):
            made = 0
        ids.add(did); keys.add(pub); ips.add(str(ip))
        devices.append({"id": did, "name": _text(d.get("name"), "A device's name", 1, 40), "person": person, "pub": pub, "ip": str(ip), "enabled": bool(d.get("enabled", True)), "created": made})
    if len(devices) > LIMITS["vpn_devices"]:
        raise PolicyError(f"Up to {LIMITS['vpn_devices']} VPN devices are supported.")
    sites, sids, taken = [], set(), list(bridge_nets) + [net]
    for st in v.get("sites") or []:
        sid = str(st.get("id") or "")
        if not SITE_RE.match(sid) or sid in RESERVED or sid in bridge_ids or sid in sids:
            raise PolicyError("A site has an invalid short name (lowercase letters and digits, starting with a letter, up to 10 characters, not used by a zone).")
        pub = key_ok(st.get("pub"), "other site's public key")
        if pub in keys:
            raise PolicyError("Two VPN devices or sites share a key.")
        nets = []
        for n in st.get("nets") or []:
            n = ipaddress.ip_network(network_ok(n))
            if n in nets:
                continue                                                   # the same network said twice
            if not any(n.subnet_of(ipaddress.ip_network(p)) for p in PRIVATE_NETS):
                raise PolicyError(f"The site's network {n} is not a private network (10.x.x.x, 172.16-31.x.x, 192.168.x.x or 100.64-127.x.x).")
            for other in taken:
                if n.overlaps(other):
                    raise PolicyError(f"The site's network {n} overlaps {other}, which is already in use here. Two networks that share addresses cannot be joined without translating them.")
            nets.append(n)
            taken.append(n)                                                # later networks, here and at other sites, may not overlap this one
        if not nets:
            raise PolicyError("A site needs at least one network on its side.")
        if len(nets) > LIMITS["vpn_nets"]:
            raise PolicyError(f"A site can have up to {LIMITS['vpn_nets']} networks.")
        try:
            keep = int(st.get("keepalive", 25))
        except (TypeError, ValueError):
            raise PolicyError("The keep-alive is a number of seconds (0 = off).") from None
        if not 0 <= keep <= 120:
            raise PolicyError("The keep-alive is between 0 (off) and 120 seconds.")
        keys.add(pub); sids.add(sid)
        sites.append({"id": sid, "name": _text(st.get("name"), "A site's name", 1, 40), "enabled": bool(st.get("enabled", True)), "port": _vpn_port(st.get("port", base["port"] + 1), "The site's port"),
                      "endpoint": _vpn_endpoint(st.get("endpoint"), True), "pub": pub, "nets": [str(n) for n in nets], "keepalive": keep,
                      "note": _text(st.get("note"), "The note", 0, 200, allow_empty=True)})
    if len(sites) > LIMITS["vpn_sites"]:
        raise PolicyError(f"Up to {LIMITS['vpn_sites']} site-to-site tunnels are supported.")
    ports = [port] if enabled else []
    ports += [s["port"] for s in sites if s["enabled"]]
    if len(ports) != len(set(ports)):
        raise PolicyError("Each tunnel listens on its own UDP port: two of them share one.")
    return {"enabled": enabled, "port": port, "subnet": str(net), "endpoint": _vpn_endpoint(v.get("endpoint"), False), "dns": dns, "route": route, "intra": intra,
            "ping": bool(v.get("ping", True)), "portal": bool(v.get("portal", True)), "devices": devices, "sites": sites}
