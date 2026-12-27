"""Policy -> nftables. Pure functions: the same inputs always give the same ruleset, so the result can be tested, previewed and re-checked.

Inputs ("state"), all plain data so the root helper can rebuild exactly what the service built, instead of trusting text from it:
  policy    the validated policy (model.clean)
  machines  [{vid, name, zone, ip, mac, role}]  where each machine lives and who it belongs to (role may be "")
  roles     [{name, net}]                         each role's network profile (model.clean_role_net)
  fqdn      {"intranet.example.com": ["10.1.2.3"]}  what web names currently resolve to
  now       ISO time (the server's local time), used only to decide which scheduled rules are in force
  uplink    {"egress_if": "", "vpn_if": ""}

Two tables are produced.
  table inet vmosfw    traffic that crosses between zones, to/from the Internet and the local network, and to the server itself; plus NAT
  table bridge vmosfw  traffic inside one zone (machine to machine), and the guard that stops a machine pretending to be another one
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import re

from ..crypto import PolicyError
from . import model as M

LAN_NETS = M.PRIVATE_NETS + ["127.0.0.0/8", "0.0.0.0/8", "224.0.0.0/3"]     # "the local network" = private, loopback, multicast/reserved space
TIERS = {"manual": 1, "role": 2, "system": 3}


def tap_name(vid: str) -> str:
    return "vt" + vid


def mac_for(vid: str) -> str:
    h = hashlib.sha256(b"vmos-mac:" + vid.encode()).digest()
    return "52:54:00:%02x:%02x:%02x" % tuple(h[:3])


def slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-")[:30] or "x"


# ---- zones the machines live in --------------------------------------------------------------------------------------

RESOLVERS = 4


def zone_plan(z: dict) -> dict:
    """Where a zone's addresses go: the first usable address is the gateway (this server); machines get fixed addresses from a reserved band."""
    net = M.zone_net(z)
    hosts = list(net.hosts()) if net.num_addresses <= 4096 else None
    if hosts is None:
        raise PolicyError("A zone's network is too large.")
    gw = hosts[0]
    rest = hosts[1:]
    top = rest[-RESOLVERS:] if len(rest) > RESOLVERS * 2 else []   # the last addresses belong to name-filter resolvers (web filtering profiles)
    rest = rest[:len(rest) - len(top)]
    band = rest[9:] if len(rest) > 20 else rest                 # leave the first few addresses for equipment you add by hand
    return {"gateway": str(gw), "prefix": net.prefixlen, "netmask": str(net.netmask), "reserve": [str(h) for h in band], "resolvers": [str(h) for h in top],
            "broadcast": str(net.broadcast_address)}


def free_ip(z: dict, used) -> str | None:
    used = set(used)
    for ip in zone_plan(z)["reserve"]:
        if ip not in used:
            return ip
    return None


def zone_of_ip(pol: dict, ip) -> str | None:
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    for z in M.bridge_zones(pol):
        if a in M.zone_net(z):
            return z["id"]
    return None


# ---- schedules ---------------------------------------------------------------------------------------------------------

def schedule_active(sch: dict, now: dt.datetime) -> bool:
    """Windows list days (0 = Monday) and a start/end time. An end earlier than the start runs past midnight into the next day."""
    t = now.strftime("%H:%M")
    for w in sch["windows"]:
        a, b = w["start"], w["end"]
        if a < b:
            if now.weekday() in w["days"] and a <= t < b:
                return True
        else:
            if now.weekday() in w["days"] and t >= a:
                return True
            if (now.weekday() - 1) % 7 in w["days"] and t < b:
                return True
    return False


def next_schedule_change(pol: dict, now: dt.datetime) -> dt.datetime | None:
    """The soonest moment a schedule switches on or off (so the service can re-apply then). Looks up to a week ahead, one minute at a time."""
    if not pol["schedules"]:
        return None
    cur = {s["id"]: schedule_active(s, now) for s in pol["schedules"]}
    t = now.replace(second=0, microsecond=0)
    for _ in range(7 * 24 * 60 + 1):
        t += dt.timedelta(minutes=1)
        for s in pol["schedules"]:
            if schedule_active(s, t) != cur[s["id"]]:
                return t
    return None


# ---- addresses ---------------------------------------------------------------------------------------------------------

def resolve(pol: dict, ref: str, machines, zone: str | None, fqdn: dict, _depth=0) -> list:
    """The networks an address reference stands for right now. 'role:x', 'machine:id' and 'zone:id' are looked up live."""
    if ref in ("any", "", None):
        return [ipaddress.ip_network("0.0.0.0/0")]
    if _depth > 8:
        return []
    if ref.startswith("role:"):
        return [ipaddress.ip_network(m["ip"] + "/32") for m in machines if m.get("role") == ref[5:] and (zone in (None, "") or m["zone"] == zone)]
    if ref.startswith("machine:"):
        return [ipaddress.ip_network(m["ip"] + "/32") for m in machines if m["vid"] == ref[8:]]
    if ref.startswith("zone:"):
        z = M.by_id(pol["zones"], ref[5:])
        return [M.zone_net(z)] if z else M.vpn_nets(pol, ref[5:])
    if ref.startswith("vpn:"):                                                  # the devices one person has made (made by the role rules, or named in a rule the administrator wrote)
        return [ipaddress.ip_network(d["ip"] + "/32") for d in pol["vpn"]["devices"] if d["enabled"] and d["person"] == ref[4:]]
    a = M.by_id(pol["addresses"], ref)
    if not a:
        return []
    t = a["type"]
    if t == "host":
        return [ipaddress.ip_network(a["value"] + "/32")]
    if t == "network":
        return [ipaddress.ip_network(a["value"])]
    if t == "range":
        lo, hi = a["value"].split("-")
        return list(ipaddress.summarize_address_range(ipaddress.ip_address(lo), ipaddress.ip_address(hi)))
    if t == "fqdn":
        return [ipaddress.ip_network(i + "/32") for i in fqdn.get(a["value"], [])]
    out = []
    for m in a["members"]:
        out += resolve(pol, m, machines, zone, fqdn, _depth + 1)
    return out


def collapse(nets) -> list:
    return list(ipaddress.collapse_addresses(nets))


def single_ip(pol, ref, machines, fqdn) -> str:
    nets = collapse(resolve(pol, ref, machines, None, fqdn))
    if len(nets) != 1 or nets[0].num_addresses != 1:
        raise PolicyError("A port forward goes to one machine: pick a single address.")
    return str(nets[0].network_address)


# ---- the rules that are really in force -------------------------------------------------------------------------------

def role_rules(pol: dict, roles, machines=()) -> list[dict]:
    """What each role's profile means, written as ordinary rules (tier 2). Administrators see them but cannot edit them: change the role instead."""
    out = []
    bridges = {z["id"] for z in M.bridge_zones(pol)}

    def add(role, kind, name, sz, dz, **kw):
        base = {"id": f"role-{slug(role)}-{kind}", "name": name, "enabled": True, "src_zone": sz, "dst_zone": dz, "src": f"role:{role}", "dst": "any", "service": "all",
                "action": "allow", "log": False, "schedule": "", "comment": f"Made from the role “{role}”.", "origin": f"role:{role}", "tier": 2}
        base.update(kw)
        out.append(base)

    for r in roles:
        net = r.get("net") or {}
        z = net.get("zone")
        if not net or z not in bridges:
            continue
        name = r["name"]
        net_mode = net.get("internet", "inherit")
        if net_mode == "all":
            add(name, "net", f"Role {name}: full Internet", z, "wan", )
        elif net_mode == "web":
            add(name, "web", f"Role {name}: web only", z, "wan", service="web")
            add(name, "noweb", f"Role {name}: nothing else on the Internet", z, "wan", action="deny")
        elif net_mode == "none":
            add(name, "nonet", f"Role {name}: no Internet", z, "wan", action="deny")
        for i, g in enumerate(net.get("local") or []):
            add(name, f"lan{i}", f"Role {name}: reach {M.describe_address(pol, g['dst'])}", z, g.get("zone", "lan"), dst=g["dst"], service=g.get("service", "all"))
        peers = net.get("peers", "inherit")
        ref = f"role:{name}"
        if peers == "none":
            add(name, "p1", f"Role {name}: keep away from other machines", z, z, action="deny", dst="any")
            add(name, "p2", f"Role {name}: other machines keep away", z, z, action="deny", src="any", dst=ref)
        elif peers == "role":
            add(name, "p0", f"Role {name}: talk to each other", z, z, dst=ref)
            add(name, "p1", f"Role {name}: keep away from other machines", z, z, action="deny", dst="any")
            add(name, "p2", f"Role {name}: other machines keep away", z, z, action="deny", src="any", dst=ref)
        elif peers == "all":
            add(name, "p1", f"Role {name}: talk to anyone in the zone", z, z, dst="any")
            add(name, "p2", f"Role {name}: anyone may reach them", z, z, src="any", dst=ref)
        vpn_role_rules(pol, r, name, z, machines, add)
    return out


def vpn_role_rules(pol: dict, r: dict, name: str, zone: str, machines, add) -> None:
    """Remote access made from a role: the VPN devices of each person in the role may reach that person's own machine (or the whole zone), and may use the Internet
    through the server as the role allows. A person without a device, or whose device is switched off, gets nothing."""
    v = (r.get("net") or {}).get("vpn") or {}
    mode, inet = v.get("mode", "none"), v.get("internet", "none")
    if mode == "none" and inet == "none":
        return
    have = {d["person"] for d in pol["vpn"]["devices"] if d["enabled"] and d["person"]}
    for person in sorted(set(r.get("people") or [])):
        if person not in have:
            continue
        tag = hashlib.sha1(person.encode()).hexdigest()[:6]
        src = f"vpn:{person}"
        svc = v.get("service", "all")
        if mode == "zone":
            add(name, f"vpn-{tag}-zone", f"Role {name}: {person} reaches {M.zone_name(pol, zone)} by VPN", M.VPN_ZONE, zone, src=src, service=svc)
        elif mode == "own":
            for m in machines:
                if m.get("owner") == person:
                    add(name, f"vpn-{tag}-{m['vid'][:6]}", f"Role {name}: {person} reaches their own machine by VPN", M.VPN_ZONE, m["zone"], src=src, dst=f"machine:{m['vid']}", service=svc)
        if inet == "all":
            add(name, f"vpn-{tag}-net", f"Role {name}: {person} uses the Internet through the VPN", M.VPN_ZONE, "wan", src=src)
        elif inet == "web":
            add(name, f"vpn-{tag}-web", f"Role {name}: {person} browses the web through the VPN", M.VPN_ZONE, "wan", src=src, service="web")
            add(name, f"vpn-{tag}-noweb", f"Role {name}: {person} has nothing else on the Internet", M.VPN_ZONE, "wan", src=src, action="deny")


def nat_rules(pol: dict, machines, fqdn) -> list[dict]:
    """Each port forward needs a rule that lets the forwarded traffic through; it is made automatically (tier 3) so the two cannot disagree."""
    out = []
    for n in pol["nat"]:
        if n["kind"] != "dnat" or not n["enabled"] or not n.get("auto_rule", True):
            continue
        ip = single_ip(pol, n["to"], machines, fqdn)
        zone = zone_of_ip(pol, ip)
        if not zone:
            raise PolicyError(f"“{n['name']}”: that machine is not inside any zone.")
        ents = M.service_entries(pol, n["service"])
        over = [{"proto": e["proto"], "ports": str(n["to_port"])} for e in ents] if n.get("to_port") else None
        for iz in (("wan", "lan") if n["in_zone"] == "any" else (n["in_zone"],)):
            out.append({"id": f"nat-{n['id']}-{iz}", "name": f"Port forward: {n['name']}", "enabled": True, "src_zone": iz, "dst_zone": zone, "src": n.get("src", "any"), "dst": f"machine-ip:{ip}",
                        "service": n["service"], "entries": over, "action": "allow", "log": False, "schedule": "", "comment": "Made by the port forward.", "origin": f"nat:{n['id']}",
                        "tier": 3, "dnat_only": True})
    return out


def effective_rules(pol: dict, roles, machines, fqdn, now: dt.datetime | None = None) -> list[dict]:
    """Every rule in the order it is judged. Tier 1: the administrator's own, top to bottom (pinned first). Tier 2: made from roles. Tier 3: the built-in
    and port-forward rules. Anything not matched is denied. Rules whose schedule is off right now are left out (and the service re-applies when that changes)."""
    now = now or dt.datetime.now()
    sched = {s["id"]: s for s in pol["schedules"]}
    manual = [dict(r, tier=1) for r in pol["rules"] if r.get("origin") != "system"]
    manual.sort(key=lambda r: not r.get("pin"))
    system = [dict(r, tier=3) for r in pol["rules"] if r.get("origin") == "system"]
    rules = manual + role_rules(pol, roles, machines) + system + nat_rules(pol, machines, fqdn)
    out = []
    for i, r in enumerate(rules):
        if not r["enabled"]:
            continue
        if r.get("schedule") and not schedule_active(sched[r["schedule"]], now):
            continue
        out.append(dict(r, ord=i))
    return out


# ---- nftables text -----------------------------------------------------------------------------------------------------

class Tbl:
    """One table's named sets: each distinct list of networks is declared once."""

    def __init__(self):
        self.sets: dict[tuple, str] = {}
        self.n = 0

    def ref(self, nets) -> str:
        key = tuple(str(n) for n in collapse(nets))
        if key not in self.sets:
            self.n += 1
            self.sets[key] = f"s{self.n}"
        return "@" + self.sets[key]

    def decl(self) -> str:
        out = []
        for key, name in self.sets.items():
            el = f" elements = {{ {', '.join(key)} }};" if key else ""
            out.append(f"  set {name} {{ type ipv4_addr; flags interval;{el} }}")
        return "\n".join(out)


def _ports(txt: str) -> str:
    p = txt.split(",")
    return p[0] if len(p) == 1 else "{ " + ", ".join(p) + " }"


def svc_matches(entries, bridge=False) -> list[tuple[str, str]]:
    """[(nft match text, proto)] — one line per protocol entry. An 'any protocol' entry makes the whole service match everything."""
    if any(e["proto"] == "ip" for e in entries):
        return [("", "ip")]
    out = []
    for e in entries:
        if e["proto"] in ("tcp", "udp"):
            pre = f"ip protocol {e['proto']} " if bridge else ""
            out.append((f"{pre}{e['proto']} dport {_ports(e['ports'])}", e["proto"]))
        elif e["proto"] == "icmp":
            t = e.get("icmp", "any")
            out.append(("ip protocol icmp" if t == "any" else (f"ip protocol icmp icmp type {t}" if bridge else f"icmp type {t}"), "icmp"))
    return out


def _verdict(r, proto, bridge=False) -> str:
    a = r["action"]
    if a == "allow":
        return "accept"
    if a == "discard" or bridge:
        return "drop"
    return "reject with tcp reset" if proto == "tcp" else "reject with icmp type admin-prohibited"


def _cid(rule_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.:-]", "_", rule_id)[:60]


def rule_lines(pol, r, machines, fqdn, tb: Tbl, bridge=False) -> list[str]:
    """One or more nft rules (one per protocol entry) that express rule r."""
    pre = []
    for key, kw, zone in (("src", "saddr", r["src_zone"]), ("dst", "daddr", r["dst_zone"])):
        ref = r[key]
        if ref == "any":
            continue
        if ref.startswith("machine-ip:"):
            nets = [ipaddress.ip_network(ref[11:] + "/32")]
        else:
            nets = resolve(pol, ref, machines, zone if zone in {z["id"] for z in pol["zones"]} else None, fqdn)
        pre.append(f"ip {kw} {tb.ref(nets)}")
    if r.get("dnat_only") and not bridge:
        pre.append("ct status dnat")
    ents = r.get("entries") or M.service_entries(pol, r["service"])
    out = []
    for m, proto in svc_matches(ents, bridge):
        bits = pre + ([m] if m else [])
        if r.get("log"):
            bits.append(f'log prefix "vmosfw:{_cid(r["id"])}:{r["action"]} "')
        bits += ["counter", _verdict(r, proto, bridge), f'comment "{_cid(r["id"])}"']
        out.append(" ".join(bits))
    return out


def reply_lines(pol, r, machines, fqdn, tb: Tbl) -> list[str]:
    """Inside a zone there is no connection tracking to recognise replies (not every kernel offers it for bridges), so each allow rule also lets the answers back:
    the same two machines in the other direction, from the service's port, and for TCP only packets that already carry ACK (they cannot open a connection)."""
    pre = []
    for key, kw, zone in (("dst", "saddr", r["dst_zone"]), ("src", "daddr", r["src_zone"])):
        ref = r[key]
        if ref == "any":
            continue
        nets = [ipaddress.ip_network(ref[11:] + "/32")] if ref.startswith("machine-ip:") else resolve(pol, ref, machines, zone, fqdn)
        pre.append(f"ip {kw} {tb.ref(nets)}")
    icmp = "ip protocol icmp icmp type { echo-reply, destination-unreachable, time-exceeded }"
    seen, out = set(), []
    for e in r.get("entries") or M.service_entries(pol, r["service"]):
        if e["proto"] == "ip":
            ms = ["ip protocol tcp tcp flags & ack == ack", "ip protocol udp", icmp]
        elif e["proto"] == "tcp":
            ms = [f"ip protocol tcp tcp sport {_ports(e['ports'])} tcp flags & ack == ack"]
        elif e["proto"] == "udp":
            ms = [f"ip protocol udp udp sport {_ports(e['ports'])}"]
        else:
            ms = [icmp]
        for m in ms:
            if m not in seen:
                seen.add(m)
                out.append(" ".join(pre + [m, "counter", "accept", f'comment "{_cid(r["id"])}.reply"']))
    return out


def _cls_src(zid, zif):
    """zif: {zone id: interface name} for every zone that has an interface (machine zones, VPN users, site tunnels)."""
    if zid in zif:
        return f'iifname "{zif[zid]}"'
    return "iifname != @zone_ifs ip saddr " + ("" if zid == "lan" else "!= ") + "@lan_nets"


def _cls_dst(zid, zif):
    if zid in zif:
        return f'oifname "{zif[zid]}"'
    return "oifname != @zone_ifs ip daddr " + ("" if zid == "lan" else "!= ") + "@lan_nets"


VID_RE = re.compile(r"^[0-9a-f]{10}$")
MAC_RE = re.compile(r"^52:54:00:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}$")
ROLE_RE = re.compile(r"^[a-z][a-z0-9-]{1,29}$")
IF_RE = re.compile(r"^[A-Za-z0-9_.-]{0,15}$")


def bandwidth_for(pol: dict, m: dict) -> dict | None:
    """The speed limit that applies to one machine: its own, else its role's, else its zone's, else the general one. None means unlimited."""
    classes = {c["id"]: c for c in pol["bw_classes"]}
    by = {a["who"]: classes[a["class"]] for a in pol["bw_assign"] if a["class"] in classes}
    for who in (f"machine:{m['vid']}", f"role:{m.get('role')}" if m.get("role") else "", f"zone:{m['zone']}", "any"):
        if who and who in by:
            c = by[who]
            return {"class": c["id"], "name": c["name"], "down": c["down"], "up": c["up"], "from": who}
    return None


def filter_plan(pol: dict, machines: list, safe: dict, now: dt.datetime) -> dict:
    """Web filtering: which profile each machine uses (its own, else its role's, its zone's, or the general one), where each profile's name server listens in each
    zone (the zone's reserved top addresses, one per profile), and what each profile needs. Profile number n uses the n-th reserved address."""
    bridges = {z["id"]: z for z in M.bridge_zones(pol)}
    plans = {zid: zone_plan(z) for zid, z in bridges.items()}
    by_who = {w: (i, p) for i, p in enumerate(pol["web_profiles"]) for w in p["who"]}
    slot_of, zone_res, used = {}, {}, {}
    for m in machines:
        hit = next((by_who[w] for w in (f"machine:{m['vid']}", f"role:{m['role']}" if m["role"] else "", f"zone:{m['zone']}", "any") if w and w in by_who), None)
        if not hit:
            continue
        i, p = hit
        if not bridges[m["zone"]]["host"]["dns"] or i >= len(plans[m["zone"]]["resolvers"]):
            continue                                                       # a zone without the server's name service cannot be filtered
        slot_of[m["vid"]] = i + 1
        zone_res.setdefault(m["zone"], {})[i + 1] = plans[m["zone"]]["resolvers"][i]
        used.setdefault(i + 1, []).append(m)
    profiles = []
    for slot in sorted(used):
        p = pol["web_profiles"][slot - 1]
        sch = M.by_id(pol["schedules"], p["schedule"]) if p["schedule"] else None
        recs = [{"target": t, "ip": safe[t][0], "names": names} for t, names in M.WEB_SAFE.items() if p["safe"] and safe.get(t)]
        profiles.append({"id": p["id"], "slot": slot, "name": p["name"], "files": sorted({f for c in p["cats"] for f in M.WEB_CATS[c]["files"]}), "allow": p["allow"], "block": p["block"],
                          "safe": recs, "force": p["force"], "active": schedule_active(sch, now) if sch else True,
                          "resolvers": {zid: res[slot] for zid, res in zone_res.items() if slot in res}, "machines": [m["vid"] for m in used[slot]]})
    return {"profiles": profiles, "slot_of": slot_of, "zone_res": zone_res}


def check_state(state: dict) -> dict:
    """Everything the compiler takes, checked strictly: the root helper rebuilds the ruleset from this, so nothing unexpected may get through."""
    if not isinstance(state, dict):
        raise PolicyError("The firewall state is not valid.")
    pol = M.clean(state.get("policy") or {})
    zones = {z["id"]: z for z in M.bridge_zones(pol)}
    machines, vids, ips, macs = [], set(), set(), set()
    for m in state.get("machines") or []:
        vid, zone, ip, mac, role = str(m.get("vid")), str(m.get("zone")), str(m.get("ip")), str(m.get("mac")), str(m.get("role") or "")
        if not VID_RE.match(vid) or not MAC_RE.match(mac) or (role and not ROLE_RE.match(role)) or zone not in zones:
            raise PolicyError("A machine's network record is not valid.")
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            raise PolicyError("A machine's network address is not valid.") from None
        if a not in M.zone_net(zones[zone]) or ip == zone_plan(zones[zone])["gateway"] or a == M.zone_net(zones[zone]).network_address or a == M.zone_net(zones[zone]).broadcast_address:
            raise PolicyError("A machine's address is outside its zone.")
        if vid in vids or ip in ips or mac in macs:
            raise PolicyError("Two machines share a network identity.")
        vids.add(vid); ips.add(ip); macs.add(mac)
        owner = str(m.get("owner") or "")
        if owner and not M.PERSON_RE.match(owner):
            raise PolicyError("A machine's owner is not a valid sign-in name.")
        machines.append({"vid": vid, "zone": zone, "ip": ip, "mac": mac, "role": role, "owner": owner, "name": re.sub(r"[\x00-\x1f\x7f]", "", str(m.get("name") or vid))[:60]})
    roles = []
    for r in state.get("roles") or []:
        if not ROLE_RE.match(str(r.get("name"))):
            raise PolicyError("A role name is not valid.")
        people = [str(p) for p in (r.get("people") or [])[:500]]
        if any(not M.PERSON_RE.match(p) for p in people):
            raise PolicyError("A person's sign-in name is not valid.")
        roles.append({"name": r["name"], "net": M.clean_role_net(r.get("net"), pol), "people": people})
    fqdn = {}
    for k, v in (state.get("fqdn") or {}).items():
        fqdn[M.fqdn_ok(k)] = [M.host_ok(i) for i in list(v)[:64]]
    up = state.get("uplink") or {}
    for k in ("egress_if", "vpn_if"):
        if not IF_RE.match(str(up.get(k) or "")):
            raise PolicyError("An interface name is not valid.")
    safe = {}
    for k, v in (state.get("safe") or {}).items():
        if k not in M.WEB_SAFE:
            raise PolicyError("An unknown safe-search address was given.")
        ips = []
        for i in list(v)[:4]:
            try:
                a = ipaddress.IPv4Address(str(i))
            except ValueError:
                raise PolicyError("A safe-search address is not valid.") from None
            if not a.is_global:
                raise PolicyError("A safe-search address must be a public address.")
            ips.append(str(a))
        safe[k] = ips
    now = state.get("now") or dt.datetime.now().isoformat(timespec="seconds")
    try:
        dt.datetime.fromisoformat(now)
    except ValueError:
        raise PolicyError("The time is not valid.") from None
    try:
        web_port = int(up.get("web_port") or 8443)
    except (TypeError, ValueError):
        raise PolicyError("The web port is not valid.") from None
    if not 1 <= web_port <= 65535:
        raise PolicyError("The web port is not valid.")
    return {"policy": pol, "machines": machines, "roles": roles, "fqdn": fqdn, "safe": safe,
            "uplink": {"egress_if": str(up.get("egress_if") or ""), "vpn_if": str(up.get("vpn_if") or ""), "web_port": web_port}, "now": now}


def check_keys(raw) -> dict:
    """The server's own WireGuard private keys, as the helper receives them ({"access": key, "sites": {site id: key}}): only well-formed keys, only for ids that exist."""
    raw = raw if isinstance(raw, dict) else {}
    out = {"access": "", "sites": {}}
    if raw.get("access"):
        out["access"] = M.key_ok(raw["access"], "private key")
    for sid, k in (raw.get("sites") or {}).items():
        if not M.SITE_RE.match(str(sid)):
            raise PolicyError("A site key has an invalid id.")
        out["sites"][str(sid)] = M.key_ok(k, "private key")
    return out


# ---- VPN ---------------------------------------------------------------------------------------------------------------

def vpn_plan(pol: dict) -> dict:
    """Which WireGuard interfaces should exist, with their addresses, ports, peers and routes. No secrets: the private keys reach the helper separately."""
    v = pol["vpn"]
    access = None
    if v["enabled"]:
        net = ipaddress.ip_network(v["subnet"])
        access = {"id": "access", "ifname": M.VPN_IF, "address": f"{next(net.hosts())}/{net.prefixlen}", "port": v["port"],
                  "peers": [{"pub": d["pub"], "allowed": [d["ip"] + "/32"]} for d in v["devices"] if d["enabled"]], "routes": []}
    sites = [{"id": s["id"], "ifname": M.site_if(s["id"]), "address": "", "port": s["port"],
              "peers": [{"pub": s["pub"], "allowed": list(s["nets"]), "endpoint": s["endpoint"], "keepalive": s["keepalive"]}], "routes": list(s["nets"])} for s in v["sites"] if s["enabled"]]
    return {"access": access, "sites": sites}


# ---- threat blocking --------------------------------------------------------------------------------------------------
def threat_plan(pol: dict, machines, fqdn: dict) -> dict:
    """What threat blocking should do, without the (large) lists themselves: which downloaded lists, which directions, who is never blocked, how strict the flood limits are."""
    t = pol["threat"]
    ex = []
    for ref in t["exempt"] + list(pol["dns"]):                                  # the name servers machines are told to use are never blocked: nothing could look up an address without them
        if M.by_id(pol["addresses"], ref):
            ex += resolve(pol, ref, machines, None, fqdn)
        elif "-" in ref:
            lo, hi = ref.split("-")
            ex += list(ipaddress.summarize_address_range(ipaddress.ip_address(lo), ipaddress.ip_address(hi)))
        else:
            ex.append(ipaddress.ip_network(ref if "/" in ref else ref + "/32", strict=False))
    k, g, f = t["known"], t["geo"], t["flood"]
    known = {"files": list(k["lists"]), "out": k["out"], "in": k["in"]} if k["lists"] and (k["out"] or k["in"]) else None
    geo = {"mode": g["mode"], "files": [M.geo_file(c) for c in g["codes"]], "out": g["out"], "in": g["in"]} if g["codes"] and (g["out"] or g["in"]) else None
    flood = None if f["level"] == "off" else {key: f[key] for key in M.FLOOD_BOUNDS}
    vp = vpn_plan(pol)
    ifs = [M.bridge_name(z["id"]) for z in M.bridge_zones(pol)] + ([vp["access"]["ifname"]] if vp["access"] else []) + [s["ifname"] for s in vp["sites"]]
    return {"active": bool(known or geo or flood), "zone_ifs": ifs, "exempt": [str(n) for n in collapse(ex)],
            "known": known, "geo": geo, "flood": flood}


def _chunks(items, n=4000):
    items = list(items)
    for i in range(0, len(items), n):
        yield items[i:i + n]


def threat_script(plan: dict, known: list, geo: list, bans=()) -> str:
    """The nftables text of table `inet vmosthreat`. `known` and `geo` are the networks read from the downloaded lists (already checked and merged); `bans` are
    (address, seconds left) pairs carried over from the table being replaced, so a change of settings does not release a quarantined machine."""
    ifs = ", ".join(f'"{i}"' for i in plan["zone_ifs"])
    out = ["table inet vmosthreat", "delete table inet vmosthreat", "table inet vmosthreat {",
           f"  set zone_ifs {{ type ifname; {('elements = { ' + ifs + ' };') if ifs else ''} }}",
           f"  set bogons {{ type ipv4_addr; flags interval; elements = {{ {', '.join(M.RESERVED_NETS)} }}; }}",   # not "reserved": that is a keyword in newer nft and the whole ruleset is rejected
           "  set exempt { type ipv4_addr; flags interval; }"]
    adds = []
    if plan["exempt"]:
        adds += [f"add element inet vmosthreat exempt {{ {', '.join(c)} }}" for c in _chunks(plan["exempt"])]
    kn, gn = plan["known"], plan["geo"]
    use_known = bool(kn and known)
    only = bool(gn and gn["mode"] == "only")
    use_geo = bool(gn and geo)                                                  # in "only" mode a country list that has not arrived yet must not mean "everything is foreign"
    if use_known:
        out.append("  set bad { type ipv4_addr; flags interval; }")
        adds += [f"add element inet vmosthreat bad {{ {', '.join(c)} }}" for c in _chunks(known)]
    if use_geo:
        out.append("  set geo { type ipv4_addr; flags interval; }")
        adds += [f"add element inet vmosthreat geo {{ {', '.join(c)} }}" for c in _chunks(geo)]
    fl = plan["flood"]
    if fl:
        out.append("  set ban { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 5m; }")
        for nm in ("m_new", "m_icmp", "s_new", "s_icmp"):
            out.append(f"  set {nm} {{ type ipv4_addr; size 131072; flags dynamic,timeout; timeout 1m; }}")
        out.append("  set m_conns { type ipv4_addr; size 65535; flags dynamic; }")
        for ip, left in bans:
            try:
                ipaddress.IPv4Address(ip)
                adds.append(f"add element inet vmosthreat ban {{ {ip} timeout {max(1, int(left))}s }}")
            except (ValueError, TypeError):
                continue
    for d, src, tag in (("out", "daddr", "out"), ("in", "saddr", "in")):
        rules = [f"ip {src} @exempt return", f"ip {src} @bogons return"]
        if use_known and kn[d]:
            rules.append(f'ip {src} @bad counter drop comment "known-bad-{tag}"')
        if use_geo and gn[d]:
            rules.append(f'ip {src} {"!=" if only else ""} @geo counter drop comment "country-{tag}"'.replace("  ", " "))
        if len(rules) > 2:
            out.append(f"  chain block_{d} {{\n" + "\n".join("    " + r for r in rules) + "\n  }")
    fwd, inp = [], []
    if fl:
        bn = f"add @ban {{ ip saddr timeout {fl['ban_min']}m }} " if fl["ban_min"] else ""
        n = fl["machine_new"]; ic = fl["icmp"]; sn = fl["source_new"]
        fwd.append('ip saddr @ban counter drop comment "flood-quarantine"')
        inp.append('iifname @zone_ifs ip saddr != 0.0.0.0 ip saddr @ban counter drop comment "flood-quarantine"')
        out.append("  chain flood_out {\n"
                   f'    ct state new update @m_new {{ ip saddr limit rate over {n}/second burst {2 * n} packets }} {bn}counter drop comment "flood-machine-new"\n'
                   f'    ct state new add @m_conns {{ ip saddr ct count over {fl["machine_conns"]} }} counter drop comment "flood-machine-conns"\n'
                   f'    icmp type echo-request update @m_icmp {{ ip saddr limit rate over {ic}/second burst {2 * ic} packets }} counter drop comment "flood-machine-icmp"\n  }}')
        out.append("  chain flood_in {\n"
                   "    ip saddr @exempt return\n"
                   f'    ct state new update @s_new {{ ip saddr limit rate over {sn}/second burst {2 * sn} packets }} {bn}counter drop comment "flood-source-new"\n'
                   f'    icmp type echo-request update @s_icmp {{ ip saddr limit rate over {ic}/second burst {2 * ic} packets }} counter drop comment "flood-source-icmp"\n  }}')
        inp.append(f'iifname @zone_ifs ip saddr != 0.0.0.0 ct state new update @m_new {{ ip saddr limit rate over {n}/second burst {2 * n} packets }} {bn}counter drop comment "flood-machine-new"')
        inp.append(f'iifname @zone_ifs ip saddr != 0.0.0.0 icmp type echo-request update @m_icmp {{ ip saddr limit rate over {ic}/second burst {2 * ic} packets }} counter drop comment "flood-machine-icmp"')
    if any(k.startswith("  chain block_out") for k in out):
        fwd.append("iifname @zone_ifs oifname != @zone_ifs ct direction original jump block_out")
    if any(k.startswith("  chain block_in") for k in out):
        fwd.append("iifname != @zone_ifs oifname @zone_ifs ct direction original jump block_in")
    if fl:
        fwd.append("iifname @zone_ifs jump flood_out")
        fwd.append("iifname != @zone_ifs oifname @zone_ifs ct direction original jump flood_in")
    out.append("  chain t_forward {\n    type filter hook forward priority -30; policy accept;\n" + "\n".join("    " + r for r in fwd) + "\n  }")
    out.append("  chain t_input {\n    type filter hook input priority -30; policy accept;\n" + "\n".join("    " + r for r in inp) + "\n  }")
    out.append("}")
    return "\n".join(out) + "\n" + "\n".join(adds) + ("\n" if adds else "")


def build(state: dict) -> dict:
    """The whole thing. Returns {"nft": text, "zones": [...], "rules": [...], "dns": [...]}"""
    state = check_state(state)
    pol = state["policy"]
    machines, roles, fqdn, up = state["machines"], state["roles"], state["fqdn"], state["uplink"]
    now = dt.datetime.fromisoformat(state["now"])
    rules = effective_rules(pol, roles, machines, fqdn, now)
    bridges = {z["id"]: z for z in M.bridge_zones(pol)}
    fplan = filter_plan(pol, machines, state["safe"], now)
    vplan = vpn_plan(pol)
    ifz = {}                                                                # zones that are one interface (VPN users, a site tunnel) rather than a bridge of machines
    if vplan["access"]:
        ifz[M.VPN_ZONE] = {"if": M.VPN_IF, "intra": pol["vpn"]["intra"], "gw": vplan["access"]["address"].split("/")[0], "ping": pol["vpn"]["ping"], "portal": pol["vpn"]["portal"]}
    for st in vplan["sites"]:
        ifz[st["id"]] = {"if": st["ifname"], "intra": "deny", "gw": "", "ping": False, "portal": False}
    zif = {zid: M.bridge_name(zid) for zid in bridges} | {zid: i["if"] for zid, i in ifz.items()}
    izones = M.vpn_zone_ids(pol)
    inet, brd = Tbl(), Tbl()
    lines_fwd, chains = [], {}
    # per-pair chains of the inet table
    for r in rules:
        sz, dz = r["src_zone"], r["dst_zone"]
        if sz == dz and sz in bridges:
            continue                                   # inside one zone: the bridge table
        if sz not in zif and dz not in zif:
            continue                                   # nothing of ours is involved
        if (sz in izones and sz not in zif) or (dz in izones and dz not in zif):
            continue                                   # a tunnel that is switched off has no interface, so nothing can come from it or go to it
        if sz in zif and dz == "host":
            key = f"hin_{sz}"
        else:
            key = f"z_{sz}__{dz}"
        chains.setdefault(key, []).extend(rule_lines(pol, r, machines, fqdn, inet))
    # forward chain
    same = [f'    iifname "{M.bridge_name(z)}" oifname "{M.bridge_name(z)}" accept comment "same-zone"' for z in bridges]     # machine to machine inside a zone is judged in the bridge table (a kernel with br_netfilter also shows it here)
    same += [f'    iifname "{i["if"]}" oifname "{i["if"]}" accept comment "same-zone"' for i in ifz.values() if i["intra"] == "allow"]     # devices that may talk to each other (they are routed here, not bridged)
    fw = ["    ct state established,related accept", *same, "    ct state invalid counter drop comment \"invalid\"",
          "    iifname @zone_ifs meta nfproto ipv6 counter drop", "    oifname @zone_ifs meta nfproto ipv6 counter drop"]
    if up.get("vpn_if"):
        fw.append(f'    iifname @zone_ifs oifname != @zone_ifs oifname != "{up["vpn_if"]}" counter drop comment "vpn-killswitch"')
    forced = [m for m in machines if m["vid"] in fplan["slot_of"] and pol["web_profiles"][fplan["slot_of"][m["vid"]] - 1]["force"]]
    for m in forced:                                                        # a machine under a forcing profile may not use encrypted DNS (DoT/DoQ) to get round its filter
        fw.append(f'    iifname "{M.bridge_name(m["zone"])}" ip saddr {m["ip"]} meta l4proto {{ tcp, udp }} th dport 853 counter drop comment "filter-dot"')
    fw.append("    iifname @zone_ifs ip daddr . meta l4proto . th dport @windows counter accept comment \"window\"")
    ext = ["wan", "lan"]
    for s in list(zif) + ext:
        for d in list(zif) + ext:
            if (s == d and s not in ifz) or (s in ext and d in ext):
                continue
            ck = f"z_{s}__{d}"
            if ck in chains:
                fw.append(f"    {_cls_src(s, zif)} {_cls_dst(d, zif)} jump {ck}")
    fw.append('    iifname @zone_ifs counter drop comment "default-deny"')
    fw.append('    oifname @zone_ifs counter drop comment "default-deny-in"')
    # input chain (traffic to this server)
    inp = ["    ct state established,related accept", "    ct state invalid counter drop comment \"invalid\"", "    meta nfproto ipv6 counter drop"]
    host_chains = []
    plans = {}
    for zid, z in bridges.items():
        pl = plans[zid] = zone_plan(z)
        b = M.bridge_name(zid)
        inp.append(f'    iifname "{b}" jump hin_{zid}')
        dnsto = ", ".join([pl["gateway"], *fplan["zone_res"].get(zid, {}).values()])
        hc = [f'    ip daddr {{ {pl["gateway"]}, 255.255.255.255 }} udp sport 68 udp dport 67 counter accept comment "host-dhcp"' if z["host"]["dhcp"] else None,
              f'    ip daddr {{ {dnsto} }} udp dport 53 counter accept comment "host-dns"' if z["host"]["dns"] else None,
              f'    ip daddr {{ {dnsto} }} tcp dport 53 counter accept comment "host-dns"' if z["host"]["dns"] else None,
              f'    ip daddr {pl["gateway"]} icmp type echo-request counter accept comment "host-ping"' if z["host"]["ping"] else None]
        hc = [x for x in hc if x] + ["    " + ln for ln in chains.pop(f"hin_{zid}", [])] + ['    counter drop comment "default-deny-host"']
        host_chains.append(f"  chain hin_{zid} {{\n" + "\n".join(hc) + "\n  }")
    for zid, i in ifz.items():
        inp.append(f'    iifname "{i["if"]}" jump hin_{zid}')
        hc = [f'    ip daddr {i["gw"]} icmp type echo-request counter accept comment "host-ping"' if i["ping"] else None,
              f'    tcp dport {up["web_port"]} counter accept comment "host-portal"' if i["portal"] else None]                         # people on the VPN may open the VMOS sign-in page
        hc = [x for x in hc if x] + ["    " + ln for ln in chains.pop(f"hin_{zid}", [])] + ['    counter drop comment "default-deny-host"']
        host_chains.append(f"  chain hin_{zid} {{\n" + "\n".join(hc) + "\n  }")
    # NAT
    pre, post = [], []
    egress = f'oifname "{up["vpn_if"]}"' if up.get("vpn_if") else (f'oifname "{up["egress_if"]}"' if up.get("egress_if") else "oifname != @zone_ifs")
    for n in pol["nat"]:
        if not n["enabled"]:
            continue
        cid = _cid(n["id"])
        if n["kind"] in ("masquerade", "snat"):
            if n["src_zone"] not in bridges:
                continue
            nets = [M.zone_net(bridges[n["src_zone"]])] if n["src"] == "any" else resolve(pol, n["src"], machines, n["src_zone"], fqdn)
            act = "masquerade" if n["kind"] == "masquerade" else f"snat ip to {n['to_ip']}"
            post.append(f'    iifname "{M.bridge_name(n["src_zone"])}" {egress} ip saddr {inet.ref(nets)} counter {act} comment "{cid}"')
        else:
            ip = single_ip(pol, n["to"], machines, fqdn)
            tgt = ip + (f":{n['to_port']}" if n.get("to_port") else "")
            for iz in (("wan", "lan") if n["in_zone"] == "any" else (n["in_zone"],)):
                cls = "iifname != @zone_ifs ip saddr " + ("" if iz == "lan" else "!= ") + "@lan_nets"
                src = "" if n.get("src", "any") == "any" else f" ip saddr {inet.ref(resolve(pol, n['src'], machines, None, fqdn))}"
                for m, proto in svc_matches(M.service_entries(pol, n["service"])):
                    pre.append(f'    {cls}{src} fib daddr type local {m} counter dnat ip to {tgt} comment "{cid}"')
    if M.VPN_ZONE in ifz:                                                   # people on the VPN who may use the Internet leave from the server's own address
        post.append(f'    iifname "{M.VPN_IF}" {egress} ip saddr {pol["vpn"]["subnet"]} counter masquerade comment "vpn-masq"')
    for m in forced:                                                        # whatever name server such a machine asks, its own profile's server answers
        res = fplan["zone_res"][m["zone"]][fplan["slot_of"][m["vid"]]]
        pre.append(f'    iifname "{M.bridge_name(m["zone"])}" ip saddr {m["ip"]} ip daddr != {res} meta l4proto {{ tcp, udp }} th dport 53 counter dnat ip to {res} comment "filter-dns"')
    zone_ifs = ", ".join(f'"{n}"' for n in zif.values())
    lan = ", ".join(LAN_NETS)
    pair_chains = "\n".join(f"  chain {k} {{\n" + "\n".join("    " + ln for ln in v) + "\n  }" for k, v in chains.items())
    inet_txt = f"""table inet vmosfw
delete table inet vmosfw
table inet vmosfw {{
  set zone_ifs {{ type ifname; {('elements = { ' + zone_ifs + ' };') if zone_ifs else ''} }}
  set lan_nets {{ type ipv4_addr; flags interval; elements = {{ {lan} }}; }}
  set windows {{ type ipv4_addr . inet_proto . inet_service; flags timeout; }}
{inet.decl()}
  chain input {{
    type filter hook input priority -10; policy accept;
    iifname @zone_ifs jump host_in
  }}
  chain host_in {{
{chr(10).join(inp)}
    counter drop comment "default-deny-host"
  }}
{chr(10).join(host_chains)}
  chain forward {{
    type filter hook forward priority -10; policy accept;
{chr(10).join(fw)}
  }}
{pair_chains}
  chain prerouting {{
    type nat hook prerouting priority dstnat; policy accept;
{chr(10).join(pre)}
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
{chr(10).join(post)}
  }}
}}
"""
    # bridge table: traffic inside a zone, and impersonation guard
    pr, intra = [], {}
    pr.append('    iifname "vt*" ether type ip6 counter drop comment "no-ipv6"')
    for zid, z in bridges.items():
        mine = [r for r in rules if r["src_zone"] == zid and r["dst_zone"] == zid]
        ch = ['ether type arp counter accept comment "arp"'] if (z["intra"] == "deny" and any(r["action"] == "allow" for r in mine)) else []   # machines must find each other's address before an allowed connection can start
        ch += [ln for r in mine if r["action"] == "allow" for ln in reply_lines(pol, r, machines, fqdn, brd)]
        ch += [ln for r in mine for ln in rule_lines(pol, r, machines, fqdn, brd, bridge=True)]
        ch.append('counter ' + ("accept" if z["intra"] == "allow" else "drop") + ' comment "zone-default"')
        intra[zid] = ch
        if z.get("lock", True):
            for m in machines:
                if m["zone"] != zid:
                    continue
                t = tap_name(m["vid"])
                pr.append(f'    iifname "{t}" ether saddr != {m["mac"]} counter drop comment "spoof-mac"')
                pr.append(f'    iifname "{t}" ether type arp arp saddr ip != {{ 0.0.0.0, {m["ip"]} }} counter drop comment "spoof-arp"')
                pr.append(f'    iifname "{t}" ip saddr != {{ 0.0.0.0, {m["ip"]} }} counter drop comment "spoof-ip"')
    limits = []
    for m in machines:
        bw = bandwidth_for(pol, m)
        if not bw:
            continue
        limits.append({"vid": m["vid"], "ifname": tap_name(m["vid"]), "name": bw["name"], "down": bw["down"], "up": bw["up"], "from": bw["from"]})
        if bw["up"]:
            bps = bw["up"] * 125                                                    # kbit/s -> bytes/s
            pr.append(f'    iifname "{tap_name(m["vid"])}" limit rate over {bps} bytes/second burst {max(32768, bps // 4)} bytes counter drop comment "limit-up-{m["vid"]}"')
    taps = {zid: [tap_name(m["vid"]) for m in machines if m["zone"] == zid] for zid in bridges}
    tapsets = "\n".join(f'  set taps_{zid} {{ type ifname; elements = {{ {", ".join(chr(34) + t + chr(34) for t in ts)} }}; }}' for zid, ts in taps.items() if ts)
    fwd = ['    ether type ip6 drop'] + [f'    iifname @taps_{zid} jump intra_{zid}' for zid in bridges if taps[zid]]
    brd_txt = f"""table bridge vmosfw
delete table bridge vmosfw
table bridge vmosfw {{
{brd.decl()}
{tapsets}
  chain prerouting {{
    type filter hook prerouting priority -300; policy accept;
{chr(10).join(pr)}
  }}
  chain forward {{
    type filter hook forward priority -200; policy accept;
{chr(10).join(fwd)}
  }}
{chr(10).join(f"  chain intra_{z} {{" + chr(10) + chr(10).join("    " + ln for ln in v) + chr(10) + "  }" for z, v in intra.items())}
}}
"""
    legacy = "table inet vmos\ndelete table inet vmos\n"
    zones = []
    for zid, z in bridges.items():
        pl = plans[zid]
        zones.append({"id": zid, "name": z["name"], "bridge": M.bridge_name(zid), "gateway": pl["gateway"], "prefix": pl["prefix"], "netmask": pl["netmask"], "dhcp": z["dhcp"],
                      "host": z["host"], "resolvers": {str(k): v for k, v in fplan["zone_res"].get(zid, {}).items()},
                      "reservations": [{"mac": m["mac"], "ip": m["ip"], "slot": fplan["slot_of"].get(m["vid"], 0), "name": re.sub(r"[^a-z0-9-]", "-", m["name"].lower())[:30].strip("-") or m["vid"]}
                                       for m in machines if m["zone"] == zid]})
    return {"nft": legacy + inet_txt + brd_txt, "zones": zones, "dns": pol["dns"], "names": {"local": pol["names_local"], "forward": pol["names_forward"]}, "limits": limits, "filter": fplan["profiles"], "threat": threat_plan(pol, machines, fqdn), "vpn": vplan, "rules": rules, "policy": pol}
