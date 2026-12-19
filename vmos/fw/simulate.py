"""'Test a connection': ask the firewall what would happen to one new connection, using the same rule order the compiled ruleset uses.
The traffic tests in tests/test_fw_traffic.py send real packets through real nftables and require this to agree with what the kernel does."""
from __future__ import annotations

import datetime as dt
import ipaddress

from ..crypto import PolicyError
from . import compile as C
from . import model as M


def classify(pol: dict, machines, ip: str):
    """(zone id, note) for an address: a machine's own zone, 'host' for a zone's gateway, else the local network or the Internet."""
    a = ipaddress.ip_address(ip)
    for z in M.bridge_zones(pol):
        if str(a) == C.zone_plan(z)["gateway"]:
            return "host", z["id"]
    for z in M.bridge_zones(pol):
        if a in M.zone_net(z):
            return z["id"], ""
    vp = C.vpn_plan(pol)
    if vp["access"]:
        if str(a) == vp["access"]["address"].split("/")[0]:
            return "host", M.VPN_ZONE
        if a in M.vpn_nets(pol, M.VPN_ZONE)[0]:
            return M.VPN_ZONE, ""
    for st in vp["sites"]:
        if any(a in n for n in M.vpn_nets(pol, st["id"])):
            return st["id"], ""
    if any(a in ipaddress.ip_network(n) for n in C.LAN_NETS):
        return "lan", ""
    return "wan", ""


def _in(nets, ip) -> bool:
    a = ipaddress.ip_address(ip)
    return any(a in n for n in nets)


def _svc_hit(entries, proto, port, icmp) -> bool:
    for e in entries:
        if e["proto"] == "ip":
            return True
        if e["proto"] != proto:
            continue
        if proto == "icmp":
            if e.get("icmp", "any") in ("any", icmp or "echo-request"):
                return True
            continue
        for p in e["ports"].split(","):
            lo, _, hi = p.partition("-")
            if int(lo) <= int(port) <= int(hi or lo):
                return True
    return False


def _rule_hit(pol, r, machines, fqdn, src, dst, proto, port, icmp) -> bool:
    for key, ip, zone in (("src", src, r["src_zone"]), ("dst", dst, r["dst_zone"])):
        ref = r[key]
        if ref == "any":
            continue
        if ref.startswith("machine-ip:"):
            nets = [ipaddress.ip_network(ref[11:] + "/32")]
        else:
            nets = C.resolve(pol, ref, machines, zone if zone in {z["id"] for z in pol["zones"]} else None, fqdn)
        if not _in(nets, ip):
            return False
    ents = r.get("entries") or M.service_entries(pol, r["service"])
    return _svc_hit(ents, proto, port, icmp)


def evaluate(state: dict, src: str, dst: str, proto: str = "tcp", port: int | None = None, icmp: str = "echo-request") -> dict:
    """What happens to a new connection from src to dst? proto is tcp, udp or icmp. Returns {allowed, verdict, rule, text, path, src_zone, dst_zone, nat}."""
    pol = M.clean(state["policy"])
    machines, roles, fqdn = state.get("machines") or [], state.get("roles") or [], state.get("fqdn") or {}
    now = dt.datetime.fromisoformat(state["now"]) if state.get("now") else dt.datetime.now()
    def ip_of(v):
        if v.startswith("machine:"):
            m = next((m for m in machines if m["vid"] == v[8:]), None)
            if not m:
                raise PolicyError("That machine has no network address yet.")
            return m["ip"]
        return v

    src, dst = ip_of(src), ip_of(dst)
    try:
        ipaddress.ip_address(src); ipaddress.ip_address(dst)
    except ValueError:
        raise PolicyError("Give IPv4 addresses (or pick machines).") from None
    if proto in ("tcp", "udp") and not (port and 0 < int(port) < 65536):
        raise PolicyError("Give a port from 1 to 65535.")
    rules = C.effective_rules(pol, roles, machines, fqdn, now)
    sz, sn = classify(pol, machines, src)
    dz, dn = classify(pol, machines, dst)
    out = {"src_zone": sz, "dst_zone": dz, "nat": None, "rule": None, "allowed": False, "verdict": "discard", "path": "forward"}

    def finish(rule, how, text):
        out.update(rule=rule, verdict=how, allowed=(how == "allow"), text=text)
        return out

    # a port forward changes the destination before the rules look at it
    if sz in ("wan", "lan") and dz in ("wan", "lan"):
        for n in pol["nat"]:
            if n["kind"] != "dnat" or not n["enabled"] or n["in_zone"] not in (sz, "any"):
                continue
            if not _svc_hit(M.service_entries(pol, n["service"]), proto, port, icmp):
                continue
            if n.get("src", "any") != "any" and not _in(C.resolve(pol, n["src"], machines, None, fqdn), src):
                continue
            tgt = C.single_ip(pol, n["to"], machines, fqdn)
            out["nat"] = f"{n['name']}: {dst}:{port} is forwarded to {tgt}" + (f":{n['to_port']}" if n.get("to_port") else "")
            dst, port = tgt, (n.get("to_port") or port)
            dz, dn = classify(pol, machines, dst)
            break
        else:
            out["path"] = "outside"
            return finish(None, "discard", "This traffic is not for the machines: nothing here forwards it, so Yado One's firewall never sees it.")
    if sz == "host":
        return finish(None, "allow", "Traffic from the server itself is not filtered.")
    if sz == dz and sz not in ("wan", "lan", "host"):
        out["path"] = "zone"
        z = M.by_id(pol["zones"], sz) or {"name": M.zone_name(pol, sz), "intra": pol["vpn"]["intra"] if sz == M.VPN_ZONE else "deny"}
        for r in rules:
            if r["src_zone"] == sz and r["dst_zone"] == sz and _rule_hit(pol, r, machines, fqdn, src, dst, proto, port, icmp):
                how = "allow" if r["action"] == "allow" else "discard"
                return finish(r, how, f"Rule “{r['name']}” {'lets it through' if how == 'allow' else 'stops it'}.")
        how = "allow" if z["intra"] == "allow" else "discard"
        return finish(None, how, f"{'Machines' if M.by_id(pol['zones'], sz) else 'Devices'} in {z['name']} {'may' if how == 'allow' else 'may not'} talk to each other (the zone's setting).")
    if sz in ("wan", "lan") and dz in ("wan", "lan"):
        return finish(None, "discard", "Not for the machines.")
    if dz == "host":
        out["path"] = "host"
        z = M.by_id(pol["zones"], dn)
        if sz == dn and z is None:                                       # the server's address on the VPN
            v = pol["vpn"]
            if v["ping"] and proto == "icmp" and icmp == "echo-request":
                return finish(None, "allow", "Devices on the VPN may ping the server.")
            if v["portal"] and proto == "tcp" and port == int((state.get("uplink") or {}).get("web_port") or 8443):
                return finish(None, "allow", "People on the VPN may open the Yado One sign-in page.")
        elif sz == dn:
            h = z["host"]
            if h["dhcp"] and proto == "udp" and port == 67:
                return finish(None, "allow", "Machines in this zone may ask the server for an address.")
            if h["dns"] and port == 53 and proto in ("tcp", "udp"):
                return finish(None, "allow", "Machines in this zone may use the server's name lookup.")
            if h["ping"] and proto == "icmp" and icmp == "echo-request":
                return finish(None, "allow", "Machines in this zone may ping the server.")
        elif sz in M.zone_ids(pol):
            pass
        for r in rules:
            if r["src_zone"] == sz and r["dst_zone"] == "host" and _rule_hit(pol, r, machines, fqdn, src, dst, proto, port, icmp):
                how = "allow" if r["action"] == "allow" else "discard"
                return finish(r, how, f"Rule “{r['name']}” {'lets it through' if how == 'allow' else 'stops it'}.")
        return finish(None, "discard", "Nothing lets this zone reach the Yado One server itself, so it is dropped.")
    for r in rules:
        if r["src_zone"] == sz and r["dst_zone"] == dz and _rule_hit(pol, r, machines, fqdn, src, dst, proto, port, icmp):
            how = {"allow": "allow", "deny": "deny", "discard": "discard"}[r["action"]]
            return finish(r, how, f"Rule “{r['name']}” " + {"allow": "lets it through.", "deny": "blocks it and tells the sender.", "discard": "silently drops it."}[how])
    return finish(None, "discard", f"No rule allows traffic from {M.zone_name(pol, sz)} to {M.zone_name(pol, dz)}, so it is dropped (the default).")
