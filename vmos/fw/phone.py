"""The door in the firewall for the VMOS phone app.

Phones reach VMOS through the Tailscale network, which arrives on the interface tailscale0. This small table of its own (so that no other firewall change ever touches it)
says who may use the VMOS web port on that interface:

  inbound   only the Tailscale address of an enrolled phone may open a connection to the VMOS port; every other address on the Tailscale network is dropped,
            and so is everything over IPv6 (a phone's address is IPv4)
  outbound  the server only answers on the VMOS port towards those same addresses

One more list, "enrolling", exists only while a QR code is waiting to be scanned: the Tailscale addresses of the administrator's own Android phones, so that a phone that is not
paired yet can open the install page and pair. It is the same door, the same port and still only those addresses; the control service empties it as soon as no QR code is waiting.

It touches nothing but TCP traffic on that one port of that one interface: other things the server offers over Tailscale (SSH, say) are left as they are.
The control service sends this as structured data and the root helper builds the text here, so nothing a person typed ever reaches nft.
"""
from __future__ import annotations

import ipaddress
import re

from ..crypto import PolicyError

TABLE = "vmos_phone"
IF_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}\Z")
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}\Z")
TAILNET = ipaddress.ip_network("100.64.0.0/10")
MAX_DEVICES = 50
MAX_ENROLLING = 20
DEFAULT_IF = "tailscale0"


def check(plan, web_port: int = 8443) -> dict:
    """The plan as the helper will use it, or PolicyError. plan: {"if": "tailscale0", "port": 8443, "devices": [{"id": ..., "ip": "100.x.y.z"}], "enrolling": ["100.x.y.z"]}"""
    if not isinstance(plan, dict):
        raise PolicyError("The phone firewall plan is not valid.")
    ifname = str(plan.get("if") or DEFAULT_IF)
    if not IF_RE.match(ifname):
        raise PolicyError("The Tailscale interface name is not valid.")
    try:
        port = int(plan.get("port") or web_port)
    except (TypeError, ValueError):
        raise PolicyError("The VMOS port is not valid.") from None
    if not 1 <= port <= 65535:
        raise PolicyError("The VMOS port is not valid.")
    devices, seen = [], set()
    for d in list(plan.get("devices") or [])[:MAX_DEVICES + 1]:
        if not isinstance(d, dict) or not ID_RE.match(str(d.get("id") or "")):
            raise PolicyError("A phone's record is not valid.")
        try:
            ip = ipaddress.IPv4Address(str(d.get("ip")))
        except ValueError:
            raise PolicyError("A phone's Tailscale address is not valid.") from None
        if ip not in TAILNET:
            raise PolicyError("A phone's address is not a Tailscale address.")
        if str(ip) in seen:
            continue
        seen.add(str(ip))
        devices.append({"id": str(d["id"]), "ip": str(ip)})
    if len(devices) > MAX_DEVICES:
        raise PolicyError("There are more phones than VMOS allows.")
    enrolling = []
    for x in list(plan.get("enrolling") or [])[:MAX_ENROLLING + 1]:
        try:
            ip = ipaddress.IPv4Address(str(x))
        except ValueError:
            raise PolicyError("A Tailscale address for the install window is not valid.") from None
        if ip not in TAILNET:
            raise PolicyError("An address for the install window is not a Tailscale address.")
        if str(ip) not in seen and str(ip) not in enrolling:
            enrolling.append(str(ip))
    if len(enrolling) > MAX_ENROLLING:
        raise PolicyError("There are more phones waiting to pair than VMOS allows.")
    return {"if": ifname, "port": port, "devices": devices, "enrolling": enrolling}


def remove_text() -> str:
    """Take the table away (also fine when there is none)."""
    return f"add table inet {TABLE}\ndelete table inet {TABLE}\n"


def ruleset(plan: dict) -> str:
    """nft text for a checked plan. Replaces the table whole, in one step."""
    p = check(plan)
    ifn, port = p["if"], p["port"]
    ips = ", ".join([d["ip"] for d in p["devices"]] + p["enrolling"])
    lines = [remove_text().rstrip("\n"), f"table inet {TABLE} {{", "  set phones4 {", "    type ipv4_addr"]
    if ips:
        lines.append(f"    elements = {{ {ips} }}")
    lines += ["  }", "  chain input {", "    type filter hook input priority -10; policy accept;",
              f'    iifname "{ifn}" meta nfproto ipv6 tcp dport {port} counter drop comment "phone-in-v6"',
              f'    iifname "{ifn}" meta nfproto ipv4 tcp dport {port} ip saddr != @phones4 counter drop comment "phone-in"',
              "  }", "  chain output {", "    type filter hook output priority -10; policy accept;",
              f'    oifname "{ifn}" meta nfproto ipv6 tcp sport {port} counter drop comment "phone-out-v6"',
              f'    oifname "{ifn}" meta nfproto ipv4 tcp sport {port} ip daddr != @phones4 counter drop comment "phone-out"',
              "  }", "}"]
    return "\n".join(lines) + "\n"
