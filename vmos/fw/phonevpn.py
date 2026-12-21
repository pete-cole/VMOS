"""The VMOS side of the "Connect to Yado One VPN" phone app, and its door in the firewall.

A phone using the VPN app reaches VMOS through a WireGuard tunnel that ends here, on an interface of its own (vmoshub0). The tunnel's packets come through the cloud hub, which only
relays them and cannot read them (see hub.py): this server dials out to the hub, so nothing is opened in the home router.

The control service sends a plan (structured data) and the root helper builds both texts here, so nothing a person typed ever reaches `wg` or `nft`:

  the interface   address 10.78.0.1/24, one WireGuard key for all phones, one peer per paired phone: its public key, a pre-shared key of its own, the single address
                  10.78.0.x it may use, and the hub port its lane arrives on
  the table       its own small table (vmos_phonevpn), default-deny on that interface:
                  in      only a paired phone's tunnel address may open a connection, and only to the VMOS web port; replies to what VMOS started are let back in
                  out     VMOS answers on connections the phone opened, and sends one empty "knock" (UDP port 9) to a paired phone's address so that a lane that went quiet is woken
                  forward nothing goes in or out of the tunnel: a phone can reach VMOS's web port and nothing behind it (no machine, no home network)
                  spoofing a tunnel address on any other interface is dropped

Like the Tailscale door (fw/phone.py) it never opens anything for anyone else: it only adds drops, and an empty list of phones closes the tunnel completely.
"""
from __future__ import annotations

import ipaddress
import re

from ..crypto import PolicyError
from . import model as M

TABLE = "vmos_phonevpn"
IFNAME = "vmoshub0"
SUBNET = M.PHONEVPN_SUBNET                                       # kept here under its old name; model.py now holds the one definition, so a new zone can never be handed it
VMOS_IP = ipaddress.ip_address("10.78.0.1")
LISTEN = 51890
MTU = 1380                                                           # smaller than WireGuard's usual 1420: the packets also cross a cloud relay, and the phone's tunnel uses 1280 inside
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}\Z")
MAX_PEERS = 50
KEEPALIVE = 25


def check(plan, web_port: int = 8443) -> dict | None:
    """The plan as the helper will use it, or PolicyError. None (or no phones at all) means "no VPN phones": the interface and the table are removed.
    plan: {"port": 8443, "private": key, "listen": 51890, "peers": [{"id", "pub", "psk", "ip": "10.78.0.x", "endpoint": "hub.example.com:51801"}]}"""
    if plan is None:
        return None
    if not isinstance(plan, dict):
        raise PolicyError("The VPN phone plan is not valid.")
    peers_in = list(plan.get("peers") or [])
    if not peers_in:
        return None
    try:
        port = int(plan.get("port") or web_port)
        listen = int(plan.get("listen") or LISTEN)
    except (TypeError, ValueError):
        raise PolicyError("A port in the VPN phone plan is not valid.") from None
    if not 1 <= port <= 65535 or not 1024 <= listen <= 65535:
        raise PolicyError("A port in the VPN phone plan is not valid.")
    private = M.key_ok(plan.get("private"), "VMOS tunnel key")
    peers, ips, pubs = [], set(), set()
    if len(peers_in) > MAX_PEERS:
        raise PolicyError("There are more VPN phones than VMOS allows.")
    for p in peers_in:
        if not isinstance(p, dict) or not ID_RE.match(str(p.get("id") or "")):
            raise PolicyError("A VPN phone's record is not valid.")
        try:
            ip = ipaddress.IPv4Address(str(p.get("ip")))
        except ValueError:
            raise PolicyError("A VPN phone's tunnel address is not valid.") from None
        if ip not in SUBNET or ip == VMOS_IP or ip == SUBNET.network_address or ip == SUBNET.broadcast_address:
            raise PolicyError("A VPN phone's tunnel address is outside the range VMOS keeps for them.")
        pub, psk = M.key_ok(p.get("pub"), "phone key"), M.key_ok(p.get("psk"), "pre-shared key")
        endpoint = M._vpn_endpoint(p.get("endpoint"), True)
        host, _, eport = endpoint.rpartition(":")
        if not host or not 1024 <= int(eport) <= 65535:
            raise PolicyError("A VPN phone's hub address is not valid.")
        if str(ip) in ips or pub in pubs:
            raise PolicyError("Two VPN phones share an address or a key.")
        ips.add(str(ip))
        pubs.add(pub)
        peers.append({"id": str(p["id"]), "pub": pub, "psk": psk, "ip": str(ip), "endpoint": endpoint})
    return {"port": port, "listen": listen, "private": private, "peers": peers}


def remove_text() -> str:
    """Take the table away (also fine when there is none)."""
    return f"add table inet {TABLE}\ndelete table inet {TABLE}\n"


def ruleset(plan: dict) -> str:
    """nft text for a checked plan. Replaces the table whole, in one step."""
    p = check(plan)
    if p is None:
        return remove_text()
    ips = ", ".join(x["ip"] for x in p["peers"])
    i, port = IFNAME, p["port"]
    lines = [remove_text().rstrip("\n"), f"table inet {TABLE} {{", "  set phones4 {", "    type ipv4_addr", f"    elements = {{ {ips} }}", "  }",
             "  chain input {", "    type filter hook input priority -10; policy accept;",
             f'    iifname != {{ "{i}", "lo" }} meta nfproto ipv4 ip saddr {SUBNET} counter drop comment "phonevpn-spoof"',
             f'    iifname "{i}" ct state established,related accept',
             f'    iifname "{i}" meta nfproto ipv4 ip saddr @phones4 tcp dport {port} ct state new accept',
             f'    iifname "{i}" counter drop comment "phonevpn-in"',
             "  }", "  chain forward {", "    type filter hook forward priority -10; policy accept;",
             f'    iifname "{i}" counter drop comment "phonevpn-fwd-in"',
             f'    oifname "{i}" counter drop comment "phonevpn-fwd-out"',
             "  }", "  chain output {", "    type filter hook output priority -10; policy accept;",
             f'    oifname "{i}" ct state established,related accept',
             f'    oifname "{i}" meta nfproto ipv4 ip daddr @phones4 udp dport 9 accept',
             f'    oifname "{i}" counter drop comment "phonevpn-out"',
             "  }", "}"]
    return "\n".join(lines) + "\n"


def interface(plan: dict) -> dict:
    """What the interface needs, from a checked plan: the same shape the helper's other tunnels use."""
    p = check(plan)
    if p is None:
        return {}
    return {"ifname": IFNAME, "address": f"{VMOS_IP}/{SUBNET.prefixlen}", "port": p["listen"], "key": p["private"], "mtu": MTU,
            "peers": [{"pub": x["pub"], "psk": x["psk"], "allowed": [f"{x['ip']}/32"], "endpoint": x["endpoint"], "keepalive": KEEPALIVE} for x in p["peers"]]}
