"""WireGuard for VMOS: keys, the text of configuration files, QR codes, and reading what `wg` reports.

Nothing here runs a program except `wg show`, which only reads. The root helper (fw/apply.py) builds the server side from the same functions, so a file for the
tool `wg` is only ever put together from checked pieces: keys that are exactly 32 bytes of base64, networks, ports, and a host name or address. No text from a person ever
reaches a configuration file unchecked."""
from __future__ import annotations

import base64
import ipaddress
import re
import time

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from ..crypto import PolicyError
from . import model as M

_RAW = dict(encoding=ser.Encoding.Raw, format=ser.PublicFormat.Raw)
MTU = 1420                                                     # what WireGuard uses on an ordinary 1500-byte link


def new_keypair() -> tuple[str, str]:
    """(private, public), both in the 44-character form `wg` uses. The private key is clamped the way `wg genkey` does it."""
    raw = bytearray(X25519PrivateKey.generate().private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()))
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    priv = base64.b64encode(bytes(raw)).decode()
    return priv, pub_of(priv)


def pub_of(priv: str) -> str:
    """The public key that goes with a private key (what `wg pubkey` prints)."""
    M.key_ok(priv, "private key")
    k = X25519PrivateKey.from_private_bytes(base64.b64decode(priv))
    return base64.b64encode(k.public_key().public_bytes(**_RAW)).decode()


# ---- the server's side, as `wg syncconf` reads it ------------------------------------------------------------------------

def server_conf(priv: str, port: int, peers: list[dict]) -> str:
    """[Interface] and one [Peer] per device or site. Each peer is {"pub", "allowed": [networks], "endpoint": "host:port" or "", "keepalive": seconds, "psk": a pre-shared key (optional)}."""
    M.key_ok(priv, "private key")
    lines = ["[Interface]", f"PrivateKey = {priv}", f"ListenPort = {int(port)}"]
    for p in peers:
        allowed = [str(ipaddress.ip_network(n)) for n in p["allowed"]]
        if not allowed:
            continue
        lines += ["", "[Peer]", f"PublicKey = {M.key_ok(p['pub'], 'peer key')}", f"AllowedIPs = {', '.join(allowed)}"]
        if p.get("psk"):
            lines.append(f"PresharedKey = {M.key_ok(p['psk'], 'pre-shared key')}")
        if p.get("endpoint"):
            lines.append(f"Endpoint = {M._vpn_endpoint(p['endpoint'], True)}")
        if p.get("keepalive"):
            lines.append(f"PersistentKeepalive = {int(p['keepalive'])}")
    return "\n".join(lines) + "\n"


# ---- what a person's device is given -----------------------------------------------------------------------------------

def local_nets(pol: dict) -> list[str]:
    """The networks behind the server that a device might want to reach: every zone, the VPN's own range, and the far side of each active site tunnel."""
    v = pol["vpn"]
    nets = [z["subnet"] for z in M.bridge_zones(pol)] + [v["subnet"]]
    for s in v["sites"]:
        if s["enabled"]:
            nets += s["nets"]
    return [str(n) for n in ipaddress.collapse_addresses(ipaddress.ip_network(x) for x in nets)]


def endpoint_of(pol: dict, fallback: str = "") -> str:
    """host:port a device connects to. The host is what the administrator chose (or the name the console was opened with)."""
    v = pol["vpn"]
    if fallback:
        fallback = M._vpn_endpoint(fallback, False)                            # a name that cannot be right is refused even when the stored one is used
    host = v["endpoint"] or fallback
    if not host:
        raise PolicyError("Say which name or address people connect to (for example vpn.example.com) before making a device.")
    return f"{M._vpn_endpoint(host, False)}:{v['port']}"


def client_conf(pol: dict, device: dict, priv: str, server_pub: str, fallback_host: str = "") -> str:
    """The file (or QR code) a person puts into the WireGuard app. Holds the device's private key: it is shown once and never kept."""
    v = pol["vpn"]
    routes = ["0.0.0.0/0"] if v["route"] == "full" else local_nets(pol)
    lines = ["[Interface]", f"PrivateKey = {M.key_ok(priv, 'private key')}", f"Address = {device['ip']}/32"]
    if v["dns"]:
        lines.append(f"DNS = {', '.join(v['dns'])}")
    lines += ["", "[Peer]", f"PublicKey = {M.key_ok(server_pub, 'server key')}", f"AllowedIPs = {', '.join(routes)}", f"Endpoint = {endpoint_of(pol, fallback_host)}", "PersistentKeepalive = 25"]
    return "\n".join(lines) + "\n"


def site_snippet(pol: dict, site: dict, our_pub: str, fallback_host: str = "") -> str:
    """What the administrator of the other site puts into their WireGuard configuration. Holds only public information."""
    ours = local_nets(pol)
    mine = [n for n in ours if n not in site["nets"]]
    lines = ["# Give this to the other end of the tunnel (it holds no secrets).", "# Replace <your private key> with the other end's own private key, and add an",
             "# Address line and routes if that end needs them.", "[Interface]", "PrivateKey = <your private key>", f"ListenPort = {site['port']}", "",
             "[Peer]", f"PublicKey = {M.key_ok(our_pub, 'our key')}", f"AllowedIPs = {', '.join(mine)}"]
    host = pol["vpn"]["endpoint"] or fallback_host
    if host:
        lines.append(f"Endpoint = {M._vpn_endpoint(host, False)}:{site['port']}")
    lines.append("PersistentKeepalive = 25")
    return "\n".join(lines) + "\n"


def file_name(name: str) -> str:
    """vmos-<something>.conf: a name the WireGuard app and `wg-quick` accept (their limit is 15 characters before .conf)."""
    stem = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:9].strip("-") or "device"
    return f"vmos-{stem}.conf"


def qr_data_uri(text: str) -> str:
    """The configuration as a QR code (an image address a page can show). Empty when the QR library is not installed: the page then offers the file and the text."""
    try:
        import segno
    except ImportError:
        return ""
    return segno.make(text, error="m", micro=False).svg_data_uri(scale=6, border=3, dark="#000000", light="#ffffff")


# ---- what `wg show` reports ---------------------------------------------------------------------------------------------

def parse_pairs(text: str) -> dict[str, list[str]]:
    """Lines of `pubkey<TAB>value...` (latest-handshakes, transfer, endpoints) -> {pubkey: [values]}. Anything that is not a key is ignored."""
    out = {}
    for ln in (text or "").splitlines():
        parts = ln.rstrip("\n").split("\t")
        if parts and M.KEY_RE.match(parts[0]):
            out[parts[0]] = parts[1:]
    return out


def peer_status(handshakes: str, transfer: str, endpoints: str, now: float | None = None) -> dict[str, dict]:
    """{pubkey: {"handshake": seconds since the last one or None, "rx": bytes, "tx": bytes, "endpoint": "ip:port" or ""}}"""
    now = now or time.time()
    hs, tr, ep = parse_pairs(handshakes), parse_pairs(transfer), parse_pairs(endpoints)
    out = {}
    for k in set(hs) | set(tr) | set(ep):
        try:
            t = int((hs.get(k) or ["0"])[0])
        except ValueError:
            t = 0
        try:
            rx, tx = (int(x) for x in (tr.get(k) or ["0", "0"])[:2])
        except ValueError:
            rx = tx = 0
        e = (ep.get(k) or [""])[0]
        out[k] = {"handshake": max(0, int(now - t)) if t else None, "rx": rx, "tx": tx, "endpoint": "" if e == "(none)" else e[:60]}
    return out
