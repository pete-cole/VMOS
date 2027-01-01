"""VMOS on the administrator's phone: over Tailscale (the VMOS app), or through a WireGuard tunnel of its own (the Yado One VPN app, which needs the cloud hub).

What this keeps, all of it in the encrypted vault:
  invites   a one-time code per QR code (only a hash of it is kept), good for 15 minutes, for one phone
  devices   each enrolled phone: its public key (the private half never leaves the phone), its Tailscale address, when it was last seen
  signer    the key VMOS signs the app with (one per VMOS server, so that a phone can update the app later)

How a phone gets in, and why only that phone can:
  1. The QR code opens a page on the server that hands out the app, made for this one code (the code is inside the app, signed by this server).
  2. The app makes a key inside the phone's secure keystore and gives the server only the public half, spending the code. It cannot be spent twice.
  3. The server finds that phone on the Tailscale network and writes its address into the firewall (fw/phone.py): inbound and outbound for the VMOS port.
  4. Each time the app opens, the server sends it a number to sign. Only the phone's key can; the signed answer buys a pass (a cookie) for this address only.
     A request that comes over Tailscale without that pass, or from another address, is refused before anything else looks at it.
The administrator still signs in to the console on the phone with their own password: the pass opens the door, not the console.

The Yado One VPN app works the same way, with one difference in step 3. Pairing gives the phone a tunnel address (10.78.0.x), a pre-shared key and a lane on the cloud hub, and VMOS
adds that phone to its own tunnel interface (fw/phonevpn.py), which is closed to everything except the VMOS web port. The phone's key never leaves the phone and the hub only relays.

Both apps also ask once a day whether a newer copy of the app exists. The answer is the same app, signed with this server's key (Android refuses an update signed by anyone else),
offered only to a phone that has just signed in.
"""
from __future__ import annotations

import base64
import binascii
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import threading
import time
import uuid
import zipfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ..fw import phonevpn as PV
from ..vuln.store import Store
from . import apk as A
from ..previewer import NOT_ALLOWED, PREVIEW_CTX
from .tailscale import Tailscale, tailnet_v4

TEMPLATE = Path(__file__).with_name("vmos-admin-template.apk")
TEMPLATE_VPN = Path(__file__).with_name("vmos-vpn-template.apk")
APPS = ("tailscale", "vpn")
INVITE_TTL, SESSION_TTL, NONCE_TTL, UPDATE_TTL = 15 * 60, 12 * 3600, 90, 15 * 60
FINGER_FRESH = 180                             # seconds after the app was opened with the fingerprint that its pass can still sign in to the console without the authenticator code
LANES_EVERY = 600                                                   # how often VMOS asks the hub again for each phone's lane (ports a hub that was rebuilt may have changed)
VPN_OPEN_PATHS = ("/app/api/challenge", "/app/api/session", "/api/approve/unlock")   # knockable without a pass inside the tunnel: pairing (before the tunnel exists) and starting/polling a phone-approval unlock (which must work precisely while the vault is locked; the fingerprint approval is the real guard)
MAX_INVITES, MAX_DEVICES = 5, 20
TAILNET4 = ipaddress.ip_network("100.64.0.0/10")
TAILNET6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
OPEN_PATHS = ("/app/api/enroll", "/app/api/challenge", "/app/api/session", "/app/i/", "/api/approve/unlock")     # these prove themselves (plus phone-approval unlock, which must reach the server while locked); everything else over Tailscale needs a pass
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")


PUBLIC_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")        # a name with at least one dot, every part a proper label


def _safe_public(host) -> str:
    try:
        return public_name(host or "")
    except ValueError:
        return ""


def public_name(host: str) -> str:
    """A public address for the phone app (for example yado.one, reached through a Cloudflare tunnel): a plain lower-case name with a dot, no port, not an IP address. Returns it, or "" for none.
    Raises ValueError with a sentence when what was typed cannot be one."""
    h = (host or "").strip().lower()
    if h.startswith("https://"):
        h = h[8:]
    h = h.rstrip("/")
    if not h:
        return ""
    if "/" in h or ":" in h or "?" in h or "#" in h or " " in h:
        raise ValueError("Type only the name, for example yado.one: no port and nothing after it.")
    try:
        ipaddress.ip_address(h)
    except ValueError:
        pass
    else:
        raise ValueError("That is an IP address. The public address has to be a name, such as yado.one.")
    if not PUBLIC_RE.match(h) or h.rsplit(".", 1)[1].isdigit() or h.endswith((".local", ".lan", ".mshome.net", ".internal", ".home.arpa")):
        raise ValueError("That is not a public name. Use the one your Cloudflare tunnel serves, for example yado.one.")
    return h

DEV_RE = re.compile(r"^p_[0-9a-f]{8}\Z")
MESSAGE = "vmos-app-session\n{device}\n{nonce}"


class PhoneError(Exception):
    # The phone's own doors never answer 401: Java's HttpURLConnection (and so Android's) refuses to hand over the body of a 401 for a request it has already sent.
    def __init__(self, message: str, status: int = 400, code: str = "error"):
        super().__init__(message)
        self.status, self.code = status, code


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def is_tailnet(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a in TAILNET4 if a.version == 4 else a in TAILNET6


def is_vpn(ip: str) -> bool:
    """True for an address inside the range VMOS keeps for the phones that use the VPN app."""
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.version == 4 and a in PV.SUBNET


def is_phone_net(ip: str) -> bool:
    """Anything that arrives over Tailscale or through the VPN app's tunnel must come from a paired phone that has signed in."""
    return is_tailnet(ip) or is_vpn(ip)


def norm_ip(ip: str) -> str:
    """A client address as text, with the IPv4-in-IPv6 form unwrapped (::ffff:100.64.1.2 -> 100.64.1.2)."""
    try:
        a = ipaddress.ip_address(str(ip or "").split("%")[0])
    except ValueError:
        return str(ip or "")
    return str(a.ipv4_mapped) if a.version == 6 and a.ipv4_mapped else str(a)


def template_meta(path) -> dict | None:
    """Which version of the app a template file is (build.sh writes assets/vmos-app.json into it), or None when it says nothing usable."""
    try:
        with zipfile.ZipFile(path) as z:
            m = json.loads(z.read("assets/vmos-app.json"))
        code = int(m["code"])
        if not 0 < code < 2 ** 31:
            return None
        return {"package": str(m.get("package", ""))[:80], "code": code, "name": str(m.get("name", ""))[:20], "notes": str(m.get("notes", ""))[:300]}
    except (OSError, KeyError, ValueError, TypeError, zipfile.BadZipFile):
        return None


def tls_fingerprint(path) -> str:
    """SHA-256 of the certificate VMOS presents (the first one in the file), which is how the phone recognises this server."""
    try:
        cert = x509.load_pem_x509_certificate(Path(path).read_bytes())
    except (OSError, ValueError, TypeError):
        return ""
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def local_addresses() -> list[dict]:
    """The server's own IPv4 addresses a phone might use: [{ip, iface, kind: lan|tailnet}]. Machine bridges and tunnels are left out."""
    out = []
    try:
        names = sorted(os.listdir("/sys/class/net"))
    except OSError:
        return out
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for n in names:
            if n == "lo" or n.startswith(("vmz-", "vt", "vmtap", "vmos-wg", "docker", "br-", "veth", "virbr", "wg")):
                continue
            try:
                ip = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", n[:15].encode()))[20:24])      # SIOCGIFADDR
            except OSError:
                continue
            a = ipaddress.ip_address(ip)
            if a.is_link_local or a.is_loopback:
                continue
            out.append({"ip": ip, "iface": n, "kind": "tailnet" if a in TAILNET4 else "lan"})
    finally:
        s.close()
    return out


def valid_wg(b64: str) -> str:
    """The phone's WireGuard public key (32 bytes, base64), or PhoneError. Returned in the exact form `wg` prints."""
    try:
        raw = base64.b64decode(str(b64 or ""), validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise PhoneError("The phone's tunnel key is not valid.", 400, "bad-key") from None
    if len(raw) != 32 or raw == bytes(32) or len(str(b64)) != 44:
        raise PhoneError("The phone's tunnel key is not valid.", 400, "bad-key")
    return base64.b64encode(raw).decode()


def valid_pub(b64: str) -> bytes:
    """The phone's public key (X.509 SubjectPublicKeyInfo, P-256) as bytes, or PhoneError."""
    try:
        raw = base64.b64decode(b64, validate=True)
        key = serialization.load_der_public_key(raw)
    except (binascii.Error, ValueError, TypeError):
        raise PhoneError("The phone's key is not valid.", 400, "bad-key") from None
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise PhoneError("The phone's key is not a P-256 key.", 400, "bad-key")
    return raw


def verify(pub_b64: str, message: str, sig_b64: str) -> bool:
    try:
        key = serialization.load_der_public_key(base64.b64decode(pub_b64, validate=True))
        key.verify(base64.b64decode(sig_b64, validate=True), message.encode(), ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


class PhoneApp:
    def __init__(self, core, ts: Tailscale | None = None, now=time.time, tls_cert: str | None = None, template: Path | None = None, vpn_template: Path | None = None):
        self.c, self.now = core, now
        self.ts = ts or Tailscale()
        self.template = Path(template or TEMPLATE)
        self.templates = {"tailscale": self.template, "vpn": Path(vpn_template or TEMPLATE_VPN)}
        self.tls_path = tls_cert if tls_cert is not None else os.environ.get("VMOS_TLS_CERT", "")
        self.ts_if = os.environ.get("VMOS_TS_IF", "tailscale0")
        self.store = Store(Path(core.cfg.vault_dir) / "phoneapp", core.vault.subkey("phoneapp"))
        self.mu = threading.RLock()
        doc = self.store.load("phone", None) or {}
        self.st = {"enabled": bool(doc.get("enabled")), "require_auth": bool(doc.get("require_auth", True)), "block_screenshots": bool(doc.get("block_screenshots", False)), "public_host": _safe_public(doc.get("public_host")), "signer": doc.get("signer") or {}, "invites": doc.get("invites") or {}, "devices": doc.get("devices") or {}}
        self.sessions: dict[str, dict] = {}
        self.nonces: dict[str, dict] = {}
        self.fails: dict[str, list] = {}
        self.hits: dict[str, list] = {}
        self.fw_state = {"ok": True, "error": "", "at": 0, "applying": False}
        self._dirty = False
        self._saved = 0.0
        self._bound_at = 0.0
        self._enrolling_ips: list[str] = []                           # who the install window was last opened for
        self._tsc = (0.0, None)
        self._pub_lock = threading.Lock()
        self._pub_again = False
        self._vpn_lock = threading.Lock()                             # one pairing (or removal) through the hub at a time: the hub is told the whole list of phones each time
        self._lanes_at = 0.0
        self._lanes_busy = False
        self.updates: dict[str, dict] = {}                            # the copy of the app made for one phone's update check, until it is fetched

    # ------------------------------------------------------------------------------------------------------------------ storage
    def _save(self):
        with self.mu:
            self.store.save("phone", self.st)
            self._saved, self._dirty = self.now(), False

    def _audit(self, event, **kw):
        if self.c.audit:
            self.c.audit.log(event, **kw)

    def _admin(self, pw, action, **detail):
        self.c.admin(pw or None, action, **detail)

    # ------------------------------------------------------------------------------------------------------------------ what the page shows
    def _ts(self, fresh=False) -> dict:
        at, st = self._tsc
        if fresh or st is None or self.now() - at > 3:
            st = self.ts.status()
            self._tsc = (self.now(), st)
        return st

    def https(self) -> dict:
        fp = tls_fingerprint(self.tls_path) if self.tls_path else ""
        return {"ok": bool(fp), "fingerprint": fp,
                "note": "" if fp else "The phone app needs VMOS to use HTTPS. In the VMOS folder on the server run  sudo ./deploy/install.sh --lan  : it makes the certificate and sets VMOS_TLS_CERT and VMOS_TLS_KEY in /etc/vmos/vmos.env for you. Then unlock VMOS again and come back."}

    def listening(self) -> dict:
        """A phone arrives on the server's Tailscale address, so VMOS has to listen on every address, not only on one of the home network's."""
        host = (self.c.cfg.host or "").strip()
        ok = host in ("0.0.0.0", "::", "")
        return {"host": host, "ok": ok, "note": "" if ok else f"VMOS only listens on {host}, so a phone cannot reach it over Tailscale. In the VMOS folder on the server run  sudo ./deploy/install.sh --lan  : it sets VMOS_HOST=0.0.0.0 in /etc/vmos/vmos.env for you and restarts VMOS. Then unlock VMOS again and come back."}

    def servers(self, prefer: str = "", first: bool = False, public: bool = True) -> list[dict]:
        """Where a phone should look for VMOS, best first: the Tailscale address, then the addresses on the home network. With first, the address asked for comes before the Tailscale one
        (the VPN app has no Tailscale: it is paired from the home network, and a phone that waits for an address it cannot reach loses seconds).
        The public name (the Cloudflare tunnel) comes last and only for the Yado One app: the VPN app reaches the server through its own tunnel, and uses the public name only to pair, from a QR code made for it (_vpn_servers)."""
        port, out, pub = self.c.cfg.port, [], (self.st["public_host"] if public else "")
        if pub and prefer == pub:
            prefer = ""                                                              # the public name is added at the end, with no port
        if first and prefer and HOST_RE.match(prefer):
            out.append({"url": f"https://{prefer}:{port}", "kind": "tailnet" if prefer in {a["ip"] for a in local_addresses() if a["kind"] == "tailnet"} else "lan"})
        st = self._ts()
        ip4 = (st.get("me") or {}).get("ip4")
        if st.get("state") == "running" and ip4 and not (first and prefer == ip4):
            out.append({"url": f"https://{ip4}:{port}", "kind": "tailnet"})
        lan = [a["ip"] for a in local_addresses() if a["kind"] == "lan"]
        if prefer and prefer == ip4:
            pass                                                                    # the Tailscale address is already first
        elif prefer and prefer not in lan and HOST_RE.match(prefer):
            lan.insert(0, prefer)
        elif prefer in lan:
            lan.remove(prefer)
            lan.insert(0, prefer)
        out += [{"url": f"https://{h}:{port}", "kind": "lan"} for h in lan[:4] if not (first and h == prefer)]
        if pub:
            out.append({"url": f"https://{pub}", "kind": "public"})                    # last: a phone at home or on Tailscale never goes the long way round
        return out

    def _vpn_view(self, d: dict) -> dict:
        now = self.now()
        removed = bool(d.get("revoked"))
        return {"id": d["id"], "name": d["name"], "created": d["created"], "last_seen": d.get("last_seen", 0), "ip": "", "node": "", "state": "removed" if removed else "ready", "note": d.get("note", ""),
                "online": not removed and now - d.get("last_seen", 0) < 120, "account": "", "install": d["install"][:8], "auth": bool(d.get("auth")), "hw": bool(d.get("hw")), "app": "vpn", "vpn_ip": d.get("vpn_ip", ""),
                "approvals": self._appr_state(d), "appver": self._appver(d), "rule": "" if removed else f"Allow {d.get('vpn_ip', '')} to reach VMOS on port {self.c.cfg.port}, inside the hub tunnel ({PV.IFNAME}), and nothing else"}

    def _appver(self, d: dict) -> dict:
        """The app on a phone, for its row on the APP page: its version, the newest one this server offers, and whether the phone has been told."""
        a = self._appr()
        if d.get("revoked"):
            return {"state": "unknown", "ver": 0, "ver_name": "", "latest": 0, "latest_name": "", "can_notice": False}
        if a is not None:
            return a.app_info(d["id"], int(d.get("app_code") or 0), str(d.get("app_name") or ""))
        meta = template_meta(self.templates["vpn"]) or {}
        have = int(d.get("app_code") or 0)
        return {"state": "current" if meta and have >= meta["code"] else "unknown", "ver": have, "ver_name": str(d.get("app_name") or ""), "latest": meta.get("code", 0), "latest_name": meta.get("name", ""), "can_notice": False}

    def _appr(self):
        return getattr(self.c, "approvals", None)

    def _appr_state(self, d: dict) -> dict:
        """Fingerprint approval for one VPN phone, for the APP page: on, switched on in VMOS and waiting for the tap in the app, or off (with the reason it cannot be turned on, if any)."""
        a = self._appr()
        if not a or d.get("revoked"):
            return {"on": False, "armed": False, "why_not": ""}
        on = a.is_on(d["id"])
        return {"on": on, "armed": a.armed_for(d["id"]), "why_not": "" if on else (a.hub_ready() if self.st["enabled"] else "Phone access is switched off in VMOS."), "note": a.mailbox_note(d["id"]) if on else ""}

    def _dev_view(self, d: dict, st: dict) -> dict:
        if d.get("app") == "vpn":
            return self._vpn_view(d)
        peer = next((p for p in st.get("peers", []) if d["ip"] and p["ip4"] == d["ip"]), None)
        state = "removed" if d.get("revoked") else "ready" if d["ip"] else "waiting"
        v = {"id": d["id"], "name": d["name"], "created": d["created"], "last_seen": d.get("last_seen", 0), "ip": d["ip"], "node": d.get("node", ""), "state": state, "note": d.get("note", ""),
             "online": bool(peer and peer["online"]), "account": d.get("account", ""), "install": d["install"][:8], "auth": bool(d.get("auth")), "hw": bool(d.get("hw")), "app": "tailscale", "owner": d.get("owner", ""),
             "rule": f"Allow {d['ip']} to reach VMOS on port {self.c.cfg.port}, in and out, on {self.ts_if}" if d["ip"] and not d.get("revoked") else ""}
        if state == "waiting":
            taken = {x["ip"] for x in self.st["devices"].values() if x["ip"]}
            v["choices"] = [{"ip": p["ip4"], "name": p["name"], "os": p["os"], "online": p["online"]} for p in st.get("peers", []) if p["ip4"] and p["ip4"] not in taken][:20]
        return v

    def overview(self) -> dict:
        with self.mu:
            st = self._ts(True)
            self._sweep()
            return {
                "enabled": self.st["enabled"], "require_auth": self.st["require_auth"], "block_screenshots": self.st["block_screenshots"], "public_host": self.st["public_host"], "port": self.c.cfg.port, "https": self.https(), "listen": self.listening(), "template": self.template.exists(), "templates": {k: p.exists() for k, p in self.templates.items()},
                "versions": {k: (template_meta(p) or {}).get("name", "") for k, p in self.templates.items()}, "vpn": self.vpn_overview(),
                "signer": A.cert_sha256(base64.b64decode(self.st["signer"]["cert"])) if self.st["signer"] else "",
                "tailscale": {k: v for k, v in st.items() if k != "peers"} | {"peer_count": len(st.get("peers", []))},
                "addresses": local_addresses(), "servers": self.servers(), "enrolling": self.enrolling(),
                "invites": [{"id": i["id"], "label": i["label"], "state": i["state"], "created": i["created"], "expires": i["expires"], "app": i.get("app", "tailscale"), "owner": i.get("owner", "")} for i in sorted(self.st["invites"].values(), key=lambda x: -x["created"])
                            if i["state"] in ("waiting", "downloaded")],
                "devices": [self._dev_view(d, st) for d in sorted(self.st["devices"].values(), key=lambda x: x["created"]) if not d.get("revoked")],
                "firewall": {"interface": self.ts_if, "port": self.c.cfg.port, "applied": self.fw_state, "plan": self.firewall_plan()},
            }

    def vpn_overview(self) -> dict:
        hub = getattr(self.c, "hub", None)
        hc = hub.conf() if hub else {}
        fw = getattr(self.c, "fw", None)
        applied = dict((getattr(fw, "last", None) or {}).get("phonevpn") or {})
        ready = bool(hub and hc.get("trusted") and hc.get("enabled") and hc.get("host"))
        return {"interface": PV.IFNAME, "subnet": str(PV.SUBNET), "vmos_address": str(PV.VMOS_IP), "ready": ready, "hub_host": hc.get("host", "") if hc.get("trusted") else "",
                "hub_enabled": bool(hc.get("enabled") and hc.get("trusted")), "applied": {"up": bool(applied.get("up")), "error": str(applied.get("error", ""))[:300], "phones": int(applied.get("phones", 0) or 0)},
                "phones": [{"id": x["id"], "ip": x["ip"]} for x in ((self.vpn_plan() or {}).get("peers") or [])]}

    def _vpn_devices(self) -> list[dict]:
        return [d for d in self.st["devices"].values() if d.get("app") == "vpn" and not d.get("revoked")]

    def vpn_plan(self) -> dict | None:
        """What the firewall helper needs to make the tunnel and its door (fw/phonevpn.py), or None when no phone could use it now: phone access off, no hub, or no phone paired through it."""
        if not self.st["enabled"]:
            return None
        hub = getattr(self.c, "hub", None)
        if hub is None:
            return None
        hc = hub.conf()
        if not (hc.get("trusted") and hc.get("enabled") and hc.get("host") and hc.get("wg_private")):
            return None
        peers = []
        for d in sorted(self._vpn_devices(), key=lambda x: x["created"]):
            lane = d.get("lane") or {}
            if d.get("vpn_ip") and d.get("psk") and lane.get("vmos_port"):
                peers.append({"id": d["id"], "pub": d["wg_pub"], "psk": d["psk"], "ip": d["vpn_ip"], "endpoint": f"{hc['host']}:{lane['vmos_port']}"})
        if not peers:
            return None
        return {"port": self.c.cfg.port, "listen": PV.LISTEN, "private": hc["wg_private"], "peers": peers}

    # ------------------------------------------------------------------------------------------------------------------ the switch
    def set_enabled(self, on: bool, admin_pw: str = "") -> dict:
        self._admin(admin_pw, "phone.enable" if on else "phone.disable")
        with self.mu:
            self.st["enabled"] = bool(on)
            if not on:
                self.sessions.clear()
                self.nonces.clear()
                for i in self.st["invites"].values():
                    if i["state"] in ("waiting", "downloaded"):
                        i["state"] = "revoked"
            self._save()
        self._audit("phone.enabled" if on else "phone.disabled")
        self.publish()
        return {"enabled": self.st["enabled"]}

    def set_require_auth(self, on: bool, admin_pw: str = "") -> dict:
        """Whether a phone must lock its key behind the fingerprint (or screen lock). It goes into each new copy of the app, and an app that says its key is not locked is refused while this is on."""
        self._admin(admin_pw, "phone.fingerprint.on" if on else "phone.fingerprint.off")
        with self.mu:
            self.st["require_auth"] = bool(on)
            self._save()
        self._audit("phone.fingerprint", on=bool(on))
        return {"require_auth": self.st["require_auth"]}

    def set_block_screenshots(self, on: bool, admin_pw: str = "") -> dict:
        """Whether the phone app hides itself from screenshots, screen recording and the recent-apps picture. Off by default. The app learns it each time it signs in."""
        self._admin(admin_pw, "phone.screenshots.block" if on else "phone.screenshots.allow")
        with self.mu:
            self.st["block_screenshots"] = bool(on)
            self._save()
        self._audit("phone.screenshots", blocked=bool(on))
        return {"block_screenshots": self.st["block_screenshots"]}

    def set_public_host(self, host: str, admin_pw: str = "") -> dict:
        """The name phones can reach this server by from anywhere (the Cloudflare tunnel, for example yado.one), or "" for none. QR codes made after this can use it: no port, and the app trusts the
        normal public certificate for this one name (and still only the server's own certificate everywhere else)."""
        try:
            name = public_name(host)
        except ValueError as e:
            raise PhoneError(str(e), 400, "bad-host")
        self._admin(admin_pw, "phone.public.set" if name else "phone.public.clear", host=name)
        with self.mu:
            self.st["public_host"] = name
            self._save()
        self._audit("phone.public", host=name)
        return {"public_host": name}

    # ------------------------------------------------------------------------------------------------------------------ Tailscale
    def ts_login(self, admin_pw: str = "") -> dict:
        self._admin(admin_pw, "phone.tailscale.login")
        r = self.ts.login(self._hostname())
        self._audit("phone.tailscale", what="sign-in started")
        self._tsc = (0.0, None)
        return r

    def ts_login_key(self, key: str, admin_pw: str = "") -> dict:
        self._admin(admin_pw, "phone.tailscale.key")
        r = self.ts.login_key(key, self._hostname())
        self._audit("phone.tailscale", what="signed in with a key" if r.get("ok") else "key refused")
        self._tsc = (0.0, None)
        return r

    def ts_logout(self, admin_pw: str = "") -> dict:
        self._admin(admin_pw, "phone.tailscale.logout")
        r = self.ts.logout()
        self._audit("phone.tailscale", what="signed out")
        self._tsc = (0.0, None)
        return r

    def _hostname(self) -> str:
        n = re.sub(r"[^a-z0-9-]", "-", socket.gethostname().lower()).strip("-")[:30]
        return n or "vmos"

    # ------------------------------------------------------------------------------------------------------------------ the QR code and the app
    def _identity(self) -> tuple[bytes, bytes]:
        with self.mu:
            if not self.st["signer"]:
                key, cert = A.new_identity()
                self.st["signer"] = {"key": key.decode(), "cert": base64.b64encode(cert).decode()}
                self._save()
            s = self.st["signer"]
            return s["key"].encode(), base64.b64decode(s["cert"])

    def _sweep(self):
        now = self.now()
        for i in self.st["invites"].values():
            if i["state"] in ("waiting", "downloaded") and i["expires"] < now:
                i["state"] = "expired"
        for k in [k for k, i in self.st["invites"].items() if i["state"] in ("expired", "revoked", "used") and now - i["expires"] > 86400]:
            del self.st["invites"][k]
        for k in [k for k, s in self.sessions.items() if s["exp"] < now]:
            del self.sessions[k]
        for k in [k for k, n in self.nonces.items() if n["exp"] < now]:
            del self.nonces[k]

    def new_invite(self, label: str, host: str, admin_pw: str = "", app: str = "tailscale") -> dict:
        app = (app or "tailscale").strip().lower()
        if app not in APPS:
            raise PhoneError("That app is not one VMOS knows.", 400, "bad-app")
        if PREVIEW_CTX.get():
            raise PhoneError(NOT_ALLOWED, 403, "not-allowed")                          # the phone app is not part of the Public Preview
        self._admin(admin_pw, "phone.invite", app=app)
        with self.mu:
            if not self.st["enabled"]:
                raise PhoneError("Switch phone access on first (the switch at the top of this page).", 409, "disabled")
            https = self.https()
            if not https["ok"]:
                raise PhoneError(https["note"], 409, "no-https")
            if not self.templates[app].exists():
                raise PhoneError("The app file is missing from this VMOS install. Run " + ("android/vpn/build.sh" if app == "vpn" else "android/build.sh") + ", or update VMOS.", 500, "no-template")
            if app == "vpn":
                self._hub()
            self._sweep()
            if sum(1 for i in self.st["invites"].values() if i["state"] in ("waiting", "downloaded")) >= MAX_INVITES:
                raise PhoneError("There are already five unused QR codes. Cancel one first.", 409, "too-many")
            if sum(1 for d in self.st["devices"].values() if not d.get("revoked")) >= MAX_DEVICES:
                raise PhoneError("The most phones VMOS allows are already paired. Remove one first.", 409, "too-many")
            host = (host or "").strip()
            if host and not HOST_RE.match(host):
                raise PhoneError("That address is not valid.", 400, "bad-host")
            pub = self.st["public_host"]
            host = host.lower() if pub and host.lower() == pub else host           # typed in a different case: still the public name
            host = host or (pub if app != "vpn" else "")                          # a public address is set: that is what the Yado One app's QR code uses, unless one was typed (the VPN app's QR code uses the home address unless the public name is chosen)
            lan = [a["ip"] for a in local_addresses() if a["kind"] == "lan"]
            ts = self._ts(True)
            ts_ip = (ts.get("me") or {}).get("ip4") if ts.get("state") == "running" else ""
            host = host or ((lan[0] if lan else ts_ip) if app == "vpn" else (ts_ip or (lan[0] if lan else "")))        # Tailscale app: the Tailscale address by default (it works at home and on 5G). VPN app: the home address, because the phone has no Tailscale and pairs at home
            if not host:
                raise PhoneError("VMOS could not find an address on your network to put in the QR code. Type one in.", 409, "no-address")
            token = secrets.token_urlsafe(24)
            iid = "i_" + secrets.token_hex(3)
            inv = {"id": iid, "hash": _h(token), "label": (label or "My phone").strip()[:40] or "My phone", "created": self.now(), "expires": self.now() + INVITE_TTL, "state": "waiting",
                   "install": str(uuid.uuid4()), "host": host, "device": "", "app": app}
            self.st["invites"][iid] = inv
            self._save()
        url = f"https://{host}/app/i/{token}" if host == self.st["public_host"] else f"https://{host}:{self.c.cfg.port}/app/i/{token}"      # the public name has no port: Cloudflare answers on 443
        apk_url = url + "/VMOS.apk"                                               # the QR code is the download itself: scan, and the phone fetches the app
        self._audit("phone.invite", id=iid, label=inv["label"], app=app)
        self.publish()                                                            # opens the install window in the firewall for the administrator's own Android phones
        from ..fw.vpn import qr_data_uri
        return {"id": iid, "url": url, "apk_url": apk_url, "qr": qr_data_uri(apk_url), "expires": inv["expires"], "label": inv["label"], "host": host, "tailscale": bool(ts_ip and host == ts_ip), "public": bool(host and host == self.st["public_host"]), "app": app}

    def _own_only(self, rec):
        """The phone app is not part of the Public Preview: its sign-in may not touch any QR code or phone."""
        if PREVIEW_CTX.get():
            raise PhoneError(NOT_ALLOWED, 403, "not-allowed")

    def revoke_invite(self, iid: str, admin_pw: str = "") -> dict:
        self._own_only(self.st["invites"].get(iid))
        self._admin(admin_pw, "phone.invite.cancel", id=iid)
        with self.mu:
            i = self.st["invites"].get(iid)
            if not i:
                raise PhoneError("That QR code is not in the list.", 404, "unknown")
            if i["state"] in ("waiting", "downloaded"):
                i["state"] = "revoked"
            self._save()
        self.publish()
        return {"ok": True}

    def _invite(self, token: str, states=("waiting", "downloaded")) -> dict:
        if not self.st["enabled"]:
            raise PhoneError("Phone access is switched off in VMOS.", 403, "disabled")
        h = _h(token or "")
        with self.mu:
            self._sweep()
            for i in self.st["invites"].values():
                if secrets.compare_digest(i["hash"], h):
                    if i["state"] in states and i.get("owner") != "preview":            # a code a Public Preview visitor made before the phone app was closed to them
                        return i
                    raise PhoneError("This QR code has already been used or has run out. Make a new one in VMOS.", 410, "gone")
        raise PhoneError("This QR code is not valid. Make a new one in VMOS.", 404, "unknown")

    def landing(self, token: str) -> dict:
        i = self._invite(token)
        with self.mu:
            if i["state"] == "waiting":
                i["state"] = "downloaded"
                self._save()
        return {"label": i["label"], "expires": i["expires"], "app": i.get("app", "tailscale"), "public": bool(i.get("app") == "vpn" and self._vpn_public(i["host"]))}

    def _vpn_public(self, host: str) -> str:
        """The public name, but only for a VPN QR code that was made for it: that code is for a phone that is not on the home network, so its app may also pair through the
        public name (once, at pairing: the app trusts the normal public certificate for that one name and for nothing else). A code made for a home address never carries it."""
        pub = self.st["public_host"]
        return pub if pub and host == pub else ""

    def _vpn_servers(self, host: str) -> list[dict]:
        """Where the VPN app pairs. A code made for the public name tries the public name first (the phone is away from home, and each home address that cannot be reached costs
        seconds), then the home addresses; any other code has only the home and Tailscale addresses, as before."""
        pub = self._vpn_public(host)
        home = self.servers("" if pub else host, first=True, public=False)
        return ([{"url": f"https://{pub}", "kind": "public"}] + home) if pub else home

    def build_apk(self, token: str) -> bytes:
        i = self._invite(token)
        https = self.https()
        if not https["ok"]:
            raise PhoneError(https["note"], 409, "no-https")
        key, cert = self._identity()
        kind = i.get("app", "tailscale")
        cfg = {"v": 1, "invite": token, "install": i["install"], "fp": https["fingerprint"], "servers": self._vpn_servers(i["host"]) if kind == "vpn" else self.servers(i["host"]), "name": "VMOS", "auth": self.st["require_auth"], "secure": self.st["block_screenshots"], "public": self._vpn_public(i["host"]) if kind == "vpn" else self.st["public_host"]}
        with self.mu:
            if i["state"] == "waiting":
                i["state"] = "downloaded"
                self._save()
        return A.stamp_and_sign(self.templates[kind].read_bytes(), {"assets/vmos-enroll.json": json.dumps(cfg, separators=(",", ":")).encode()}, key, cert)

    # ------------------------------------------------------------------------------------------------------------------ phones
    def _limit(self, ip: str, n=40):
        now = self.now()
        hits = [t for t in self.hits.get(ip, []) if now - t < 60]
        hits.append(now)
        self.hits[ip] = hits[-100:]
        if len(self.hits) > 500:
            self.hits = {k: v for k, v in self.hits.items() if v and now - v[-1] < 60}
        if len(hits) > n:
            raise PhoneError("Too many tries. Wait a minute.", 429, "rate")

    def _ips(self, claimed) -> list[str]:
        out = []
        for x in list(claimed or [])[:6]:
            try:
                a = ipaddress.IPv4Address(str(x))
            except ValueError:
                continue
            if a in TAILNET4 and str(a) not in out:
                out.append(str(a))
        return out

    # ------------------------------------------------------------------------------------------------------------------ the VPN app: the hub, an address, a lane
    def _hub(self):
        """The cloud hub, when it is set up and switched on; otherwise a plain sentence."""
        hub = getattr(self.c, "hub", None)
        hc = hub.conf() if hub else {}
        if not (hub and hc.get("trusted") and hc.get("enabled") and hc.get("host")):
            raise PhoneError("The cloud hub is not set up and switched on yet. Do that first (VPN page, Cloud hub), then make a new QR code.", 409, "no-hub")
        return hub

    def _free_vpn_ip(self) -> str:
        used = {d["vpn_ip"] for d in self._vpn_devices() if d.get("vpn_ip")}
        for h in PV.SUBNET.hosts():
            if h != PV.VMOS_IP and str(h) not in used:
                return str(h)
        raise PhoneError("VMOS has no free tunnel address left for another phone.", 409, "full")

    def _lane_map(self, extra: dict | None = None, drop: str = "") -> dict:
        m = {d["id"]: d["wg_pub"] for d in self._vpn_devices() if d["id"] != drop}
        m.update(extra or {})
        return m

    def _take_lanes(self, lanes: dict) -> bool:
        """Remember the ports the hub gave each phone. True when something changed (the firewall then needs the new list)."""
        changed = False
        with self.mu:
            for d in self._vpn_devices():
                ln = (lanes or {}).get(d["id"])
                if isinstance(ln, dict) and ln.get("phone_port") and ln.get("vmos_port") and ln != d.get("lane"):
                    d["lane"] = {"phone_port": int(ln["phone_port"]), "vmos_port": int(ln["vmos_port"])}
                    changed = True
            if changed:
                self._save()
            a = self._appr()
            if a is not None:
                try:
                    hub = getattr(self.c, "hub", None)
                    a.sync({d["id"]: d.get("lane") or {} for d in self._vpn_devices()}, (hub.conf().get("host", "") if hub else ""))
                except Exception:                                                      # the settings file is only a copy: never let it hold up the hub
                    pass
        return changed

    def _push_lanes(self):
        """Tell the hub which phones may come through it (public keys only) and note the ports it answers with. Used after a phone was removed and now and then."""
        try:
            hub = self._hub()
            with self._vpn_lock:
                lanes = hub.set_lanes(self._lane_map())
            if self._take_lanes(lanes):
                self.publish()
        except Exception as e:                                                  # the hub may be down: it keeps the lanes it has, and VMOS asks again later
            self._audit("phone.hub-lanes", ok=False, err=str(e)[:120])
        finally:
            self._lanes_busy = False

    def _push_lanes_later(self):
        if self._lanes_busy:
            return
        self._lanes_busy = True
        threading.Thread(target=self._push_lanes, daemon=True).start()

    def _enroll_vpn(self, body: dict, ip: str, inv: dict, pub: bytes) -> dict:
        wg = valid_wg(body.get("wg_pub"))
        with self._vpn_lock:
            with self.mu:
                if str(body.get("install") or "") != inv["install"]:
                    raise PhoneError("This copy of the app was made for a different QR code.", 403, "wrong-install")
                locked = body.get("auth") is True
                if self.st["require_auth"] and not locked:
                    raise PhoneError("This phone has no fingerprint or screen lock set up. In Android Settings, under Security, add a fingerprint or a PIN, then open the Yado One VPN app again.", 403, "no-lock")
                hub = self._hub()
                if wg == hub.vmos_pub() or any(d.get("wg_pub") == wg for d in self._vpn_devices()):
                    raise PhoneError("This tunnel key is already in use. Forget the pairing in the app and pair again.", 409, "key-in-use")
                if sum(1 for d in self.st["devices"].values() if not d.get("revoked")) >= MAX_DEVICES:
                    raise PhoneError("The most phones VMOS allows are already paired. Remove one first.", 409, "too-many")
                did, addr = "p_" + secrets.token_hex(4), self._free_vpn_ip()
                psk = base64.b64encode(secrets.token_bytes(32)).decode()
                before = self._lane_map()
            try:
                lanes = hub.set_lanes({**before, did: wg})                    # the hub is told this phone's public key; the phone's private key never leaves it
                lane = (lanes or {}).get(did)
                if not isinstance(lane, dict) or not lane.get("phone_port") or not lane.get("vmos_port"):
                    raise PhoneError("The cloud hub gave this phone no port. Check the Cloud hub card (VPN page): it must say Connected.", 503, "hub-down")
            except Exception as e:
                try:
                    hub.set_lanes(before)                                      # the list the hub should have had stays as it was
                except Exception:
                    pass
                if isinstance(e, PhoneError):
                    raise
                raise PhoneError("The cloud hub did not accept this phone: " + str(e)[:160] + " The QR code is still good; try again once the Cloud hub card says Connected.", 503, "hub-down") from None
            with self.mu:
                if inv["state"] not in ("waiting", "downloaded") or inv["expires"] < self.now():
                    self._push_lanes_later()
                    raise PhoneError("This QR code has already been used or has run out. Make a new one in VMOS.", 410, "gone")
                name = re.sub(r"[\x00-\x1f\x7f<>]", "", str(body.get("name") or "Phone")).strip()[:40] or "Phone"
                dev = {"id": did, "name": name, "label": inv["label"], "pub": base64.b64encode(pub).decode(), "install": inv["install"], "created": self.now(), "last_seen": self.now(),
                       "claimed": [], "ip": "", "node": "", "account": "", "note": "", "revoked": False, "auth": locked, "hw": body.get("hw") is True,
                       "app": "vpn", "wg_pub": wg, "psk": psk, "vpn_ip": addr, "lane": {"phone_port": int(lane["phone_port"]), "vmos_port": int(lane["vmos_port"])}}
                self.st["devices"][did] = dev
                inv["state"], inv["device"] = "used", did
                self._save()
        self._audit("phone.enrolled", device=did, name=name, app="vpn", address=addr)
        self.publish()
        return {"ok": True, "device": did, "bound": True, "servers": self.servers(inv["host"], first=True, public=False), "state": "ready", "secure": self.st["block_screenshots"],
                "vpn": self._vpn_answer(dev, hub, full=True)}

    def _vpn_answer(self, dev: dict, hub, full: bool = False) -> dict:
        """What the VPN app needs: where the hub is (always) and, when pairing, the keys and addresses of the tunnel."""
        hc = hub.conf() if hub else {}
        lane = dev.get("lane") or {}
        out = {"hub": {"host": hc.get("host", ""), "port": lane.get("phone_port", 0)}}
        if full:
            out.update({"vmos_pub": hub.vmos_pub(), "psk": dev["psk"], "address": dev["vpn_ip"], "vmos_address": str(PV.VMOS_IP), "portal_port": self.c.cfg.port, "keepalive": PV.KEEPALIVE})
        return out

    def enroll(self, body: dict, ip: str) -> dict:
        ip = norm_ip(ip)
        self._limit(ip, 20)
        inv = self._invite(str(body.get("invite") or ""))
        kind = inv.get("app", "tailscale")
        if (body.get("app") == "vpn") != (kind == "vpn"):
            raise PhoneError("This QR code is for the other VMOS app. Make a new one for the app that is installed on this phone.", 403, "wrong-app")
        pub = valid_pub(str(body.get("pub") or ""))
        if kind == "vpn":
            return self._enroll_vpn(body, ip, inv, pub)
        with self.mu:
            if str(body.get("install") or "") != inv["install"]:
                raise PhoneError("This copy of the app was made for a different QR code.", 403, "wrong-install")
            locked = body.get("auth") is True
            if self.st["require_auth"] and not locked:                                   # the QR code is not used up: set a screen lock, open the app again
                raise PhoneError("This phone has no fingerprint or screen lock set up. In Android Settings, under Security, add a fingerprint or a PIN, then open the VMOS app again.", 403, "no-lock")
            did = "p_" + secrets.token_hex(4)
            claimed = self._ips(body.get("tailnet"))
            if is_tailnet(ip) and ip not in claimed:
                claimed.insert(0, ip)                                              # it arrived over Tailscale: the address it came from is the one Tailscale vouches for
            name = re.sub(r"[\x00-\x1f\x7f<>]", "", str(body.get("name") or "Phone")).strip()[:40] or "Phone"
            dev = {"id": did, "name": name, "label": inv["label"], "pub": base64.b64encode(pub).decode(), "install": inv["install"], "created": self.now(), "last_seen": self.now(),
                   "claimed": claimed, "ip": "", "node": "", "account": "", "note": "", "revoked": False, "auth": locked, "hw": body.get("hw") is True, "owner": inv.get("owner", "")}
            self.st["devices"][did] = dev
            inv["state"], inv["device"] = "used", did
            self._save()
        self._audit("phone.enrolled", device=did, name=name)
        bound = self._try_bind(dev)
        self.publish()
        return {"ok": True, "device": did, "bound": bound, "servers": self.servers(inv["host"]), "public": self.st["public_host"], "state": "ready" if bound else "waiting-tailnet", "secure": self.st["block_screenshots"]}

    def challenge(self, body: dict, ip: str) -> dict:
        ip = norm_ip(ip)
        self._limit(ip)
        dev = self._device(str(body.get("device") or ""))
        nonce = base64.urlsafe_b64encode(secrets.token_bytes(24)).decode().rstrip("=")
        with self.mu:
            self._sweep()
            if len(self.nonces) > 300:
                raise PhoneError("Too many sign-ins at once. Wait a moment.", 429, "rate")
            self.nonces[nonce] = {"device": dev["id"], "exp": self.now() + NONCE_TTL}
        return {"nonce": nonce}

    def _device(self, did: str) -> dict:
        if not self.st["enabled"]:
            raise PhoneError("Phone access is switched off in VMOS.", 403, "disabled")
        d = self.st["devices"].get(did) if DEV_RE.match(did or "") else None
        if not d:
            raise PhoneError("VMOS does not know this phone. Scan a new QR code to pair it again.", 403, "unknown-device")
        if d.get("revoked") or d.get("owner") == "preview":                                   # (a phone a Public Preview visitor paired before the phone app was closed to them)
            raise PhoneError("This phone was removed from VMOS. Scan a new QR code to pair it again.", 403, "revoked")
        return d

    def session(self, body: dict, ip: str) -> dict:
        ip = norm_ip(ip)
        self._limit(ip)
        dev = self._device(str(body.get("device") or ""))
        now = self.now()
        with self.mu:
            fails = [t for t in self.fails.get(dev["id"], []) if now - t < 300]
            if len(fails) >= 5:
                raise PhoneError("Too many wrong answers from this phone. Wait a few minutes.", 429, "rate")
            nonce = str(body.get("nonce") or "")
            n = self.nonces.pop(nonce, None)
            if not n or n["device"] != dev["id"] or n["exp"] < now:
                raise PhoneError("The sign-in took too long. Try again.", 403, "expired-nonce")
            if not verify(dev["pub"], MESSAGE.format(device=dev["id"], nonce=nonce), str(body.get("sig") or "")):
                fails.append(now)
                self.fails[dev["id"]] = fails
                self._audit("phone.refused", device=dev["id"], why="wrong signature")
                raise PhoneError("This phone could not prove who it is.", 403, "bad-signature")
            claimed = self._ips(body.get("tailnet"))
            if claimed and claimed != dev["claimed"]:
                dev["claimed"] = claimed
            self.fails.pop(dev["id"], None)
        vpn = dev.get("app") == "vpn"
        if vpn:
            bound = True
            if ip != dev.get("vpn_ip"):                                        # the VPN app signs in through its tunnel and nowhere else
                self._audit("phone.refused", device=dev["id"], why="not through the tunnel")
                raise PhoneError("This phone has to sign in through its Yado One VPN tunnel.", 403, "wrong-address")
        else:
            bound = bool(dev["ip"]) or self._try_bind(dev)
            if is_tailnet(ip) and dev["ip"] != ip:
                self._audit("phone.refused", device=dev["id"], why="wrong address")
                raise PhoneError("This address is not the one paired with this phone.", 403, "wrong-address")
        token = secrets.token_urlsafe(32)
        with self.mu:
            self.sessions[_h(token)] = {"device": dev["id"], "ip": ip, "exp": now + SESSION_TTL, "at": now}
            dev["last_seen"] = now
            self._dirty = True
        self.publish() if bound and not self.fw_state["at"] else None
        out = {"ok": True, "token": token, "state": "ready" if bound else "waiting-tailnet", "servers": self.servers(public=False) if vpn else self.servers(), "device": dev["id"], "expires_in": SESSION_TTL, "secure": self.st["block_screenshots"]}
        if not vpn:
            out["public"] = self.st["public_host"]                                   # the app learns (or forgets) the public name from an answer that came over its pinned connection
        if vpn:
            out["vpn"] = self._vpn_answer(dev, getattr(self.c, "hub", None))              # the hub's address may have moved: the app follows it, and nothing else about the tunnel can change
        return out

    # ------------------------------------------------------------------------------------------------------------------ finding the phone on Tailscale
    def _try_bind(self, dev: dict, st: dict | None = None, choose: str = "") -> bool:
        st = st or self._ts(True)
        if st.get("state") != "running":
            return False
        me_user = (st.get("me") or {}).get("user", "")
        peers = [p for p in st.get("peers", []) if p["ip4"]]
        with self.mu:
            taken = {d["ip"] for d in self.st["devices"].values() if d["ip"] and d["id"] != dev["id"] and not d.get("revoked")}
            pick = None
            if choose:
                pick = next((p for p in peers if p["ip4"] == choose), None)
            else:
                for ip in dev.get("claimed", []):
                    pick = next((p for p in peers if p["ip4"] == ip or ip in p["ips"]), None)
                    if pick:
                        break
                if not pick:
                    cand = [p for p in peers if p["os"].lower() == "android" and p["online"] and p["ip4"] not in taken]
                    pick = cand[0] if len(cand) == 1 else None
            if not pick or pick["ip4"] in taken:
                return False
            if me_user and pick["user"] and pick["user"] != me_user:
                dev["note"] = "That Tailscale device belongs to a different Tailscale account than this server."
                return False
            dev.update(ip=pick["ip4"], node=pick["name"], account=pick["account"], note="", bound_at=self.now())
            self._save()
        self._audit("phone.bound", device=dev["id"], address=dev["ip"])
        return True

    def bind(self, did: str, ip: str, admin_pw: str = "") -> dict:
        self._own_only(self.st["devices"].get(did))
        self._admin(admin_pw, "phone.bind", device=did)
        dev = self._device(did)
        if not self._try_bind(dev, choose=ip):
            raise PhoneError(dev.get("note") or "That Tailscale device is not available.", 409, "cannot-bind")
        self.publish()
        return {"ok": True}

    def remove(self, did: str, admin_pw: str = "") -> dict:
        self._own_only(self.st["devices"].get(did))
        self._admin(admin_pw, "phone.remove", device=did)
        return self._remove(did)

    def has_owned(self, owner: str) -> bool:
        """Is there any live QR code or phone that belongs to `owner`? (Asked often, so that nothing is saved when there is nothing to take away.)"""
        with self.mu:
            return any(i.get("owner") == owner and i["state"] in ("waiting", "downloaded") for i in self.st["invites"].values()) or any(
                d.get("owner") == owner and not d.get("revoked") for d in self.st["devices"].values())

    def drop_owned(self, owner: str) -> int:
        """Take away every QR code and phone that belongs to `owner` (the Public Preview's: Revert all Previewer changes). No password: the administrator asked from the Developers page."""
        n = 0
        with self.mu:
            for i in self.st["invites"].values():
                if i.get("owner") == owner and i["state"] in ("waiting", "downloaded"):
                    i["state"] = "revoked"
                    n += 1
            self._save()
        for did in [d["id"] for d in self.st["devices"].values() if d.get("owner") == owner and not d.get("revoked")]:
            self._remove(did)
            n += 1
        return n

    def _remove(self, did: str) -> dict:
        with self.mu:
            d = self.st["devices"].get(did)
            if not d:
                raise PhoneError("That phone is not in the list.", 404, "unknown")
            was_vpn = d.get("app") == "vpn" and not d.get("revoked")
            a = self._appr()
            if a is not None:
                a.remove(did, "phone removed")                                  # its two wrapped copies of the vault keys go with it
            d["revoked"], d["ip"] = True, ""
            if d.get("app") == "vpn":
                d["psk"], d["vpn_ip"], d["lane"] = "", "", {}                  # the key and the address are gone with the phone
            for k in [k for k, s in self.sessions.items() if s["device"] == did]:
                del self.sessions[k]
            self.updates.pop(did, None)
            self._save()
        self._audit("phone.removed", device=did)
        self.publish()                                                         # VMOS stops talking to that phone first ...
        if was_vpn:
            self._push_lanes_later()                                           # ... and then the hub closes its lane
        return {"ok": True}

    # ------------------------------------------------------------------------------------------------------------------ the door
    def gate(self, ip: str, cookie: str | None, path: str) -> str | None:
        """None to let the request through; a sentence when it must be refused. Only requests that arrive over Tailscale are judged."""
        ip = norm_ip(ip)
        vpn = is_vpn(ip)
        if not vpn and not is_tailnet(ip):
            return None
        if any(path == p or path.startswith(p) for p in (VPN_OPEN_PATHS if vpn else OPEN_PATHS)):
            return None
        if not self.st["enabled"]:
            return "Phone access is switched off in VMOS."
        s = self.sessions.get(_h(cookie)) if cookie else None
        now = self.now()
        if not s or s["exp"] < now or s["ip"] != ip:
            return "This phone is not signed in. Open the VMOS app."
        d = self.st["devices"].get(s["device"])
        if not d or d.get("revoked") or (d.get("vpn_ip") if vpn else d["ip"]) != ip or (d.get("app") == "vpn") != vpn:
            return "This phone is not allowed."
        d["last_seen"] = now
        self._dirty = True
        return None

    def enrolling(self) -> list[dict]:
        """While a QR code is waiting to be scanned: the Android phones on this server's own Tailscale account that are not paired yet. They may open the install page and pair, and nothing else."""
        now = self.now()
        if not self.st["enabled"] or not any(i["state"] in ("waiting", "downloaded") and i["expires"] >= now and i.get("app", "tailscale") == "tailscale" for i in list(self.st["invites"].values())):
            return []
        st = self._ts()
        if st.get("state") != "running":
            return []
        me_user = (st.get("me") or {}).get("user", "")
        taken = {d["ip"] for d in list(self.st["devices"].values()) if d["ip"] and not d.get("revoked")}
        out = []
        for p in st.get("peers", []):
            if not p["ip4"] or p["ip4"] in taken or p["os"].lower() != "android":
                continue
            if me_user and p["user"] and p["user"] != me_user:
                continue
            out.append({"ip": p["ip4"], "name": p["name"], "online": p["online"]})
        return out[:20]

    def firewall_plan(self) -> dict:
        devs = [] if not self.st["enabled"] else [{"id": d["id"], "ip": d["ip"]} for d in self.st["devices"].values() if d["ip"] and not d.get("revoked")]
        return {"if": self.ts_if, "port": self.c.cfg.port, "devices": devs, "enrolling": [x["ip"] for x in self.enrolling()]}

    def publish(self):
        """Give the firewall the new list of phones. The root helper may take a few seconds, so it happens in the background."""
        fw = getattr(self.c, "fw", None)
        if not fw:
            return
        with self._pub_lock:
            if self.fw_state.get("applying"):
                self._pub_again = True
                return
            self.fw_state["applying"] = True

        def go():
            while True:
                try:
                    r = fw.republish()
                    self.fw_state.update(ok=bool(r.get("ok")), error=str(r.get("error", ""))[:300], at=self.now())
                except Exception as e:
                    self.fw_state.update(ok=False, error=f"{type(e).__name__}: {str(e)[:200]}", at=self.now())
                with self._pub_lock:
                    if not self._pub_again:
                        self.fw_state["applying"] = False
                        return
                    self._pub_again = False
        threading.Thread(target=go, daemon=True).start()

    def tick(self):
        """Every few seconds: look for phones that have not been found on Tailscale yet, forget old passes, save what changed."""
        now = self.now()
        with self.mu:
            self._sweep()
            waiting = [d for d in self.st["devices"].values() if not d["ip"] and not d.get("revoked") and d.get("app") != "vpn"]
        if waiting and self.st["enabled"] and now - self._bound_at > 8:
            self._bound_at = now
            st = self._ts(True)
            changed = False
            for d in waiting:
                changed = self._try_bind(d, st) or changed
            if changed:
                self.publish()
        if self.st["enabled"] or self._enrolling_ips:                              # the install window follows the phones on Tailscale: a phone that joins after the QR code was made is let in within seconds
            now_ips = sorted(x["ip"] for x in self.enrolling())
            if now_ips != self._enrolling_ips:
                self._enrolling_ips = now_ips
                self.publish()
        if self.st["enabled"] and now - self._lanes_at > LANES_EVERY and self._vpn_devices():
            self._lanes_at = now
            self._push_lanes_later()                                               # the hub keeps its lanes; this only notices if it was rebuilt and its ports changed
        self._nudge(now)
        if self._dirty and now - self._saved > 60:
            self._save()

    def _nudge(self, now: float):
        """A tunnel that has nobody on it sends nothing, so the hub would never learn where VMOS is. One empty datagram to each quiet phone's tunnel address makes the kernel start a
        handshake towards the hub, which keeps the way open both ways. Phones that were heard from in the last two minutes already keep it open."""
        if now - getattr(self, "_nudged", 0) < 20 or not self.st["enabled"]:
            return
        self._nudged = now
        quiet = [d["vpn_ip"] for d in self._vpn_devices() if d.get("vpn_ip") and now - d.get("last_seen", 0) > 120]
        if not quiet:
            return
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(0.2)
            s.bind((str(PV.VMOS_IP), 0))                                           # only possible once the tunnel interface exists; until then there is nobody to knock for
            for ip in quiet:
                try:
                    s.sendto(b"", (ip, 9))
                except OSError:
                    pass
        except OSError:
            pass
        finally:
            s.close()

    # ------------------------------------------------------------------------------------------------------------------ fingerprint approval (approvals.py)
    def _vpn_pass(self, cookie, ip) -> dict:
        d = self._pass(cookie, ip)
        if d.get("app") != "vpn":
            raise PhoneError("Fingerprint approval is only for the Yado One VPN app.", 400, "wrong-app")
        if self._appr() is None:
            raise PhoneError("Fingerprint approval is not available here.", 400, "staging")
        return d

    def approvals_arm(self, did: str, admin_pw: str = "") -> dict:
        """The administrator, at VMOS, allows this phone to switch fingerprint approval on (needs the real admin password, never an open window): the app has five minutes to finish."""
        a = self._appr()
        d = self._device(did)
        if a is None or d.get("app") != "vpn":
            raise PhoneError("Fingerprint approval is only for phones paired with the Yado One VPN app.", 400, "wrong-app")
        a.ensure_hub_version()                                           # right after Yado One starts nothing has read the hub's version yet: ask it now rather than send the administrator to a test button
        why = a.hub_ready()
        if why:
            raise PhoneError(why, 409, "hub")
        key = self.c.admin(admin_pw or None, "phone.approvals.arm", strict=True, device=did)
        a.arm(did, key)
        return {"ok": True, "expires_in": 300}

    def approvals_off(self, did: str) -> dict:
        a = self._appr()
        if a is None or did not in self.st["devices"]:
            raise PhoneError("That phone is not in the list.", 404, "unknown")
        a.remove(did, "switched off in VMOS")                                   # tightening needs no password
        return {"ok": True}

    def approvals_enable(self, body: dict, ip: str, cookie: str | None) -> dict:
        d = self._vpn_pass(cookie, ip)
        try:
            return self._appr().enable(d, body)
        except PhoneError:
            raise

    def _note_version(self, d: dict, ver, name=None):
        """Which version of the app a phone says it runs (from its state call or its daily update check), for the APP page."""
        if not isinstance(ver, int) or isinstance(ver, bool) or not 0 < ver < 2 ** 31:
            return
        nm = "".join(ch for ch in name if ch.isalnum() or ch in ".-")[:20] if isinstance(name, str) else ""
        with self.mu:
            if d.get("app_code") != ver or (nm and d.get("app_name") != nm):
                d["app_code"] = ver
                if nm:
                    d["app_name"] = nm
                self._dirty = True

    def update_notice(self, did: str) -> dict:
        """The button on a phone's row: tell that phone now that an update of its app is ready."""
        a = self._appr()
        d = self.st["devices"].get(did)
        if a is None or not d or d.get("revoked") or d.get("app") != "vpn":
            raise PhoneError("That phone is not a Yado One VPN app phone in this list.", 404, "unknown")
        try:
            out = a.notify_update(did)
        except PhoneError:
            raise
        self._audit("phone.update-notice", device=did)
        return out

    def approvals_state(self, ip: str, cookie: str | None, body: dict | None = None) -> dict:
        d = self._vpn_pass(cookie, ip)
        a = self._appr()
        if isinstance(body, dict):
            ver, name = body.get("ver"), body.get("ver_name")
            self._note_version(d, ver, name)
            if a.is_on(d["id"]):
                a.set_caps(d["id"], body.get("caps") if "caps" in body else None, ver, name)       # what this version of the app can answer, and which version it is
        return {"ok": True, "on": a.is_on(d["id"]), "armed": a.armed_for(d["id"]), "why_not": "" if a.is_on(d["id"]) else a.hub_ready()}

    def approvals_disable(self, ip: str, cookie: str | None) -> dict:
        d = self._vpn_pass(cookie, ip)
        self._appr().remove(d["id"], "switched off in the app")
        return {"ok": True}

    # ------------------------------------------------------------------------------------------------------------------ updates of the app itself
    def _pass(self, cookie: str | None, ip: str) -> dict:
        """The paired phone that holds this pass (from a sign-in made from this address), or PhoneError. These doors are not open ones: only a phone that has just signed in may ask."""
        ip = norm_ip(ip)
        self._limit(ip, 30)
        if not self.st["enabled"]:
            raise PhoneError("Phone access is switched off in VMOS.", 403, "disabled")
        s = self.sessions.get(_h(cookie)) if cookie else None
        if not s or s["exp"] < self.now() or s["ip"] != ip:
            raise PhoneError("This phone is not signed in. Open the VMOS app.", 403, "no-pass")
        d = self.st["devices"].get(s["device"])
        if not d or d.get("revoked"):
            raise PhoneError("This phone is not allowed.", 403, "no-pass")
        return d

    def pass_device(self, cookie: str | None, ip: str):
        """The paired phone that holds this pass, or None. Like _pass but with no rate limit and no exception: for read-only checks such as /api/system/info, which runs on every page load."""
        if not self.st["enabled"]:
            return None
        s = self.sessions.get(_h(cookie)) if cookie else None
        if not s or s["exp"] < self.now() or s["ip"] != norm_ip(ip):
            return None
        d = self.st["devices"].get(s["device"])
        if not d or d.get("revoked"):
            return None
        return d

    def finger_signin(self, cookie: str | None, ip: str) -> dict:
        """Console sign-in from the paired app with the fingerprint (or screen lock) in place of the authenticator code. Nothing the page says is believed: the proof is the pass itself. A phone
        paired with the lock on can only sign for a pass within a minute of its owner confirming at the phone's own lock (Android makes that check, see KeystoreSig.java), so a pass that is
        only just made means the owner was there a moment ago. Each pass does this once, and only while it is that new; after that the app has to ask for the fingerprint again."""
        ip = norm_ip(ip)
        self._limit(ip, 30)
        with self.mu:
            d = self.pass_device(cookie, ip)
            if not d:
                raise PhoneError("This phone is not signed in. Open the Yado One app.", 403, "no-pass")
            if d.get("auth") is not True:
                raise PhoneError("This phone was paired without the fingerprint lock. Use the authenticator code.", 403, "no-lock")
            s = self.sessions[_h(cookie)]
            if s.get("finger") or not 0 <= self.now() - s.get("at", 0) <= FINGER_FRESH:
                raise PhoneError("Your fingerprint check has run out. Leave the app for half a minute, open it again and confirm your fingerprint, or use the code.", 403, "finger-old")
            s["finger"] = True
            d["last_seen"] = self.now()
            self._dirty = True
        self._audit("phone.app-signin", device=d["id"], via="fingerprint")
        return d

    def app_signin(self, cookie: str | None, ip: str, code: str, verify) -> dict:
        """TOTP-only console sign-in from the paired app: the pass proves this is the enrolled phone (possession), `verify(code)` proves the authenticator code (knowledge). Together they stand in
        for the volume password, so the app signs in with the code alone. Returns the device; the caller mints the console session. Rate-limited per address and per phone, like an app sign-in."""
        ip = norm_ip(ip)
        self._limit(ip, 30)
        d = self.pass_device(cookie, ip)
        if not d:
            raise PhoneError("This phone is not signed in. Open the Yado One app.", 403, "no-pass")
        now = self.now()
        with self.mu:
            fails = [t for t in self.fails.get(d["id"], []) if now - t < 300]
            self.fails[d["id"]] = fails
            if len(fails) >= 5:
                raise PhoneError("Too many wrong codes from this phone. Wait a few minutes.", 429, "rate")
        ok = False
        if code:
            try:
                ok = bool(verify(code))
            except Exception:                                                          # noqa: BLE001  (a locked vault or any verify failure is just "not signed in")
                ok = False
        if not ok:
            with self.mu:
                self.fails.setdefault(d["id"], []).append(now)
            self._audit("phone.refused", device=d["id"], why="wrong code")
            raise PhoneError("That authenticator code didn't match. Open Microsoft or Google Authenticator and enter the current 6-digit code (or a recovery code).", 403, "bad-code")
        with self.mu:
            self.fails.pop(d["id"], None)
            d["last_seen"] = now
            self._dirty = True
        self._audit("phone.app-signin", device=d["id"])
        return d

    def update_info(self, body: dict, ip: str, cookie: str | None) -> dict:
        """Is there a newer copy of the app than the one this phone runs? If so, make it now (this phone's own copy, signed by this server) and say what it is."""
        d = self._pass(cookie, ip)
        kind = d.get("app", "tailscale")
        if body.get("app") not in (None, "", kind):
            raise PhoneError("This phone's pairing is for the other VMOS app.", 400, "wrong-app")
        try:
            have = int(body.get("code"))
        except (TypeError, ValueError):
            raise PhoneError("The app did not say which version it is.", 400, "bad-request") from None
        self._note_version(d, have if 0 < have < 2 ** 31 else None)
        meta = template_meta(self.templates[kind])
        if not meta or not 0 < have < 2 ** 31 or meta["code"] <= have:
            return {"ok": True, "available": False}
        https = self.https()
        if not https["ok"]:
            return {"ok": True, "available": False}
        key, cert = self._identity()
        cfg = {"v": 1, "invite": "", "install": d["install"], "fp": https["fingerprint"], "servers": self.servers(public=False) if kind == "vpn" else self.servers(), "name": "VMOS", "auth": bool(d.get("auth")), "secure": self.st["block_screenshots"], "public": "" if kind == "vpn" else self.st["public_host"]}
        data = A.stamp_and_sign(self.templates[kind].read_bytes(), {"assets/vmos-enroll.json": json.dumps(cfg, separators=(",", ":")).encode()}, key, cert)
        sha = hashlib.sha256(data).hexdigest()
        with self.mu:
            now = self.now()
            for k in [k for k, u in self.updates.items() if u["exp"] < now]:
                del self.updates[k]
            self.updates[d["id"]] = {"code": meta["code"], "data": data, "sha": sha, "exp": now + UPDATE_TTL}
        self._audit("phone.update-offered", device=d["id"], have=have, offered=meta["code"])
        return {"ok": True, "available": True, "code": meta["code"], "name": meta["name"], "notes": meta["notes"], "size": len(data), "sha256": sha, "path": f"/app/api/update/apk/{meta['code']}"}

    def update_apk(self, code: int, ip: str, cookie: str | None) -> bytes:
        d = self._pass(cookie, ip)
        u = self.updates.get(d["id"])
        if not u or u["code"] != code or u["exp"] < self.now():
            raise PhoneError("That update is no longer offered. Open the app again to check.", 404, "expired")
        self._audit("phone.update-sent", device=d["id"], code=code)
        return u["data"]
