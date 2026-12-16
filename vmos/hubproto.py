"""What the VMOS hub and VMOS itself agree on. Standard library only, and it imports nothing from the rest of VMOS, because the very same file is installed on the hub
(hub/install.sh copies it next to the relay) and a mistake in one copy would be a mistake in both.

The hub is an untrusted relay: it passes WireGuard packets between a phone and VMOS and never holds a key that could open one. To avoid forwarding junk it checks only the outside of
a packet (its type and length, and for the two handshake messages the "mac1" field, which anybody who knows the receiver's public key can compute). Everything that actually
protects the traffic (who may connect, what is encrypted, what is allowed through) happens between the phone and VMOS, not here.

A "lane" is one phone's path through the hub: two UDP ports, one for the phone and one for VMOS. A lane is described by the two public keys it joins."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import re

PROTO = 1                                            # the version of the conversation between VMOS and the hub (VMOS refuses a hub that speaks another)
HUB_VERSION = "1.1"                                  # the version of the hub program itself (shown on the Firewall page). 1.1 added the mailbox on each lane (approvals from the phone)
MAILBOX_MIN_VERSION = "1.1"                          # the first hub version that carries the phone approval mailbox
DEFAULT_PORTS = (51800, 51899)                       # UDP ports the relay uses: one pair per lane
MAX_JSON = 16384                                     # the most the control command reads
LANE_ID = re.compile(r"^[A-Za-z0-9_-]{1,24}\Z")
SELFTEST = "selftest"                                # the lane VMOS makes for a moment to check the hub works from end to end

# the four WireGuard messages and the sizes that are fixed
HANDSHAKE_INIT, HANDSHAKE_RESP, COOKIE, DATA = 1, 2, 3, 4
SIZES = {HANDSHAKE_INIT: 148, HANDSHAKE_RESP: 92, COOKIE: 64}
MAX_PACKET = 1600


class ProtoError(ValueError):
    """Something that does not fit the rules, in words that can be shown as they are."""


def key_bytes(b64: str) -> bytes:
    """A WireGuard key as 32 bytes. Only the one canonical spelling is accepted (44 characters of base64), so a key can be compared as text."""
    if not isinstance(b64, str) or len(b64) != 44:
        raise ProtoError("A key must be 44 characters long.")
    try:
        raw = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        raise ProtoError("A key is not valid base64.") from None
    if len(raw) != 32 or base64.b64encode(raw).decode() != b64:
        raise ProtoError("A key must be exactly 32 bytes.")
    return raw


def packet_kind(pkt: bytes) -> int:
    """1 to 4 for a packet that has the shape of a WireGuard message, 0 for anything else."""
    n = len(pkt)
    if n < 32 or n > MAX_PACKET or pkt[1:4] != b"\0\0\0":
        return 0
    t = pkt[0]
    if t in SIZES:
        return t if n == SIZES[t] else 0
    if t == DATA:
        return DATA if n % 16 == 0 else 0           # 16 bytes of header, the payload padded to 16, 16 bytes of tag
    return 0


def _mac1_key(receiver_pub: bytes) -> bytes:
    return hashlib.blake2s(b"mac1----" + receiver_pub).digest()


def _mac1_span(kind: int) -> int:
    return 116 if kind == HANDSHAKE_INIT else 60


def mac1_ok(pkt: bytes, kind: int, receiver_pub: bytes) -> bool:
    """Does a handshake message carry the right mac1 for the party it is addressed to? (WireGuard's own way of telling a real handshake from noise.)"""
    if kind not in (HANDSHAKE_INIT, HANDSHAKE_RESP):
        return True
    cut = _mac1_span(kind)
    want = hashlib.blake2s(pkt[:cut], key=_mac1_key(receiver_pub), digest_size=16).digest()
    return hmac.compare_digest(want, pkt[cut:cut + 16])


def with_mac1(body: bytes, kind: int, receiver_pub: bytes) -> bytes:
    """A handshake-shaped packet with a correct mac1 (and an empty mac2): what the self-test sends. `body` is everything before the two macs."""
    cut = _mac1_span(kind)
    if len(body) != cut:
        raise ProtoError("That is not the right length for this message.")
    return body + hashlib.blake2s(body, key=_mac1_key(receiver_pub), digest_size=16).digest() + b"\0" * 16


# ---- the mailbox on a lane (phone approvals) --------------------------------------------------------------------------------------------------------------
# A lane also carries a small store-and-forward mailbox in each direction, for the sealed messages of the phone approval feature (see vmos/approvals.py). The hub still holds no key and
# reads nothing: it moves opaque sealed messages between "the phone listening on the lane's phone port" and "VMOS listening on its vmos port", keeps a few for two minutes, and
# checks only the outside: the magic, the type, the length and a 16-byte check made from a PUBLIC key of the lane (like WireGuard's mac1, it keeps scanners out; it is not a secret).
# A sender may not spoof its way into being a listener: a listener is registered only after it has echoed a cookie made for its own address.
MB_MAGIC = b"VMBX"
MB_HELLO, MB_COOKIE, MB_MSG, MB_ACK, MB_DROP = 1, 2, 3, 4, 5
MB_MAX_MSG = 900                                     # the most one sealed message may weigh (a datagram that fits any path without being cut)
MB_QUEUE = 4                                         # messages kept per direction
MB_TTL_S = 150                                       # how long a message is kept for a listener that is not there
MB_LISTEN_S = 80                                     # a listener that has not said hello for this long is not pushed to (it picks the messages up with its next hello)
MB_TAG = 8


def mb_key(pub: bytes) -> bytes:
    return hashlib.blake2s(b"vmbx----" + pub).digest()


def mb_pack(typ: int, body: bytes, check_pub: bytes | None) -> bytes:
    """A mailbox datagram. `check_pub` is the public key the receiving hub checks it against (None for the hub's own answers, which carry no check)."""
    head = MB_MAGIC + bytes([typ]) + body
    return head + (hashlib.blake2s(head, key=mb_key(check_pub), digest_size=16).digest() if check_pub is not None else b"")


def mb_unpack(pkt: bytes, check_pub: bytes | None) -> tuple[int, bytes] | None:
    """(type, body) of a well-formed mailbox datagram, else None. With `check_pub` the 16-byte check must verify."""
    if len(pkt) < 5 or len(pkt) > 5 + MB_MAX_MSG + 16 or pkt[:4] != MB_MAGIC:
        return None
    if check_pub is None:
        return pkt[4], pkt[5:]
    if len(pkt) < 5 + 16:
        return None
    head, tag = pkt[:-16], pkt[-16:]
    if not hmac.compare_digest(hashlib.blake2s(head, key=mb_key(check_pub), digest_size=16).digest(), tag):
        return None
    return head[4], head[5:]


def mb_tag(msg: bytes) -> bytes:
    """The short name the two ends use for a message when one says "that one is done"."""
    return hashlib.sha256(msg).digest()[:MB_TAG]


# ---- lanes ------------------------------------------------------------------------------------------------------------------------------------------------
def check_ports(lo: int, hi: int) -> tuple[int, int]:
    if not (1024 <= lo < hi <= 65535) or (hi - lo + 1) < 2:
        raise ProtoError("The port range is not valid. Use ports between 1024 and 65535, at least two.")
    if lo % 2:
        raise ProtoError("The first port of the range must be even, so that each lane gets a pair.")
    return lo, hi


def max_lanes(lo: int, hi: int) -> int:
    return (hi - lo + 1) // 2


def check_lanes(lanes) -> list[dict]:
    """The lanes VMOS wants, checked: [{"id", "phone_pub", "vmos_pub"}]. Nothing but those three fields is kept."""
    if not isinstance(lanes, list) or len(lanes) > 200:
        raise ProtoError("The list of lanes is not valid.")
    out, seen = [], set()
    for ln in lanes:
        if not isinstance(ln, dict) or not LANE_ID.match(str(ln.get("id", ""))):
            raise ProtoError("A lane has no valid name.")
        lid = str(ln["id"])
        if lid in seen:
            raise ProtoError("Two lanes have the same name.")
        seen.add(lid)
        key_bytes(ln.get("phone_pub"))
        key_bytes(ln.get("vmos_pub"))
        out.append({"id": lid, "phone_pub": ln["phone_pub"], "vmos_pub": ln["vmos_pub"]})
    return out


def assign_ports(wanted: list[dict], current: list[dict], lo: int, hi: int) -> list[dict]:
    """Give every wanted lane its two ports. A lane that already has ports keeps them (so phones never have to be told a new port); new lanes take the lowest free pair."""
    lo, hi = check_ports(lo, hi)
    if len(wanted) > max_lanes(lo, hi):
        raise ProtoError(f"This hub has room for {max_lanes(lo, hi)} lanes. Widen its port range, or remove a phone.")
    have = {c["id"]: c["phone_port"] for c in current if isinstance(c, dict) and isinstance(c.get("phone_port"), int)
            and lo <= c["phone_port"] <= hi - 1 and c["phone_port"] % 2 == lo % 2}
    used = set()
    for ln in wanted:                                  # a port pair belongs to one lane only, even if the old list was damaged
        p = have.get(ln["id"])
        if p is not None and p not in used:
            used.add(p)
        else:
            have.pop(ln["id"], None)
    free = (p for p in range(lo, hi, 2) if p not in used)
    out = []
    for ln in wanted:
        p = have.get(ln["id"])
        if p is None:
            p = next(free)
        out.append({**ln, "phone_port": p, "vmos_port": p + 1})
    return out


def client_ip(ssh_connection: str) -> str:
    """The IPv4 address VMOS is connecting from, from SSH's own SSH_CONNECTION ("client_ip client_port server_ip server_port"). The relay is IPv4 only on purpose."""
    parts = (ssh_connection or "").split()
    if len(parts) != 4:
        raise ProtoError("The connection did not say where it came from.")
    try:
        ip = ipaddress.ip_address(parts[0])
    except ValueError:
        raise ProtoError("The connection did not say where it came from.") from None
    if ip.version != 4:
        raise ProtoError("VMOS connected over IPv6. The hub relays IPv4 only: make VMOS connect over IPv4.")
    return str(ip)
