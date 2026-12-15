"""Asking a name server one real question, so a Windows patch is not started (a machine switched off, 30 to 90 minutes) when the machines' name servers cannot answer.

VMOS hands every machine its own name server, which passes questions on to the servers under “Name servers machines use” (Network page, Overview tab). If those cannot be reached from this server
(a network that blocks 9.9.9.9, for example) Windows cannot look up the update servers and Windows Update stops with error 0x8024402C. Standard library only: one UDP question per server.
"""
from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import time

NAME = "download.windowsupdate.com"                  # a name every Windows Update client needs
RCODES = {1: "format error", 2: "server failure", 3: "no such name", 4: "not implemented", 5: "refused"}


def question(name: str, ident: int) -> bytes:
    """A standard query for the A records of `name`, asking the server to look it up for us."""
    out = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        b = label.encode("ascii")
        if not 0 < len(b) < 64:
            raise ValueError("bad name")
        out += bytes([len(b)]) + b
    return out + b"\x00" + struct.pack(">HH", 1, 1)


def read_answer(data: bytes, ident: int) -> tuple[bool, str]:
    """(answered with an address, plain description). Anything that is not a reply to our question counts as no answer."""
    if len(data) < 12:
        return False, "a reply that was too short"
    rid, flags, _qd, an = struct.unpack(">HHHH", data[:8])
    if rid != ident or not flags & 0x8000:
        return False, "a reply that was not for this question"
    rcode = flags & 0x0F
    if rcode:
        return False, "it said: " + RCODES.get(rcode, f"error {rcode}")
    if an == 0 and not flags & 0x0200:                # no records, and the answer is not just cut short
        return False, "it had no address for the name"
    return True, "answered"


def ask(server: str, name: str = NAME, timeout: float = 2.5) -> tuple[bool, str]:
    """Ask one name server (an IPv4 or IPv6 address). Never raises."""
    try:
        ip = ipaddress.ip_address(server)
    except ValueError:
        return False, "not an address"
    ident = secrets.randbits(16)
    sock = socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(question(name, ident), (str(ip), 53))
        end = time.monotonic() + timeout
        while True:
            sock.settimeout(max(0.05, end - time.monotonic()))
            data, src = sock.recvfrom(4096)
            if src[0] == str(ip):
                return read_answer(data, ident)
            if time.monotonic() >= end:
                return False, "no answer"
    except socket.timeout:
        return False, "no answer"
    except OSError as e:
        return False, (e.strerror or type(e).__name__)[:60]
    finally:
        sock.close()


def probe(servers, name: str = NAME, timeout: float = 2.5, asker=ask) -> list[dict]:
    """[{"server", "ok", "detail"}] in the order given; stops asking after the first that answers."""
    out = []
    for s in list(servers)[:4]:
        ok, detail = asker(str(s), name, timeout)
        out.append({"server": str(s), "ok": ok, "detail": detail})
        if ok:
            break
    return out
