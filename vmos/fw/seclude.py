"""The firewall's seclusion table: computers that are cut off from VMOS until they are fixed.

A computer outside VMOS that fails the health check (see health.py) is "secluded". That has to happen by itself, at any hour, with nobody typing the admin password, so it must not go
through the policy (which only changes with that password). It is a small table of its own, like the phone door (phone.py), and no other firewall change ever touches it:

  secluded   whatever such a computer sends through this server is dropped, and so is everything sent to it: no machine, no zone, no directory. It may still open the VMOS web page, and
             nothing else on this server, so that it can report that it has been fixed and be let back in.
  hold       a computer that is expected to join (it is on the list of computers for the directory) but has not been enrolled in the health check yet: it may not reach the directory
             server, and everything else is as before.

It touches nothing but those addresses. The control service sends structured data and the root helper builds the text here, so nothing a person typed ever reaches nft.
"""
from __future__ import annotations

import ipaddress

from ..crypto import PolicyError

TABLE = "vmos_outside"
MAX_IPS = 400


def _ips(raw, what: str) -> list[str]:
    out = []
    for x in list(raw or [])[:MAX_IPS + 1]:
        try:
            ip = ipaddress.IPv4Address(str(x))
        except ValueError:
            raise PolicyError(f"An address in the {what} list is not valid.") from None
        if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
            raise PolicyError(f"An address in the {what} list is not one a computer can have.")
        if str(ip) not in out:
            out.append(str(ip))
    if len(out) > MAX_IPS:
        raise PolicyError(f"There are more computers in the {what} list than Yado One allows.")
    return out


def check(plan, web_port: int = 8443) -> dict | None:
    """The plan as the helper will use it, or PolicyError. None (an older control service) means no table. plan: {"port": 8443, "secluded": [ips], "hold": [ips], "hold_to": [ips of the directory server]}"""
    if plan is None:
        return None
    if not isinstance(plan, dict):
        raise PolicyError("The seclusion plan is not valid.")
    try:
        port = int(plan["port"] if plan.get("port") is not None else web_port)
    except (TypeError, ValueError):
        raise PolicyError("The Yado One port is not valid.") from None
    if not 1 <= port <= 65535:
        raise PolicyError("The Yado One port is not valid.")
    return {"port": port, "secluded": _ips(plan.get("secluded"), "secluded"), "hold": _ips(plan.get("hold"), "waiting"), "hold_to": _ips(plan.get("hold_to"), "directory")}


def remove_text() -> str:
    """Take the table away (also fine when there is none)."""
    return f"add table inet {TABLE}\ndelete table inet {TABLE}\n"


def ruleset(plan: dict) -> str:
    """nft text for a checked plan. Replaces the table whole, in one step. Nothing to cut off: no table at all."""
    p = check(plan)
    if not p or not (p["secluded"] or (p["hold"] and p["hold_to"])):
        return remove_text()
    lines = [remove_text().rstrip("\n"), f"table inet {TABLE} {{", "  set secluded4 {", "    type ipv4_addr"]
    if p["secluded"]:
        lines.append(f"    elements = {{ {', '.join(p['secluded'])} }}")
    lines += ["  }", "  set hold4 {", "    type ipv4_addr"]
    if p["hold"]:
        lines.append(f"    elements = {{ {', '.join(p['hold'])} }}")
    lines += ["  }", "  set holdto4 {", "    type ipv4_addr"]
    if p["hold_to"]:
        lines.append(f"    elements = {{ {', '.join(p['hold_to'])} }}")
    lines += ["  }",
              "  chain forward {", "    type filter hook forward priority -60; policy accept;",
              '    ip saddr @secluded4 counter drop comment "secluded-from"',
              '    ip daddr @secluded4 counter drop comment "secluded-to"',
              '    ip saddr @hold4 ip daddr @holdto4 counter drop comment "waiting-to-directory"',
              "  }", "  chain input {", "    type filter hook input priority -60; policy accept;",
              f'    ip saddr @secluded4 tcp dport {p["port"]} accept comment "secluded-may-report"',
              '    ip saddr @secluded4 counter drop comment "secluded-in"',
              "  }", "  chain output {", "    type filter hook output priority -60; policy accept;",
              f'    ip daddr @secluded4 tcp sport {p["port"]} accept comment "secluded-may-be-answered"',
              '    ip daddr @secluded4 counter drop comment "secluded-out"',
              "  }", "}"]
    return "\n".join(lines) + "\n"
