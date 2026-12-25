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
import re

from ..crypto import PolicyError

TABLE = "vmos_outside"
BRIDGE_TABLE = "vmos_isolate"                       # machines quarantined by SmartSecurity: also cut off from the other machines in their own zone (frames between machines in one zone never reach the inet table)
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}\Z")
TAP_RE = re.compile(r"^vt[0-9a-f]{10}\Z")           # a machine's own network port on this server (compile.tap_name)
MAX_IPS = 400


def usable(x) -> str:
    """The address as it would stand in a list here, or "" when it could not: IPv4 only, and not this server's own loopback, a link-local, multicast or empty address (the test of _ips below).
    Whoever writes an address down for these lists asks first: check() refuses a WHOLE plan for one address like that. The table then stays as it was last applied: nobody new is cut off or
    quarantined, and nobody is let back in, until the odd address is gone."""
    try:
        ip = ipaddress.IPv4Address(str(x))
    except ValueError:
        return ""
    return "" if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local else str(ip)


def tidy(plan):
    """A plan with every entry left out that check() would refuse the whole plan for: an address it cannot use, a hardware address or a network port that is not one. The control service
    passes what it sends through here. The lists come from different places (the health check, the computers an administrator typed for the directory, SmartSecurity's records), and one
    odd entry in one of them must not stop every other computer and machine from being cut off. What is left out could not have been cut off by this table anyway. Anything that is not a
    plan is handed back as it is, and so are its other fields: check() says what is wrong with them."""
    if not isinstance(plan, dict):
        return plan
    out = dict(plan)

    def kept(key, fit):
        if key not in out:
            return
        vals, seen = out[key] if isinstance(out[key], (list, tuple, set)) else [], []
        for x in vals:
            v = fit(x)
            if v and v not in seen:
                seen.append(v)
        out[key] = seen
    for k in ("secluded", "hold", "hold_to", "isolated"):
        kept(k, usable)
    kept("isolated_macs", lambda x: str(x).lower() if MAC_RE.match(str(x).lower()) else "")
    kept("isolated_taps", lambda x: str(x) if TAP_RE.match(str(x)) else "")
    return out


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
    macs = []
    for x in list(plan.get("isolated_macs") or [])[:MAX_IPS + 1]:
        x = str(x).lower()
        if not MAC_RE.match(x):
            raise PolicyError("A hardware address in the quarantine list is not valid.")
        if x not in macs:
            macs.append(x)
    taps = []
    for x in list(plan.get("isolated_taps") or [])[:MAX_IPS + 1]:
        x = str(x)
        if not TAP_RE.match(x):
            raise PolicyError("A network port in the quarantine list is not valid.")
        if x not in taps:
            taps.append(x)
    if len(macs) > MAX_IPS or len(taps) > MAX_IPS:
        raise PolicyError("There are more computers in the quarantined list than Yado One allows.")
    return {"port": port, "secluded": _ips(plan.get("secluded"), "secluded"), "hold": _ips(plan.get("hold"), "waiting"), "hold_to": _ips(plan.get("hold_to"), "directory"),
            "isolated": _ips(plan.get("isolated"), "quarantined"), "isolated_macs": macs, "isolated_taps": taps}


def active(p: dict | None) -> bool:
    """Is there anything in a checked plan that needs a table."""
    return bool(p and (p["secluded"] or (p["hold"] and p["hold_to"]) or p["isolated"] or p["isolated_macs"] or p.get("isolated_taps")))


def remove_text() -> str:
    """Take the table away (also fine when there is none)."""
    return f"add table inet {TABLE}\ndelete table inet {TABLE}\nadd table bridge {BRIDGE_TABLE}\ndelete table bridge {BRIDGE_TABLE}\n"


def ruleset(plan: dict) -> str:
    """nft text for a checked plan. Replaces the table whole, in one step. Nothing to cut off: no table at all."""
    p = check(plan)
    if not active(p):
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
    lines += ["  }", "  set isolated4 {", "    type ipv4_addr"]
    if p["isolated"]:
        lines.append(f"    elements = {{ {', '.join(p['isolated'])} }}")
    lines += ["  }",
              "  chain forward {", "    type filter hook forward priority -60; policy accept;",
              '    ip saddr @isolated4 counter drop comment "quarantined-from"',
              '    ip daddr @isolated4 counter drop comment "quarantined-to"',
              '    ip saddr @secluded4 counter drop comment "secluded-from"',
              '    ip daddr @secluded4 counter drop comment "secluded-to"',
              '    ip saddr @hold4 ip daddr @holdto4 counter drop comment "waiting-to-directory"',
              "  }", "  chain input {", "    type filter hook input priority -60; policy accept;",
              '    ip saddr @isolated4 counter drop comment "quarantined-in"',
              f'    ip saddr @secluded4 tcp dport {p["port"]} accept comment "secluded-may-report"',
              '    ip saddr @secluded4 counter drop comment "secluded-in"',
              "  }", "  chain output {", "    type filter hook output priority -60; policy accept;",
              '    ip daddr @isolated4 counter drop comment "quarantined-out"',
              f'    ip daddr @secluded4 tcp sport {p["port"]} accept comment "secluded-may-be-answered"',
              '    ip daddr @secluded4 counter drop comment "secluded-out"',
              "  }", "}"]
    taps = p.get("isolated_taps") or []
    if p["isolated_macs"] or taps:
        # Inside the zone's own switch (the bridge), where frames between two machines of one zone pass without ever reaching the tables above. By hardware address, and by the machine's
        # own network port on this server: whatever address a quarantined machine gives itself, nothing leaves its port and nothing is delivered to it (forward: to other machines;
        # input / output: to and from this server, which is also the way to every other network).
        ports = "{ " + ", ".join(f'"{t}"' for t in taps) + " }"
        lines += [f"table bridge {BRIDGE_TABLE} {{"]
        if p["isolated_macs"]:
            lines += ["  set isomac {", "    type ether_addr", f"    elements = {{ {', '.join(p['isolated_macs'])} }}", "  }"]
        lines += ["  chain forward {", "    type filter hook forward priority -300; policy accept;"]
        if p["isolated_macs"]:
            lines += ['    ether saddr @isomac counter drop comment "quarantined-frame-from"', '    ether daddr @isomac counter drop comment "quarantined-frame-to"']
        if taps:
            lines += [f'    iifname {ports} counter drop comment "quarantined-port-from"', f'    oifname {ports} counter drop comment "quarantined-port-to"']
        lines += ["  }"]
        if taps:
            lines += ["  chain input {", "    type filter hook input priority -300; policy accept;", f'    iifname {ports} counter drop comment "quarantined-port-in"', "  }",
                      "  chain output {", "    type filter hook output priority -300; policy accept;", f'    oifname {ports} counter drop comment "quarantined-port-out"', "  }"]
        lines += ["}"]
    return "\n".join(lines) + "\n"
