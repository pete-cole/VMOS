"""Computers outside VMOS that need to reach Active Directory.

The directory server lives in a VMOS zone, behind the VMOS server. A computer on the local network (or on the VPN) can reach it when
  1. the firewall lets it (the rules made here: only the computers that were listed, or the whole network if the person chose that),
  2. it knows the way to the directory's network (a "route": the VMOS server is the gateway), and
  3. it asks the directory for the domain's names (DNS), without losing its normal name service for everything else.
This file makes the rules (as part of a guided set-up, see wizard.py) and writes, per kind of computer, exactly what to type for 2 and 3 and then the join itself.
"""
from __future__ import annotations

import ipaddress
import re
import subprocess

from ..crypto import PolicyError
from .. import dirmodel as D
from . import model as M

OSES = (("windows", "Windows"), ("linux", "Linux"), ("mac", "Mac"))
MAX_COMPUTERS = 100
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,29}\Z")


def parse_computers(raw) -> list[dict]:
    """["Front desk PC|192.168.1.50|windows", ...] as {name, ip, os}. Each address must be a private (local network) address, once."""
    out, seen = [], set()
    for line in raw or []:
        parts = [x.strip() for x in str(line).split("|")]
        if len(parts) < 2 or not (parts[0] or parts[1]):
            continue
        name, ip = parts[0], parts[1]
        os_ = parts[2] if len(parts) > 2 and parts[2] in dict(OSES) else "windows"
        if not NAME_RE.match(name):
            raise PolicyError("A computer's name is letters, digits, spaces, dots and dashes (up to 30 characters).")
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            raise PolicyError(f"“{ip[:40]}” is not an address like 192.168.1.50.") from None
        if addr.version != 4 or not any(addr in ipaddress.ip_network(n) for n in M.PRIVATE_NETS):
            raise PolicyError(f"{ip} is not on a local network (it should start with 10., 172.16 to 31., or 192.168.).")
        if ip in seen:
            raise PolicyError(f"The address {ip} is listed twice.")
        seen.add(ip)
        out.append({"name": name, "ip": str(addr), "os": os_})
    if len(out) > MAX_COMPUTERS:
        raise PolicyError(f"Up to {MAX_COMPUTERS} computers can be listed.")
    return out


def build_ad_outside(b, a: dict):
    """The rules that let outside computers reach the directory server (called by the guided set-up)."""
    d = b.ctx.get("directory") or {}
    if not d.get("enabled"):
        raise PolicyError("There is no directory yet. Set up Active Directory on the Directory page first, then come back here.")
    dzone, dvid = d.get("zone"), d.get("vid")
    dc = next((m for m in b.ctx["machines"] if m["vid"] == dvid), None)
    if not M.by_id(b.p["zones"], dzone) or not dc:
        raise PolicyError("The directory's zone could not be found. Open the Directory page to see what is wrong.")
    lan, vpn = bool(a.get("lan", True)), bool(a.get("vpn", False))
    mode = "any" if a.get("mode") == "any" else "listed"
    if not lan and not vpn:
        raise PolicyError("Choose who needs to reach the directory: computers on the local network, people on the VPN, or both.")
    comps = parse_computers(a.get("computers"))
    dst = f"machine:{dvid}"
    zn = b.zname(dzone)
    b.say(f"Active Directory lives in the zone “{zn}” ({dc['ip']}). Nothing outside Yado One can reach it unless the rules below allow it.")
    if lan:
        if mode == "listed":
            if not comps:
                raise PolicyError("List at least one computer, or choose “any computer on my local network”.")
            ids = [b.address(c["ip"], c["name"])[0] for c in comps]
            src = ids[0] if len(ids) == 1 else b.group(f"{b.name}: computers", ids)
            who = ", ".join(c["name"] for c in comps[:5]) + (f" and {len(comps) - 5} more" if len(comps) > 5 else "")
            b.rule("Listed computers may sign in to the directory", "lan", dzone, src=src, dst=dst, service="ad")
            b.say(f"Allow these computers on my local network to sign in to the directory (names, Kerberos, LDAP, file sharing for sign-in scripts): {who}.")
        else:
            b.rule("Any computer on the local network may sign in to the directory", "lan", dzone, src="any", dst=dst, service="ad")
            b.say("Allow any computer on my local network to sign in to the directory.")
            b.warn("Any computer on your local network can now try to sign in. Listing the computers is safer, and enrolling them on the Seclusion tab lets Yado One also keep out the ones that are not kept up to date.")
    if vpn:
        if not b.p["vpn"]["enabled"]:
            raise PolicyError("The VPN is switched off. Use “Let people connect from outside (VPN)” first, or untick the VPN here.")
        b.rule("VPN users may sign in to the directory", M.VPN_ZONE, dzone, src="any", dst=dst, service="ad")
        b.say("Allow people connected through the Yado One VPN to sign in to the directory.")
    if lan and mode == "listed" and a.get("health"):
        b.say("Only computers enrolled in the health check may reach the directory. A computer that is not kept up to date and protected is cut off by itself, and let back in when it is fixed.")
        b.warn("Until a listed computer is enrolled (Seclusion tab: Enrol a computer), it cannot reach the directory. Enrol each one before it joins the domain.")
    if lan and mode == "listed":
        b.check(f"{comps[0]['name']} can reach the directory (LDAP)", comps[0]["ip"], dc["ip"], "tcp", 389, "allow")
        used = {c["ip"] for c in comps}
        stranger = next((f"192.168.254.{i}" for i in range(250, 1, -1) if f"192.168.254.{i}" not in used))
        b.check("A computer that is not on the list cannot reach the directory", stranger, dc["ip"], "tcp", 389, "deny")
    elif lan:
        b.check("A computer on my local network can reach the directory (LDAP)", "192.168.254.250", dc["ip"], "tcp", 389, "allow")
    b.check("The directory server cannot reach the Internet", dc["ip"], "1.1.1.1", "tcp", 443, "deny")
    b.warn("Each computer also needs a route to the directory's network and the domain's DNS. The next page tells you exactly what to type on each kind of computer.")
    b.warn("List only computers that keep the same address (reserve it in your router), because the rules are by address.")
    b.extra("outside-guide")


# ---- what to type on each computer -------------------------------------------------------------------------------------------------------------
def host_lan_ip(egress_if: str) -> str:
    """The VMOS server's address on the local network (what the computers use as the way to the directory). Best effort: empty if it cannot be read."""
    if not egress_if or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", egress_if):
        return ""
    try:
        r = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", egress_if, "scope", "global"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return ""
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", r.stdout or "")
    return m.group(1) if m else ""


def instructions(info: dict) -> dict:
    """The facts and the exact text, per kind of computer. `info`: domain, netbios, fqdn, dc_ip, subnet (CIDR of the directory's zone), host_ip ('' if unknown), kind."""
    d, dc_ip, host = info["domain"], info["dc_ip"], info.get("host_ip") or "<Yado One server address>"
    net = ipaddress.ip_network(info["subnet"])
    nb = info["netbios"]
    j = D.join_info(d, nb, info["fqdn"], dc_ip, "", info.get("kind", "other"))
    facts = [["The directory's network", f"{net.network_address} / {net.netmask}   ({net})"], ["The way to it (gateway)", host if not info.get("host_ip") else f"{host}  (this Yado One server)"],
             ["The directory server", f"{info['fqdn']}  at  {dc_ip}"], ["The domain", d], ["Sign in with", j["login"]]]
    win = [
        {"title": "Add the route", "text": "The computer must know that the directory's network is reached through the Yado One server. Run this in PowerShell as Administrator (“-p” keeps it after a restart). To do it once for every computer instead, add the same route in your router.",
         "code": f"route -p add {net.network_address} mask {net.netmask} {host}"},
        {"title": "Ask the directory for the domain's names", "text": "This sends only names that end in the domain to the directory. Everything else keeps using your normal name service.",
         "code": f'Add-DnsClientNrptRule -Namespace ".{d}" -NameServers "{dc_ip}"\nAdd-DnsClientNrptRule -Namespace "{d}" -NameServers "{dc_ip}"\nClear-DnsClientCache'},
        {"title": "Check that it can see the directory", "text": "The first should say TcpTestSucceeded : True. The second should list " + info["fqdn"] + ".",
         "code": f"Test-NetConnection {dc_ip} -Port 389\nResolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.{d}"},
        {"title": "Join the domain", "text": "The computer asks for the Administrator password you chose for the directory, then restarts.", "code": j["windows_join"]}]
    if j["local"]:
        win[1]["code"] += f'\nSet-DnsClientGlobalSetting -SuffixSearchList @("{d}")'
        win[1]["text"] += " The last line makes Windows search the .local domain."
    resolved = f"[Resolve]\nDNS={dc_ip}\nDomains=~{d}\nMulticastDNS=no\nLLMNR=no\n"
    lin = [
        {"title": "Add the route", "text": "Right now (lost at restart):", "code": f"sudo ip route add {net} via {host}"},
        {"title": "Keep the route after a restart", "text": "With NetworkManager (replace “Wired connection 1” with the name that “nmcli connection show” gives you). To do it once for every computer instead, add the same route in your router.",
         "code": f'sudo nmcli connection modify "Wired connection 1" +ipv4.routes "{net} {host}"\nsudo nmcli connection up "Wired connection 1"'},
        {"title": "Ask the directory for the domain's names", "text": "This sends only names that end in the domain to the directory. Everything else keeps using your normal name service. (Systems that use systemd-resolved, such as Ubuntu and Fedora.)",
         "code": f"sudo mkdir -p /etc/systemd/resolved.conf.d\nprintf '{resolved.replace(chr(10), chr(92) + 'n')}' | sudo tee /etc/systemd/resolved.conf.d/vmos-ad.conf >/dev/null\nsudo systemctl restart systemd-resolved"},
        {"title": "Check that it can see the directory", "text": "It should list " + info["fqdn"] + ".", "code": f"realm discover {d}\nnc -zv {dc_ip} 389"},
        {"title": "Join the domain", "text": "Save the script below as join-domain.sh and run it with “bash join-domain.sh”. It asks for the Administrator password you chose.", "code": j["linux_script"]}]
    mac = [
        {"title": "Add the route (kept after a restart)", "text": "Replace “Wi-Fi” with “Ethernet” if the Mac is connected by cable (“networksetup -listallnetworkservices” lists the names). To do it once for every computer instead, add the same route in your router.",
         "code": f'sudo networksetup -setadditionalroutes "Wi-Fi" {net.network_address} {net.netmask} {host}'},
        {"title": "Ask the directory for the domain's names", "text": "This sends only names that end in the domain to the directory. Everything else keeps using your normal name service.",
         "code": f"sudo mkdir -p /etc/resolver\necho 'nameserver {dc_ip}' | sudo tee /etc/resolver/{d}"},
        {"title": "Check that it can see the directory", "text": "It should list " + info["fqdn"] + ".", "code": f"nc -zv {dc_ip} 389\ndig +short -t SRV _ldap._tcp.dc._msdcs.{d} @{dc_ip}"},
        {"title": "Join the domain", "text": "It asks for the Administrator password you chose for the directory.", "code": j["mac_join"]}]
    router = [f"Add a static route: destination {net.network_address}, mask {net.netmask}, gateway {host}.",
              f"If your router or DNS server can forward one domain to another server, forward “{d}” to {dc_ip}. Then no computer needs its own name setting."]
    return {"facts": facts, "windows": win, "linux": lin, "mac": mac, "router": router, "domain": d, "dc_ip": dc_ip, "host_ip": info.get("host_ip") or "", "subnet": str(net),
            "limits": ["Computers must keep the same address: reserve each one in your router.",
                       "The route makes traffic go through the Yado One server. If a computer is on a different network from the Yado One server, the router between them must also know the way back to the directory's network.",
                       "Yado One looks inside a computer only if you enrol it on the Seclusion tab (a small check-in program). Until then, whether it is kept up to date is not checked."]}
