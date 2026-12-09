"""Network gatekeeper. Renders an nftables policy and manages admin-approved, auto-expiring port windows.

Policy for traffic from the VM tap interface:
  * host (Core OS) is unreachable except DHCP/DNS            -> 'Blocks ALL web protocols to Core OS'
  * IPv6 dropped; private/LAN ranges dropped                  -> default-deny toward neighbours
  * if vpn_if is set, anything not leaving via it is dropped  -> VPN kill-switch
  * an admin-approved 'window' adds an nft set element with a native kernel timeout (10 s default) -> no cleanup job to fail
"""
import ipaddress
import subprocess

PRIVATE = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 }"


def render(cfg) -> str:
    t = cfg.tap_if
    vpn = f'\n    iifname "{t}" oifname != "{cfg.vpn_if}" counter drop' if cfg.vpn_if else ""
    egress = f'oifname "{cfg.vpn_if or cfg.egress_if}"' if (cfg.vpn_if or cfg.egress_if) else "oifname != \"" + t + "\""
    return f"""table inet vmos
delete table inet vmos
table inet vmos {{
  set windows {{ type ipv4_addr . inet_proto . inet_service; flags timeout; }}
  chain input {{
    type filter hook input priority -10; policy accept;
    iifname "{t}" udp dport {{ 53, 67 }} accept
    iifname "{t}" tcp dport 53 accept
    iifname "{t}" counter drop
  }}
  chain forward {{
    type filter hook forward priority -10; policy accept;
    iifname "{t}" meta nfproto ipv6 counter drop
    iifname "{t}" ip daddr . meta l4proto . th dport @windows counter accept
    iifname "{t}" ip daddr {PRIVATE} counter drop{vpn}
    oifname "{t}" ct state established,related accept
    oifname "{t}" counter drop
  }}
  chain postrouting {{
    type nat hook postrouting priority 100; policy accept;
    ip saddr {cfg.vm_subnet} {egress} masquerade
  }}
}}
"""


def _run(args, stdin=None):
    return subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=10)


def apply(cfg, run=_run):
    r = run(["nft", "-f", "-"], render(cfg))
    if r.returncode:
        raise RuntimeError(f"nft failed: {r.stderr.strip()}")


def open_window(cfg, dst_ip, port, proto="tcp", ttl=None, run=_run):
    ip = ipaddress.ip_address(dst_ip)
    if ip.version != 4:
        raise ValueError("IPv4 only")
    if proto not in ("tcp", "udp") or not (0 < int(port) < 65536):
        raise ValueError("bad proto/port")
    ttl = min(int(ttl or cfg.port_window_s), 60)
    r = run(["nft", "add", "element", "inet", "vmos", "windows", f"{{ {ip} . {proto} . {int(port)} timeout {ttl}s }}"])
    if r.returncode:
        raise RuntimeError(f"nft failed: {r.stderr.strip()}")
    return {"dst": str(ip), "port": int(port), "proto": proto, "expires_in_s": ttl}
