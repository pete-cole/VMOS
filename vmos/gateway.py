"""Admin-approved, auto-expiring port windows: the one hole in the firewall that opens for a few seconds and closes by itself.
The rules themselves are built by vmos/fw (zones, rules, NAT); this only adds a timed entry to the firewall's `windows` list."""
import ipaddress
import subprocess


def _run(args, stdin=None):
    return subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=10)


def open_window(cfg, dst_ip, port, proto="tcp", ttl=None, run=_run):
    ip = ipaddress.ip_address(dst_ip)
    if ip.version != 4:
        raise ValueError("IPv4 only")
    if proto not in ("tcp", "udp") or not (0 < int(port) < 65536):
        raise ValueError("bad proto/port")
    ttl = min(int(ttl or cfg.port_window_s), 60)
    r = run(["nft", "add", "element", "inet", "vmosfw", "windows", f"{{ {ip} . {proto} . {int(port)} timeout {ttl}s }}"])
    if r.returncode:
        raise RuntimeError(f"nft failed: {r.stderr.strip()}")
    return {"dst": str(ip), "port": int(port), "proto": proto, "expires_in_s": ttl}
