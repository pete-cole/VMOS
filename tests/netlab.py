"""A throwaway virtual network for testing the firewall with real packets (needs root, `ip`, `nft`; skipped otherwise).

          internet/LAN namespace  (93.184.216.34 "public", 192.168.50.5 "office LAN", 10.1.2.3 "intranet")
                    |  198.51.100.0/24
             firewall namespace  (= the VMOS server: bridges vmz-<zone>, the compiled ruleset)
              /          \\
     vmz-machines      vmz-dmz       each "machine" is a namespace joined by a veth whose server end is called vt<vid>, like a real VM's tap
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
UP_NET, UP_FW, UP_NET_IP = "198.51.100.0/24", "198.51.100.2", "198.51.100.1"
PUBLIC_IP, LAN_IP, INTRANET_IP = "93.184.216.34", "192.168.50.5", "10.1.2.3"

SERVER = textwrap.dedent('''
    import socket, sys, threading, time
    tcp = [int(p) for p in sys.argv[1].split(",") if p]
    udp = [int(p) for p in sys.argv[2].split(",") if p]
    ips = sys.argv[3].split(",")
    tag = sys.argv[4].encode()
    def serve_tcp(ip, p):
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((ip, p)); s.listen(16)
        while True:
            c, _ = s.accept(); c.sendall(b"ok:" + tag); c.close()
    def serve_udp(ip, p):                      # one socket per address, so the reply leaves from the address that was asked
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, p))
        while True:
            d, a = s.recvfrom(100); s.sendto(b"ok:" + tag, a)
    for ip in ips:
        for p in tcp: threading.Thread(target=serve_tcp, args=(ip, p), daemon=True).start()
        for p in udp: threading.Thread(target=serve_udp, args=(ip, p), daemon=True).start()
    print("ready", flush=True)
    time.sleep(3600)
''')
PROBE = textwrap.dedent('''
    import socket, sys
    proto, ip, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    try:
        if proto == "tcp":
            s = socket.socket(); s.settimeout(1.5); s.connect((ip, port)); print(s.recv(20).decode().replace("ok:", "open:"))
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5); s.sendto(b"hi", (ip, port)); print(s.recv(20).decode().replace("ok:", "open:"))
    except socket.timeout:
        print("timeout")
    except ConnectionRefusedError:
        print("rejected")
    except OSError as e:
        print("rejected" if e.errno in (113, 101) else "error:" + str(e))
''')


def available() -> str:
    """'' when the lab can run, otherwise why not."""
    if os.geteuid() != 0:
        return "needs root"
    for t in ("ip", "nft"):
        if not shutil.which(t):
            return f"needs {t}"
    r = subprocess.run(["ip", "netns", "add", "vmoslabprobe"], capture_output=True)
    if r.returncode:
        return "cannot create network namespaces here"
    subprocess.run(["ip", "netns", "del", "vmoslabprobe"], capture_output=True)
    return ""


class Lab:
    def __init__(self):
        self.id = secrets.token_hex(2)
        self.ns: dict[str, str] = {}
        self.procs: list[subprocess.Popen] = []
        self.dir = None

    # ---- plumbing
    def name(self, key):
        return f"vl{self.id}{key}"

    def sh(self, *args, ns=None, check=True, inp=None):
        cmd = (["ip", "netns", "exec", self.ns[ns]] if ns else []) + [str(a) for a in args]
        r = subprocess.run(cmd, capture_output=True, text=True, input=inp, timeout=30)
        if check and r.returncode:
            raise RuntimeError(f"{' '.join(cmd)}\n{r.stderr}{r.stdout}")
        return r

    def add_ns(self, key):
        self.ns[key] = self.name(key)
        self.sh("ip", "netns", "add", self.ns[key])
        self.sh("ip", "link", "set", "lo", "up", ns=key)

    def veth(self, a_key, a_name, b_key, b_name):
        tmp_a, tmp_b = "t" + secrets.token_hex(3), "t" + secrets.token_hex(3)
        self.sh("ip", "link", "add", tmp_a, "type", "veth", "peer", "name", tmp_b)
        for tmp, key, nm in ((tmp_a, a_key, a_name), (tmp_b, b_key, b_name)):
            self.sh("ip", "link", "set", tmp, "netns", self.ns[key])
            self.sh("ip", "link", "set", tmp, "name", nm, ns=key)

    # ---- the world
    def base(self):
        """The server's namespace, the Internet/LAN namespace and the link between them."""
        for key in ("fw", "net"):
            self.add_ns(key)
        self.sh("sysctl", "-qw", "net.ipv4.ip_forward=1", ns="fw")
        self.veth("fw", "upfw", "net", "upnet")
        self.sh("ip", "addr", "add", f"{UP_FW}/24", "dev", "upfw", ns="fw"); self.sh("ip", "link", "set", "upfw", "up", ns="fw")
        self.sh("ip", "addr", "add", f"{UP_NET_IP}/24", "dev", "upnet", ns="net"); self.sh("ip", "link", "set", "upnet", "up", ns="net")
        self.sh("ip", "route", "add", "default", "via", UP_NET_IP, ns="fw")
        for ip in (PUBLIC_IP, LAN_IP, INTRANET_IP):
            self.sh("ip", "addr", "add", f"{ip}/32", "dev", "lo", ns="net")
        self.sh("ip", "route", "add", "192.168.50.0/24", "via", UP_NET_IP, ns="fw", check=False)       # the office LAN is reached through the same uplink
        self.sh("ip", "route", "add", "10.1.2.0/24", "via", UP_NET_IP, ns="fw", check=False)

    def machine(self, m, bridge, gateway=None, prefix=None):
        """A machine joined to a bridge by a veth whose server end is its tap. With gateway/prefix it is configured statically; without, it waits for DHCP."""
        key = m["name"]
        self.add_ns(key)
        tap = "vt" + m["vid"]
        self.veth("fw", tap, key, "eth0")
        self.sh("ip", "link", "set", tap, "master", bridge, ns="fw"); self.sh("ip", "link", "set", tap, "up", ns="fw")
        self.sh("ip", "link", "set", "eth0", "address", m["mac"], ns=key)
        self.sh("ip", "link", "set", "eth0", "up", ns=key)
        if gateway:
            self.sh("ip", "addr", "add", f"{m['ip']}/{prefix}", "dev", "eth0", ns=key)
            self.sh("ip", "route", "add", "default", "via", gateway, ns=key)

    def build(self, zones, machines):
        """zones: [{id, bridge, gateway, prefix}]; machines: [{vid, zone, ip, mac, name}] (the same records the compiler takes). Bridges are made here."""
        self.base()
        for z in zones:
            b = z["bridge"]
            self.sh("ip", "link", "add", b, "type", "bridge", ns="fw")
            self.sh("ip", "addr", "add", f"{z['gateway']}/{z['prefix']}", "dev", b, ns="fw")
            self.sh("ip", "link", "set", b, "up", ns="fw")
        by_zone = {z["id"]: z for z in zones}
        for m in machines:
            z = by_zone[m["zone"]]
            self.machine(m, z["bridge"], z["gateway"], z["prefix"])

    def apply(self, nft_text):
        r = self.sh("nft", "-f", "-", ns="fw", check=False, inp=nft_text)
        if r.returncode:
            raise RuntimeError("nft refused the ruleset:\n" + r.stderr)

    def serve(self, ns, tcp=(), udp=(), ips=("0.0.0.0",)):
        if not self.dir:
            self.dir = Path(f"/tmp/vmoslab-{self.id}"); self.dir.mkdir()
            (self.dir / "srv.py").write_text(SERVER); (self.dir / "probe.py").write_text(PROBE)
        p = subprocess.Popen(["ip", "netns", "exec", self.ns[ns], sys.executable, "-I", str(self.dir / "srv.py"), ",".join(map(str, tcp)), ",".join(map(str, udp)), ",".join(ips), ns],
                             stdout=subprocess.PIPE, text=True)
        self.procs.append(p)
        assert p.stdout.readline().strip() == "ready"

    def probe(self, ns, ip, port, proto="tcp", who=False) -> str:
        """open | rejected (told no) | timeout (silently dropped). With who=True an answer is 'open:<name of the machine that answered>'."""
        r = self.sh(sys.executable, "-I", str(self.dir / "probe.py"), proto, ip, port, ns=ns)
        out = r.stdout.strip()
        return out if who or not out.startswith("open") else "open"

    def ping(self, ns, ip) -> str:
        r = self.sh("ping", "-c1", "-W1", ip, ns=ns, check=False)
        if r.returncode == 0:
            return "open"
        return "rejected" if ("Packet filtered" in r.stdout or "Unreachable" in r.stdout or "+1 errors" in r.stdout) else "timeout"

    def counters(self) -> dict:
        """rule comment -> packets, for both tables"""
        total: dict[str, int] = {}
        for fam in ("inet", "bridge"):
            r = self.sh("nft", "-j", "list", "table", fam, "vmosfw", ns="fw", check=False)
            if r.returncode:
                continue
            for item in json.loads(r.stdout)["nftables"]:
                rule = item.get("rule")
                if not rule:
                    continue
                cm = rule.get("comment")
                for ex in rule["expr"]:
                    if "counter" in ex and cm:
                        total[cm] = total.get(cm, 0) + ex["counter"]["packets"]
        return total

    def close(self):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
        for key, nm in list(self.ns.items()):
            subprocess.run(["ip", "netns", "del", nm], capture_output=True)
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)
