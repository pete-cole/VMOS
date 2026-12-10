"""Putting the firewall into effect. Runs as root (the vmos-fw service) and nowhere else: it creates the zone bridges, hands out addresses (dnsmasq) and
loads the nftables ruleset. It is started whenever the control service drops a new desired.json, and once at boot.

The control service is not trusted with raw text: desired.json holds only structured data (the policy, the machines, the roles), which is validated
again here (compile.check_state) and turned into nft and dnsmasq text by this code. Nothing the service wrote is ever executed or pasted in unchecked."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from ..crypto import PolicyError
from . import compile as C
from . import model as M

IN_DIR = Path(os.environ.get("VMOS_FW_DIR", "/run/vmos-fw/in"))
RUN_DIR = Path(os.environ.get("VMOS_FW_RUN", "/run/vmos-fw"))
LEGACY_TAP = "vmtap0"


def _run(args, inp=None, check=True):
    r = subprocess.run(args, input=inp, text=True, capture_output=True, timeout=60)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(args[:3])}: {(r.stderr or r.stdout).strip()[:400]}")
    return r


def _atomic(path: Path, text: str, mode=0o644):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def read_desired(indir: Path) -> dict | None:
    p = indir / "desired.json"
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd) as f:
        if os.fstat(f.fileno()).st_size > 8 << 20:
            raise PolicyError("The firewall file is too large.")
        return json.load(f)


def dnsmasq_conf(built: dict, hosts_path: str, pid_path: str, lease_path: str, upstream: list[str]) -> str:
    """The name and address service for every zone. Machines get the address reserved for them; anything else is ignored (a static range hands out no others)."""
    lines = ["# written by VMOS - do not edit", "no-resolv", "no-hosts", "bind-interfaces", "except-interface=lo", "dhcp-authoritative", f"pid-file={pid_path}", f"dhcp-hostsfile={hosts_path}",
             f"dhcp-leasefile={lease_path}", "cache-size=1000", "domain-needed", "bogus-priv"]
    names = built.get("names") or {}
    lines += [f"server=/{f['domain']}/{f['server']}" for f in names.get("forward", [])]        # a company's own domain is asked at its own name server
    lines += [f"host-record={n['name']},{n['ip']}" for n in names.get("local", [])]            # names for equipment on the network
    lines += [f"server={s}" for s in upstream]
    for z in built["zones"]:
        lines.append(f"interface={z['bridge']}")
        if z["host"]["dhcp"] and z["dhcp"]:
            tag = "z" + z["id"]
            lines += [f"dhcp-range=set:{tag},{z['gateway']},static,{z['netmask']},12h", f"dhcp-option=tag:{tag},option:router,{z['gateway']}", f"dhcp-option=tag:{tag},option:dns-server,{z['gateway']}"]
    return "\n".join(lines) + "\n"


def dnsmasq_hosts(built: dict) -> str:
    return "".join(f"{r['mac']},{r['ip']},{r['name']}\n" for z in built["zones"] if z["dhcp"] for r in z["reservations"])


class Applier:
    def __init__(self, indir=None, rundir=None, run=_run, systemd=None, dnsmasq="dnsmasq"):
        self.indir, self.rundir, self.run, self.dnsmasq = Path(indir or IN_DIR), Path(rundir or RUN_DIR), run, dnsmasq
        self.systemd = os.path.isdir("/run/systemd/system") if systemd is None else systemd

    # ---- links and addresses
    def _links(self):
        r = self.run(["ip", "-j", "addr", "show"], check=False)
        try:
            return {x["ifname"]: [a["local"] + "/" + str(a["prefixlen"]) for a in x.get("addr_info", []) if a.get("family") == "inet"] for x in json.loads(r.stdout or "[]")
                    if x["ifname"].startswith("vmz-")}
        except (ValueError, KeyError):
            return {}

    def bridges(self, built):
        have = self._links()
        want = {z["bridge"]: f"{z['gateway']}/{z['prefix']}" for z in built["zones"]}
        for name, addr in want.items():
            if name not in have:
                self.run(["ip", "link", "add", name, "type", "bridge"])
            elif addr not in have[name] or len(have[name]) > 1:
                self.run(["ip", "addr", "flush", "dev", name])
            self.run(["ip", "link", "set", name, "type", "bridge", "stp_state", "0"], check=False)
            if name not in have or addr not in have[name]:
                self.run(["ip", "addr", "replace", addr, "dev", name])
            self.run(["ip", "link", "set", name, "up"])
        for name in have:
            if name.startswith("vmz-") and name not in want:
                self.run(["ip", "link", "del", name], check=False)
        if Path(f"/sys/class/net/{LEGACY_TAP}").exists():
            self.run(["ip", "link", "del", LEGACY_TAP], check=False)
        self.run(["sysctl", "-qw", "net.ipv4.ip_forward=1"], check=False)

    # ---- nftables
    def _windows(self):
        """Port windows an administrator opened a moment ago survive a re-apply (with the time they have left)."""
        r = self.run(["nft", "-j", "list", "set", "inet", "vmosfw", "windows"], check=False)
        out = []
        try:
            for item in json.loads(r.stdout or "{}").get("nftables", []):
                for el in (item.get("set") or {}).get("elem", []):
                    e = el.get("elem", el)
                    val = e["val"]["concat"]
                    left = int(e.get("expires", 0))
                    if left > 0:
                        out.append(f"{val[0]} . {val[1]} . {int(val[2])} timeout {left}s")
        except (ValueError, KeyError, TypeError, AttributeError):
            return []
        return out

    def firewall(self, built):
        text = built["nft"]
        keep = self._windows()
        if keep:
            text += "add element inet vmosfw windows { " + ", ".join(keep) + " }\n"
        self.run(["nft", "-c", "-f", "-"], inp=text)
        self.run(["nft", "-f", "-"], inp=text)

    # ---- addresses for machines
    def _dns_cmd(self, conf):
        return [self.dnsmasq, f"--conf-file={conf}", "--keep-in-foreground"]

    def dns(self, built, upstream):
        self.rundir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.rundir, 0o755)                                      # the address service drops its privileges and must still read its reservations
        conf, hosts, pid = self.rundir / "dnsmasq.conf", self.rundir / "hosts", self.rundir / "dnsmasq.pid"
        text = dnsmasq_conf(built, str(hosts), str(pid), str(self.rundir / "dnsmasq.leases"), upstream)
        old = conf.read_text() if conf.exists() else ""
        _atomic(hosts, dnsmasq_hosts(built))
        _atomic(conf, text)
        r = self.run([self.dnsmasq, f"--conf-file={conf}", "--test"], check=False)
        if r.returncode:
            conf.write_text(old)
            raise RuntimeError("The address service refused its settings: " + (r.stderr or r.stdout).strip()[:300])
        if self.systemd:
            if text != old or self.run(["systemctl", "is-active", "--quiet", "vmos-dns.service"], check=False).returncode:
                self.run(["systemctl", "restart", "vmos-dns.service"])
            else:
                self.run(["systemctl", "kill", "-s", "HUP", "--kill-whom=main", "vmos-dns.service"], check=False)      # same settings: only re-read the reservations
            return
        pidn = int(pid.read_text()) if pid.exists() and pid.read_text().strip().isdigit() else 0
        alive = pidn and Path(f"/proc/{pidn}/comm").exists() and Path(f"/proc/{pidn}/comm").read_text().strip() == "dnsmasq"
        if alive and text == old:
            os.kill(pidn, 1)
            return
        if alive:
            os.kill(pidn, 15)
            for _ in range(50):
                if not Path(f"/proc/{pidn}").exists():
                    break
                time.sleep(0.1)
        self.run([self.dnsmasq, f"--conf-file={conf}"])

    # ---- the whole job
    def apply(self) -> dict:
        self.rundir.mkdir(parents=True, exist_ok=True)
        d = read_desired(self.indir)
        res = {"version": 0, "ok": False, "error": "", "at": time.time()}
        try:
            if d is None:
                from . import model
                pol = model.default_policy(os.environ.get("VMOS_SUBNET", "10.77.0.0/24"))
                d = {"version": 0, "state": {"policy": pol, "machines": [], "roles": [], "fqdn": {}, "uplink": {}}, "dns": os.environ.get("VMOS_DNS", "")}
            res["version"] = int(d.get("version", 0))
            built = C.build(d["state"])
            self.bridges(built)
            self.firewall(built)
            self.dns(built, built["dns"])
            res["ok"] = True
        except Exception as e:                                           # reported to the administrator in plain words; nothing half-applied stays hidden
            res["error"] = str(e)[:600]
        _atomic(self.rundir / "result.json", json.dumps(res))
        return res


def main():
    """Apply, then look again: a second change that arrived while this one was being applied must not be lost."""
    a = Applier()
    for _ in range(5):
        r = a.apply()
        if not r["ok"]:
            print("firewall not applied:", r["error"])
            raise SystemExit(1)
        print("firewall applied, version", r["version"])
        d = read_desired(a.indir)
        if d is None or int(d.get("version", 0)) == r["version"]:
            return
