"""Putting the firewall into effect. Runs as root (the vmos-fw service) and nowhere else: it creates the zone bridges, hands out addresses (dnsmasq) and
loads the nftables ruleset. It is started whenever the control service drops a new desired.json, and once at boot.

The control service is not trusted with raw text: desired.json holds only structured data (the policy, the machines, the roles), which is validated
again here (compile.check_state) and turned into nft and dnsmasq text by this code. Nothing the service wrote is ever executed or pasted in unchecked."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from ..crypto import PolicyError
from . import compile as C
from . import model as M
from . import phone as P
from . import phonevpn as PV
from . import seclude as SC
from . import threat as T
from . import vpn as V
from . import weblists as W

IN_DIR = Path(os.environ.get("VMOS_FW_DIR", "/run/vmos-fw/in"))
RUN_DIR = Path(os.environ.get("VMOS_FW_RUN", "/run/vmos-fw"))
FILTER_DIR = Path(os.environ.get("VMOS_FILTER_DIR", "/var/lib/vmos/filter"))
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


def _names_lines(built: dict) -> list[str]:
    names = built.get("names") or {}
    return [f"server=/{f['domain']}/{f['server']}" for f in names.get("forward", [])] + [f"host-record={n['name']},{n['ip']}" for n in names.get("local", [])]


def dnsmasq_conf(built: dict, hosts_path: str, pid_path: str, lease_path: str, upstream: list[str]) -> str:
    """The name and address service for every zone. Machines get the address reserved for them; anything else is ignored (a static range hands out no others).
    It listens on each zone's own server address only: the extra addresses of the web-filter name servers belong to separate instances."""
    lines = ["# written by Yado One - do not edit", "no-resolv", "no-hosts", "bind-interfaces", "except-interface=lo", "dhcp-authoritative", f"pid-file={pid_path}", f"dhcp-hostsfile={hosts_path}",
             f"dhcp-leasefile={lease_path}", "cache-size=1000", "domain-needed", "bogus-priv"]
    lines += _names_lines(built)                                         # a company's own domain is asked at its own name server; names for equipment on the network
    lines += [f"server={s}" for s in upstream]
    for z in built["zones"]:
        lines.append(f"listen-address={z['gateway']}")
        if z["host"]["dhcp"] and z["dhcp"]:
            tag = "z" + z["id"]
            lines += [f"dhcp-range=set:{tag},{z['gateway']},static,{z['netmask']},1h", f"dhcp-option=tag:{tag},option:router,{z['gateway']}", f"dhcp-option=tag:{tag},tag:f0,option:dns-server,{z['gateway']}"]
            lines += [f"dhcp-option=tag:{tag},tag:f{slot},option:dns-server,{ip}" for slot, ip in sorted(z.get("resolvers", {}).items())]   # a machine under a web-filter profile is told that profile's server
    return "\n".join(lines) + "\n"


def dnsmasq_hosts(built: dict) -> str:
    return "".join(f"{r['mac']},set:f{r.get('slot', 0)},{r['ip']},{r['name']}\n" for z in built["zones"] if z["dhcp"] for r in z["reservations"])


def filter_conf(prof: dict, built: dict, hosts_path: str, pid_path: str, upstream: list[str]) -> str:
    """The name service of one web-filter profile: answers like the main one, but blocked names get 0.0.0.0 and safe-search names go to the safe address."""
    lines = ["# written by Yado One - do not edit", "no-resolv", "no-hosts", "bind-interfaces", f"pid-file={pid_path}", "cache-size=5000", "domain-needed", "bogus-priv"]
    lines += [f"listen-address={ip}" for ip in sorted(prof["resolvers"].values())]
    if prof["active"]:
        lines.append(f"addn-hosts={hosts_path}")
        lines += [f"address=/{d}/0.0.0.0" for d in prof["block"]]
        lines += [f"server=/{a}/#" for a in prof["allow"] if any(a == b or a.endswith("." + b) for b in prof["block"])]       # an allowed name under a blocked one is answered normally
        for r in prof["safe"]:
            lines.append(f"host-record={r['target']},{r['ip']}")
            names = r["names"]
            lines += [f"cname={','.join(names[i:i + 8])},{r['target']}" for i in range(0, len(names), 8)]
    lines += _names_lines(built)
    lines += [f"server={s}" for s in upstream]
    return "\n".join(lines) + "\n"


class Applier:
    def __init__(self, indir=None, rundir=None, run=_run, systemd=None, dnsmasq="dnsmasq", filterdir=None):
        self.indir, self.rundir, self.run, self.dnsmasq = Path(indir or IN_DIR), Path(rundir or RUN_DIR), run, dnsmasq
        self.filterdir = Path(filterdir or FILTER_DIR)
        self.systemd = os.path.isdir("/run/systemd/system") if systemd is None else systemd
        self.which = shutil.which                                        # looked up here so that tests can say which programs "exist"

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
        want = {z["bridge"]: [f"{z['gateway']}/{z['prefix']}"] + [f"{ip}/{z['prefix']}" for ip in sorted(z.get("resolvers", {}).values())] for z in built["zones"]}
        for name, addrs in want.items():
            if name not in have:
                self.run(["ip", "link", "add", name, "type", "bridge"])
            elif set(have[name]) - set(addrs):
                self.run(["ip", "addr", "flush", "dev", name])
                have[name] = []
            self.run(["ip", "link", "set", name, "type", "bridge", "stp_state", "0"], check=False)
            for a in addrs:
                if a not in have.get(name, []):
                    self.run(["ip", "addr", "replace", a, "dev", name])
            self.run(["ip", "link", "set", name, "up"])
        for name in have:
            if name.startswith("vmz-") and name not in want:
                self.run(["ip", "link", "del", name], check=False)
        if Path(f"/sys/class/net/{LEGACY_TAP}").exists():
            self.run(["ip", "link", "del", LEGACY_TAP], check=False)
        self.run(["sysctl", "-qw", "net.ipv4.ip_forward=1"], check=False)
        self.run(["sysctl", "-qw", "net.netfilter.nf_conntrack_acct=1"], check=False)       # count the bytes of each connection (SmartSecurity's behaviour engine reads them; nothing else changes)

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

    # ---- the phone app's door: its own small table too (see fw/phone.py)
    def phone(self, plan, web_port) -> dict:
        """plan is None (an older control service, or the feature never used): no table. Otherwise the table is replaced whole."""
        if plan is None:
            self.run(["nft", "-f", "-"], inp=P.remove_text(), check=False)
            return {"devices": 0}
        text = P.ruleset(P.check(plan, web_port))
        self.run(["nft", "-c", "-f", "-"], inp=text)
        self.run(["nft", "-f", "-"], inp=text)
        return {"devices": len(P.check(plan, web_port)["devices"])}

    # ---- computers cut off by the health check: its own small table too (see fw/seclude.py)
    def secluded(self, plan, web_port) -> dict:
        """plan is None (an older control service, locked, or never used): no table. Otherwise the table is replaced whole (or taken away if nobody is cut off or quarantined)."""
        p = SC.check(plan, web_port)
        text = SC.ruleset(p) if p else SC.remove_text()
        need = SC.active(p)
        if need:
            self.run(["nft", "-c", "-f", "-"], inp=text)
        self.run(["nft", "-f", "-"], inp=text, check=p is not None and need)
        return {"secluded": len(p["secluded"]) if p else 0, "waiting": len(p["hold"]) if p else 0, "quarantined": len(p["isolated"]) if p else 0}

    # ---- the VPN phones' door and tunnel (see fw/phonevpn.py): the table first, so the tunnel is never up without it
    def phonevpn(self, plan, web_port) -> dict:
        """plan is None or has no phones: the table and the interface are removed. A tunnel that cannot be brought up is reported, not raised: it must not hold up unrelated firewall changes."""
        p = PV.check(plan, web_port)
        have = self._wg_links()
        if p is None:
            self.run(["nft", "-f", "-"], inp=PV.remove_text(), check=False)
            if PV.IFNAME in have:
                self.run(["ip", "link", "del", PV.IFNAME], check=False)
            return {"phones": 0, "up": False}
        text = PV.ruleset(p)
        self.run(["nft", "-c", "-f", "-"], inp=text)
        self.run(["nft", "-f", "-"], inp=text)
        info = {"phones": len(p["peers"]), "up": False, "error": ""}
        try:
            self._hub_up(PV.interface(p), have)
            info["up"] = True
        except Exception as e:
            info["error"] = self._scrub(e)
        return info

    def _hub_up(self, ifc: dict, have: set):
        if not self.which("wg"):
            raise RuntimeError("WireGuard's tools are not installed on this server. Install them with: sudo apt install wireguard-tools")
        name = ifc["ifname"]
        if name not in have:
            r = self.run(["ip", "link", "add", "dev", name, "type", "wireguard"], check=False)
            if r.returncode:
                why = (r.stderr or r.stdout).strip()
                raise RuntimeError("This server's kernel cannot create a WireGuard interface" + (" (WireGuard is built into Linux 5.6 and newer, and Ubuntu 22.04 has it)" if "Unknown device type" in why else f": {why[:160]}") + ".")
        self.run(["wg", "syncconf", name, "/dev/stdin"], inp=V.server_conf(ifc["key"], ifc["port"], ifc["peers"]))          # the keys travel on stdin, never in a command line or a file
        want = {ifc["address"]}
        have_addr = self._addrs(name)
        if have_addr - want:
            self.run(["ip", "addr", "flush", "dev", name])
            have_addr = set()
        for a in sorted(want - have_addr):
            self.run(["ip", "addr", "add", a, "dev", name])
        self.run(["ip", "link", "set", "dev", name, "mtu", str(ifc["mtu"]), "up"])

    # ---- threat blocking: its own table, so a new list or a flood setting never touches the access rules
    def _bans(self) -> list:
        """Quarantined addresses with the time they have left, so that applying again does not release them."""
        r = self.run(["nft", "-j", "list", "set", "inet", "vmosthreat", "ban"], check=False)
        out = []
        try:
            for item in json.loads(r.stdout or "{}").get("nftables", []):
                for el in (item.get("set") or {}).get("elem", []):
                    e = el.get("elem", el)
                    left = int(e.get("expires", 0))
                    if left > 0 and isinstance(e["val"], str):
                        out.append((e["val"], left))
        except (ValueError, KeyError, TypeError, AttributeError):
            return []
        return out

    def threat(self, built) -> dict:
        plan = built["threat"]
        info = {"active": False, "known": 0, "geo": 0, "waiting": []}
        dig = self.rundir / "threat.digest"
        if not plan["active"]:
            self.run(["nft", "delete", "table", "inet", "vmosthreat"], check=False)
            dig.unlink(missing_ok=True)
            return info
        tdir = self.filterdir / "threat"

        def load(spec):
            nets = []
            for f in (spec["files"] if spec else []):
                if T.file_stamp(tdir, f) == (0, 0):
                    info["waiting"].append(f)
                    continue
                nets += T.read_nets(tdir, f)
            return T.collapse(nets)
        known, geo = load(plan["known"]), load(plan["geo"])
        if plan["geo"] and plan["geo"]["mode"] == "only" and any(f in info["waiting"] for f in plan["geo"]["files"]):
            geo = []                                                          # "only these countries" needs every one of those lists: with one missing it would shut out the world
        if len(known) + len(geo) > M.MAX_THREAT_ENTRIES:
            raise RuntimeError(f"The chosen lists hold {len(known) + len(geo):,} address blocks; Yado One loads at most {M.MAX_THREAT_ENTRIES:,}. Choose fewer countries or lists.")
        bare = C.threat_script(plan, known, geo)
        stamp = hashlib.sha256(bare.encode()).hexdigest()
        have = self.run(["nft", "list", "table", "inet", "vmosthreat"], check=False).returncode == 0
        info.update(active=True, known=len(known), geo=len(geo))
        if have and dig.exists() and dig.read_text() == stamp:
            return info
        text = C.threat_script(plan, known, geo, self._bans() if plan["flood"] else ())
        self.run(["nft", "-c", "-f", "-"], inp=text)
        self.run(["nft", "-f", "-"], inp=text)
        _atomic(dig, stamp)
        return info

    # ---- VPN: WireGuard interfaces (remote access and site tunnels)
    @staticmethod
    def _scrub(msg: str) -> str:
        """Messages are shown to the administrator: a key that a tool echoed back must not be among them."""
        return re.sub(r"[A-Za-z0-9+/]{43}=", "<key>", str(msg))[:300]

    def _wg_links(self) -> set:
        r = self.run(["ip", "-j", "link", "show", "type", "wireguard"], check=False)
        try:
            return {x["ifname"] for x in json.loads(r.stdout or "[]")}
        except (ValueError, KeyError, TypeError):
            return set()

    def _addrs(self, name) -> set:
        r = self.run(["ip", "-j", "-4", "addr", "show", "dev", name], check=False)
        try:
            return {f"{a['local']}/{a['prefixlen']}" for x in json.loads(r.stdout or "[]") for a in x.get("addr_info", [])}
        except (ValueError, KeyError, TypeError):
            return set()

    def _routes(self, name) -> set:
        r = self.run(["ip", "-j", "-4", "route", "show", "dev", name], check=False)
        try:
            return {str(ipaddress.ip_network(x["dst"])) for x in json.loads(r.stdout or "[]") if x.get("dst") not in (None, "default")}
        except (ValueError, KeyError, TypeError):
            return set()

    def _wg_up(self, ifc: dict, keys: dict, have: set):
        key = keys["access"] if ifc["id"] == "access" else keys["sites"].get(ifc["id"], "")
        if not key:
            raise RuntimeError("The tunnel has no key yet.")
        if not self.which("wg"):
            raise RuntimeError("WireGuard's tools are not installed on this server. Install them with: sudo apt install wireguard-tools")
        name = ifc["ifname"]
        if name not in have:
            r = self.run(["ip", "link", "add", "dev", name, "type", "wireguard"], check=False)
            if r.returncode:
                why = (r.stderr or r.stdout).strip()
                raise RuntimeError("This server's kernel cannot create a WireGuard interface" + (" (WireGuard is built into Linux 5.6 and newer, and Ubuntu 22.04 has it)" if "Unknown device type" in why else f": {why[:160]}") + ".")
        self.run(["wg", "syncconf", name, "/dev/stdin"], inp=V.server_conf(key, ifc["port"], ifc["peers"]))        # the key travels on stdin, never in a command line or a file
        want = {ifc["address"]} if ifc["address"] else set()
        have_addr = self._addrs(name)
        if have_addr - want:
            self.run(["ip", "addr", "flush", "dev", name])
            have_addr = set()
        for a in sorted(want - have_addr):
            self.run(["ip", "addr", "add", a, "dev", name])
        self.run(["ip", "link", "set", "dev", name, "mtu", str(V.MTU), "up"])
        have_routes = self._routes(name) - {str(ipaddress.ip_network(a, strict=False)) for a in want}
        for r in sorted(have_routes - set(ifc["routes"])):
            self.run(["ip", "route", "del", r, "dev", name], check=False)
        for r in sorted(set(ifc["routes"]) - have_routes):
            self.run(["ip", "route", "replace", r, "dev", name])

    def vpn(self, built, keys) -> dict:
        """Bring the WireGuard interfaces in line with the plan. A tunnel that cannot be brought up is reported, not raised: it must not hold up unrelated firewall changes."""
        plan = built["vpn"]
        want = ([plan["access"]] if plan["access"] else []) + plan["sites"]
        info = {"active": bool(want), "up": [], "errors": {}}
        have = self._wg_links()
        for ifc in want:
            try:
                self._wg_up(ifc, keys, have)
                info["up"].append(ifc["id"])
            except Exception as e:
                info["errors"][ifc["id"]] = self._scrub(e)
        keep = {i["ifname"] for i in want}
        for name in sorted(have - keep):
            if name == M.VPN_IF or name.startswith("vs-"):                    # only our own: an administrator's wg0 is none of our business
                self.run(["ip", "link", "del", name], check=False)
        return info

    # ---- addresses for machines
    def _dns_cmd(self, conf):
        return [self.dnsmasq, f"--conf-file={conf}", "--keep-in-foreground"]

    def _alive(self, pid_file: Path) -> int:
        try:
            n = int(pid_file.read_text().strip())
        except (OSError, ValueError):
            return 0
        comm = Path(f"/proc/{n}/comm")
        return n if comm.exists() and comm.read_text().strip() == "dnsmasq" else 0

    def _service(self, name, unit, conf: Path, pid: Path, text: str, old: str, reload_only: bool):
        """Start, restart (settings changed) or just re-read (only the lists changed) one dnsmasq."""
        if self.systemd:
            if text != old or self.run(["systemctl", "is-active", "--quiet", unit], check=False).returncode:
                self.run(["systemctl", "restart", unit])
            elif reload_only:
                # systemd spells it --kill-who (there is no --kill-whom); a failed signal must never leave the old list of addresses in use, so restart instead
                if self.run(["systemctl", "kill", "-s", "HUP", "--kill-who=main", unit], check=False).returncode:
                    self.run(["systemctl", "restart", unit])
            return
        pidn = self._alive(pid)
        if pidn and text == old:
            if reload_only:
                os.kill(pidn, 1)
            return
        if pidn:
            os.kill(pidn, 15)
            for _ in range(50):
                if not Path(f"/proc/{pidn}").exists():
                    break
                time.sleep(0.1)
        self.run([self.dnsmasq, f"--conf-file={conf}"])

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
        self._service("main", "vmos-dns.service", conf, pid, text, old, True)       # a HUP is cheap: always re-read the reservations

    # ---- web filtering: one name service per profile
    def _filter_hosts(self, prof, path: Path) -> int:
        """The names a profile blocks, as a hosts file ("0.0.0.0 name"), made from the lists it uses minus the sites it allows. Returns how many."""
        allow, n = set(prof["allow"]), 0
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
        try:
            with os.fdopen(fd, "w") as out:
                for f in prof["files"]:
                    for d in W.read_domains(self.filterdir, f):
                        if allow and any(x in allow for x in W.parents(d)):
                            continue
                        out.write("0.0.0.0 " + d + "\n")
                        n += 1
                        if n > M.MAX_FILTER_ENTRIES:
                            raise PolicyError(f"The web-filter profile “{prof['name']}” loads more than {M.MAX_FILTER_ENTRIES:,} names. Choose fewer categories.")
            os.chmod(tmp, 0o644)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return n

    def _filter_down(self, slot: int):
        unit = f"vmos-dns-filter@{slot}.service"
        pid = self.rundir / f"filter-{slot}.pid"
        if self.systemd:
            self.run(["systemctl", "stop", unit], check=False)
        else:
            n = self._alive(pid)
            if n:
                os.kill(n, 15)
        for ext in ("conf", "hosts", "digest", "pid"):
            (self.rundir / f"filter-{slot}.{ext}").unlink(missing_ok=True)

    def filters(self, built, upstream):
        want = {p["slot"]: p for p in built.get("filter", [])}
        for slot in range(1, M.LIMITS["profiles"] + 1):
            prof = want.get(slot)
            if not prof:
                self._filter_down(slot)
                continue
            conf, hosts, pid, dig = (self.rundir / f"filter-{slot}.{e}" for e in ("conf", "hosts", "pid", "digest"))
            text = filter_conf(prof, built, str(hosts), str(pid), upstream)
            old = conf.read_text() if conf.exists() else ""
            stamp = hashlib.sha256(json.dumps([prof["active"], prof["allow"], [(f, W.file_stamp(self.filterdir, f)) for f in prof["files"]]], sort_keys=True).encode()).hexdigest()
            changed = not (dig.exists() and dig.read_text() == stamp and hosts.exists())
            if changed:
                if prof["active"]:
                    self._filter_hosts(prof, hosts)
                else:
                    _atomic(hosts, "")
                _atomic(dig, stamp)
            _atomic(conf, text)
            r = self.run([self.dnsmasq, f"--conf-file={conf}", "--test"], check=False)
            if r.returncode:
                conf.write_text(old)
                raise RuntimeError(f"The web-filter service for “{prof['name']}” refused its settings: " + (r.stderr or r.stdout).strip()[:300])
            self._service(f"filter{slot}", f"vmos-dns-filter@{slot}.service", conf, pid, text, old, changed)

    # ---- the whole job
    def apply(self) -> dict:
        self.rundir.mkdir(parents=True, exist_ok=True)
        d = read_desired(self.indir)
        res = {"version": 0, "ok": False, "error": "", "at": time.time()}
        try:
            if d is None:
                from . import model
                pol = model.default_policy(os.environ.get("VMOS_SUBNET", "10.77.0.0/24"))
                d = {"version": 0, "state": {"policy": pol, "machines": [], "roles": [], "fqdn": {}, "uplink": {},
                                             "phone": {"if": os.environ.get("VMOS_TS_IF", "tailscale0"), "port": int(os.environ.get("VMOS_PORT", 8443)), "devices": [], "enrolling": []}},      # before VMOS has been unlocked no phone may reach it
                     "dns": os.environ.get("VMOS_DNS", "")}
            res["version"] = int(d.get("version", 0))
            web = int((d["state"].get("uplink") or {}).get("web_port") or 8443)
            try:
                # First, and by itself: a computer that must be cut off (secluded by the health check, quarantined by SmartSecurity) is cut off even when something else in this plan
                # cannot be applied. It was the last step once, so a name service that refused its settings left a "quarantined" machine on the network.
                res["secluded"] = self.secluded(d["state"].get("secluded"), web)
            except Exception as e:
                res["secluded_error"] = str(e)[:300]
            built = C.build(d["state"])
            self.bridges(built)
            self.firewall(built)
            self.dns(built, built["dns"])
            self.filters(built, built["dns"])
            res["threat"] = self.threat(built)
            res["vpn"] = self.vpn(built, C.check_keys(d["state"].get("vpn_keys")))
            res["phone"] = self.phone(d["state"].get("phone"), web)
            res["phonevpn"] = self.phonevpn(d["state"].get("phonevpn"), web)
            if res.get("secluded_error"):
                raise RuntimeError("The table that cuts computers off could not be applied: " + res["secluded_error"])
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
