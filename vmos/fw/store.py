"""The firewall as the control service runs it: keeps the policy (encrypted, with the rest of VMOS's records), works out where every machine lives and what
each person's role allows, asks the root helper to put it into effect, and can undo a change that does not work.

Every change goes the same way: check the administrator's password -> change a copy of the policy -> check it compiles -> ask the helper to apply it ->
only then keep it (and remember the previous version so it can be restored)."""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from ..crypto import PolicyError
from . import compile as C
from . import model as M
from . import simulate as S
from . import threat as TH
from . import vpn as V
from . import weblists as W
from .wizrun import WizardMixin

HIST_MAX = 30


def _run(args, inp=None, timeout=15):
    return subprocess.run(args, input=inp, text=True, capture_output=True, timeout=timeout)


def parse_conntrack(text: str) -> list[dict]:
    """The lines of `conntrack -L` as dicts. Every line names a connection twice: first as it was OPENED (who started it, and to where), then the path its answers take, which after address
    translation names this server's own outside address and not the machine. So the first src/dst/sport/dport is the connection, and the second is kept as reply_*.
    bytes_out / bytes_in are what went each way, or None when the kernel is not counting (net.netfilter.nf_conntrack_acct)."""
    out = []
    for ln in text.splitlines():
        f = ln.split()
        if len(f) < 4:
            continue
        o, r = {}, {}
        for x in f[3:]:
            if "=" not in x or x.startswith("["):
                continue
            k, v = x.split("=", 1)
            (r if k in o else o).setdefault(k, v)
        if not o.get("src") or not o.get("dst"):
            continue
        num = lambda d, k: int(d[k]) if str(d.get(k, "")).isdigit() else None           # noqa: E731
        out.append({"proto": f[0], "ttl": int(f[2]) if f[2].isdigit() else 0, "state": next((x for x in f[3:6] if x.isupper() and "=" not in x and not x.startswith("[")), ""),
                    "src": o["src"], "dst": o["dst"], "sport": o.get("sport", ""), "dport": o.get("dport", ""), "bytes_out": num(o, "bytes"), "bytes_in": num(r, "bytes"),
                    "reply_src": r.get("src", ""), "reply_dst": r.get("dst", ""), "replied": "[UNREPLIED]" not in f})
    return out


class Firewall(WizardMixin):
    def __init__(self, core, run=_run):
        self.c, self.run = core, run
        self.mu = threading.RLock()
        self.names: dict[str, list[str]] = {}          # what web names resolved to last time
        self.names_at = 0.0
        self.safe: dict[str, list[str]] = {}            # safe-search addresses of the search engines (looked up now and then)
        self.safe_at = 0.0
        self.lists = W.Lists(core.cfg.filter_dir)
        self.threat = TH.ThreatLists(core.cfg.threat_dir)
        self.threat_try = 0.0
        self.lists_try = 0.0                            # when a download of missing or old lists was last started
        self.applied = None                            # fingerprint of what the helper last applied for us
        self.last = {"ok": None, "error": "", "at": 0}

    # ---- plumbing ----------------------------------------------------------------------------------------------------
    @property
    def ix(self):
        return self.c.index

    @property
    def live(self) -> bool:
        """False on a server without the private machine network (tests, or networking turned off): policies are still kept and checked, just not applied."""
        return self.c.cfg.net_mode == "tap"

    def policy(self) -> dict:
        raw = self.ix.kv_get("fw:policy")
        if raw:
            return M.clean(json.loads(raw))
        pol = M.default_policy(self.c.cfg.vm_subnet)
        dns = [x for x in re.split(r"[,\s]+", self.c.cfg.dns or "") if x]
        if dns:
            pol["dns"] = dns[:4]
        return M.clean(pol)

    # ---- where machines live -----------------------------------------------------------------------------------------
    def _assignments(self) -> dict:
        out = {}
        for k, v in self.ix.kv_list("net:").items():
            try:
                out[k[4:]] = json.loads(v)
            except ValueError:
                pass
        return out

    def _holder(self, vid: str) -> tuple[str, str]:
        """(sign-in name, role) of the person the machine belongs to; ("", "") for a machine nobody holds."""
        acc = self.c.accounts
        for uid in acc.holders(vid):
            try:
                u = acc.get(uid)
                return u["name"], u["role"]
            except Exception:
                continue
        return "", ""

    def _role_of(self, vid: str) -> str:
        return self._holder(vid)[1]

    def _people(self) -> dict:
        """{sign-in name: role} of the people who may sign in now (not disabled, not still waiting for their first sign-in)."""
        return {r["name"]: r["role"] for r in self.ix.q("SELECT name, role FROM users WHERE state='active' AND disabled=0")}

    def people_names(self) -> list[str]:
        """Sign-in names of the people who may sign in now: what a rule can name as "this person's VPN devices"."""
        return sorted(self._people(), key=str.lower)

    def role_profiles(self, pol: dict) -> list[dict]:
        people = self._people()
        out = []
        for r in self.c.accounts.roles():
            if not r.get("net"):
                continue
            try:
                out.append({"name": r["name"], "net": M.clean_role_net(r["net"], pol), "people": [n for n, role in people.items() if role == r["name"]]})
            except PolicyError:
                continue                                    # its zone was removed: the role simply follows the defaults until it is edited
        return out

    def _want_zone(self, vid: str, pol: dict, profiles=None) -> str:
        bridges = [z["id"] for z in M.bridge_zones(pol)]
        role = self._role_of(vid)
        for p in (profiles if profiles is not None else self.role_profiles(pol)):
            if p["name"] == role and p["net"].get("zone") in bridges:
                return p["net"]["zone"]
        return bridges[0]

    def ensure(self, vid: str, pol: dict | None = None) -> dict:
        """The machine's network identity: its zone, fixed address and hardware address. Made the first time it is needed, and moved if its role says so."""
        with self.mu:
            pol = pol or self.policy()
            zones = {z["id"]: z for z in M.bridge_zones(pol)}
            a = self._assignments().get(vid)
            if a and self.c.is_running(vid) and a["zone"] in zones:
                return a                                          # its network port cannot move while it is awake
            want = a["zone"] if a and a.get("pin") and a["zone"] in zones else self._want_zone(vid, pol)
            if a and a["zone"] == want:
                import ipaddress
                if ipaddress.ip_address(a["ip"]) in M.zone_net(zones[want]) and a["ip"] != C.zone_plan(zones[want])["gateway"]:
                    return a
            used = {x["ip"] for k, x in self._assignments().items() if k != vid and x["zone"] == want}
            ip = C.free_ip(zones[want], used)
            if not ip:
                raise PolicyError(f"The zone “{zones[want]['name']}” has no free addresses left. Use a bigger network for it.")
            a = {"zone": want, "ip": ip, "mac": C.mac_for(vid), "pin": bool(a and a.get("pin") and a["zone"] == want)}
            self.ix.kv_set(f"net:{vid}", json.dumps(a))
            return a

    def machines(self, pol: dict | None = None, heal=True, tidy=True) -> list[dict]:
        """tidy=False: only read (a caller outside the firewall's own lock must not remove records: a machine that is being made at this moment would lose its address)."""
        pol = pol or self.policy()
        zones = {z["id"] for z in M.bridge_zones(pol)}
        vms = {v["id"]: v for v in self.ix.vms()}
        svc = self._service_machines()
        out = []
        for vid, a in self._assignments().items():
            if vid in svc:
                if a["zone"] not in zones:
                    continue                                        # a service machine is never moved by the firewall: its zone is made together with it (see directory.py)
                out.append({"vid": vid, "name": svc[vid], "zone": a["zone"], "ip": a["ip"], "mac": a["mac"], "role": "", "owner": "", "pin": True, "fixed": True})
                continue
            if vid not in vms:
                if tidy:
                    self.ix.kv_del(f"net:{vid}")
                continue
            if self.ix.kv_get(f"tplcopy:{vid}") is not None:
                if tidy:
                    self.ix.kv_del(f"net:{vid}")                     # a template copy never starts, so it needs no address (the copy of an older one may have been given one)
                continue
            if a["zone"] not in zones:
                a = self.ensure(vid, pol) if heal else None
                if not a:
                    continue
            owner, role = self._holder(vid)
            out.append({"vid": vid, "name": vms[vid]["name"], "zone": a["zone"], "ip": a["ip"], "mac": a["mac"], "role": role, "owner": owner, "pin": bool(a.get("pin")), "fixed": bool(a.get("fixed"))})
        return out

    def _service_machines(self) -> dict:
        """Machines that are not in the list of ordinary machines but still sit on the network: the directory server (Active Directory) and the database server. Asked of the directory object, which
        reads its own records (they are not in the vault, so that the directory can carry on while VMOS is locked)."""
        out = {}
        for name in ("directory", "database"):
            d = getattr(self.c, name, None)
            try:
                out.update(d.service_machines() if d is not None else {})
            except Exception:  # noqa: BLE001 - never let a question about a service stop the firewall
                pass
        return out

    def sync_machines(self, pol=None):
        """Every machine gets its identity up front (not only when first opened), so rules that mention it work from the start."""
        pol = pol or self.policy()
        for vm in self.ix.vms():
            if self.ix.kv_get(f"tplcopy:{vm['id']}") is not None:
                continue                                             # a template copy never starts: no address, no rules
            try:
                self.ensure(vm["id"], pol)
            except PolicyError:
                pass

    # ---- web names ---------------------------------------------------------------------------------------------------
    def _fqdns(self, pol) -> list[str]:
        return sorted({a["value"] for a in pol["addresses"] if a["type"] == "fqdn"})

    def resolve_names(self, pol, refresh=False) -> dict:
        want = self._fqdns(pol)
        stale = refresh or time.time() - self.names_at > 300
        todo = [n for n in want if stale or n not in self.names]
        if todo:
            def one(n):
                try:
                    return n, sorted({i[4][0] for i in socket.getaddrinfo(n, None, socket.AF_INET)})
                except OSError:
                    return n, self.names.get(n, [])          # keep what worked last time
            with ThreadPoolExecutor(8) as ex:
                for n, ips in ex.map(one, todo[:40]):
                    self.names[n] = ips
            self.names_at = time.time()
        return {n: self.names.get(n, []) for n in want}

    def resolve_safe(self, pol, refresh=False) -> dict:
        """The 'family safe' addresses of search engines, for profiles that turn safe search on. A name that cannot be looked up now keeps its last address."""
        want = [t for t in M.WEB_SAFE if any(p["safe"] for p in pol["web_profiles"])]
        if want and (refresh or time.time() - self.safe_at > 3600 or any(t not in self.safe for t in want)):
            def one(t):
                try:
                    ips = sorted({i[4][0] for i in socket.getaddrinfo(t, None, socket.AF_INET)})
                    return t, [i for i in ips if ipaddress.IPv4Address(i).is_global]
                except (OSError, ValueError):
                    return t, self.safe.get(t, [])
            with ThreadPoolExecutor(4) as ex:
                for t, ips in ex.map(one, want):
                    self.safe[t] = ips
            self.safe_at = time.time()
        return {t: self.safe.get(t, []) for t in want}

    # ---- state, compile, apply ---------------------------------------------------------------------------------------
    def state(self, pol=None, refresh_names=False) -> dict:
        pol = copy.deepcopy(pol or self.policy())                  # a copy: what follows changes it for the helper only, never for what is stored
        cfg = self.c.cfg
        people = self._people()
        for d in pol["vpn"]["devices"]:
            if d["person"] and d["person"] not in people:           # someone who was removed or switched off loses their devices' access at once
                d["enabled"] = False
        ms = self.machines(pol)
        return {"policy": pol, "machines": ms, "roles": self.role_profiles(pol), "fqdn": self.resolve_names(pol, refresh_names), "safe": self.resolve_safe(pol, refresh_names),
                "uplink": {"egress_if": cfg.egress_if, "vpn_if": cfg.vpn_if, "web_port": cfg.port}, "now": dt.datetime.now().isoformat(timespec="seconds"),
                "phone": (self.c.phone.firewall_plan() if getattr(self.c, "phone", None) else {"if": os.environ.get("VMOS_TS_IF", "tailscale0"), "port": cfg.port, "devices": [], "enrolling": []}),
                "phonevpn": self._vpn_phones(), "secluded": self._secluded_plan(pol, ms)}      # who may reach VMOS over Tailscale (fw/phone.py); part of every push so no other change undoes it. No phone service (locked): nobody.

    def _secluded_plan(self, pol, machines):
        """Who is cut off from VMOS (fw/seclude.py): the computers the health check has secluded, and the computers listed for the directory that are not enrolled in the health check yet,
        which may not reach the directory until they are. None when the health check is not running (locked, or the preview)."""
        h = getattr(self.c, "health", None)
        sm = getattr(self.c, "smart", None)
        if sm is not None:
            iso = sm.firewall_plan(machines)
        else:
            # SmartSecurity is not running (it could not start): the machines it had quarantined stay quarantined all the same, straight from what is written down
            from ..smartsec.service import plan_from
            try:
                iso = plan_from(json.loads(self.ix.kv_get("smart:iso", "") or "[]"), machines, {v["id"] for v in self.ix.vms()})
            except Exception:
                iso = plan_from([], machines)
        if h is None and sm is None and not (iso["isolated"] or iso["isolated_macs"] or iso["isolated_taps"]):
            return None
        from . import outside as O
        from .. import dirmodel as D
        hp = h.firewall_plan() if h is not None else {"secluded": [], "enrolled": []}
        enrolled, hold = set(hp["enrolled"]), []
        for st in pol.get("setups", []):
            if h is not None and st.get("scenario") == "ad-outside" and st.get("enabled", True) and (st.get("answers") or {}).get("health"):
                try:
                    hold += [c["ip"] for c in O.parse_computers(st["answers"].get("computers")) if c["ip"] not in enrolled]
                except PolicyError:
                    pass
        dc = next((m for m in machines if m.get("vid") == D.DIR_VID and m.get("ip")), None)
        from . import seclude as SC
        # (tidy: the root helper refuses a plan whole for one entry it cannot use. An address typed for a computer of the directory, 169.254.x.x say, must not stop a quarantine.)
        return SC.tidy({"port": self.c.cfg.port, "secluded": hp["secluded"], "hold": sorted(set(hold)) if dc else [], "hold_to": [dc["ip"]] if dc else [], **iso})

    def _vpn_phones(self):
        """The plan for the phones that use the VPN app (fw/phonevpn.py), or None."""
        ph = getattr(self.c, "phone", None)
        f = getattr(ph, "vpn_plan", None)
        return f() if f else None

    def republish(self) -> dict:
        """The list of phones changed: give the helper the whole state again."""
        return self.reconcile(force=True)

    def _push(self, state: dict) -> dict:
        cfg = self.c.cfg
        self._ver = ver = max(getattr(self, "_ver", 0) + 1, int(time.time() * 1000))          # always newer than the last one asked for
        d = cfg.fw_in
        d.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix="desired.")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump({"version": ver, "state": {**state, "vpn_keys": self._wanted_keys(state["policy"])}}, f)
            os.replace(tmp, d / "desired.json")
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        end = time.time() + cfg.fw_wait_s
        rp = cfg.fw_run / "result.json"
        while time.time() < end:
            try:
                r = json.loads(rp.read_text())
                if r.get("version") == ver:
                    self.last = {"ok": r["ok"], "error": r.get("error", ""), "at": r.get("at", time.time()), "threat": r.get("threat") or {}, "vpn": r.get("vpn") or {}, "phonevpn": r.get("phonevpn") or {}}
                    return r
            except (OSError, ValueError):
                pass
            time.sleep(0.15)
        self.last = {"ok": False, "error": "timeout", "at": time.time()}
        return {"ok": False, "error": "The firewall service did not answer in time. Is it running?  sudo systemctl status vmos-fw", "version": ver}

    # ---- speed limits on the machines' network ports ------------------------------------------------------------------
    def _taps(self) -> list[str]:
        try:
            return [n for n in os.listdir("/sys/class/net") if re.fullmatch(r"vt[0-9a-f]{10}", n)]
        except OSError:
            return []

    def _shape_tap(self, tap: str, down: int) -> str:
        """Download limit of one machine: what the server sends towards the machine is paced on its port. (The upload limit is a rule in the firewall tables.)"""
        if not down:
            self.run(["tc", "qdisc", "del", "dev", tap, "root"])                       # fine if there is none
            return ""
        rate = down * 125                                                           # bytes per second
        burst = max(131072, rate // 20)                                             # at least a few large frames, about 50 ms of traffic
        r = self.run(["tc", "qdisc", "replace", "dev", tap, "root", "tbf", "rate", f"{down}kbit", "burst", str(burst), "latency", "50ms"])
        return "" if not r.returncode else (r.stderr.strip().splitlines() or ["tc failed"])[0][:160]

    def _shape(self, built: dict) -> str:
        """Put the download limits on the ports that exist now. Returns a sentence when one could not be applied (the caller treats that as a failed apply)."""
        if not self.live:
            return ""
        want = {x["ifname"]: x["down"] for x in built.get("limits", [])}
        errs = []
        for tap in self._taps():
            e = self._shape_tap(tap, want.get(tap, 0))
            if e:
                errs.append(f"{tap}: {e}")
        return ("A speed limit could not be applied (" + "; ".join(errs) + ").") if errs else ""

    def _put(self, state: dict, built: dict) -> dict:
        res = self._push(state)
        if res["ok"]:
            err = self._shape(built)
            if err:
                res = {**res, "ok": False, "error": err}
        return res

    def _nft_check(self, built):
        if not shutil.which("nft"):
            return
        r = self.run(["nft", "-c", "-f", "-"], inp=built["nft"])
        if r.returncode and not re.search(r"not permitted|permission denied|netlink", r.stderr, re.I):
            raise PolicyError("The firewall engine rejected the rules: " + (r.stderr.strip().splitlines()[0][:200] if r.stderr.strip() else "no reason given"))

    @staticmethod
    def _digest(built) -> str:
        return hashlib.sha256((built["nft"] + json.dumps(built["zones"], sort_keys=True) + json.dumps(built["dns"]) + json.dumps(built.get("names"), sort_keys=True)
                               + json.dumps(built.get("limits"), sort_keys=True) + json.dumps(built.get("filter"), sort_keys=True) + json.dumps(built.get("threat"), sort_keys=True) + json.dumps(built.get("vpn"), sort_keys=True)).encode()).hexdigest()

    def _dg(self, built, state=None) -> str:
        """What the helper was last given: the compiled result plus which version of each web-filter list it was built from, and who is cut off (the seclusion table)."""
        t = built.get("threat") or {}
        files = [f for k in ("known", "geo") for f in (t.get(k) or {}).get("files", [])]
        ph = getattr(self.c, "phone", None)
        return (self._digest(built) + self.lists.stamp({f for p in built.get("filter", []) for f in p["files"]}) + self.threat.stamp(files)
                + (hashlib.sha256(json.dumps((state or {}).get("secluded"), sort_keys=True).encode()).hexdigest() if state else "")
                + (hashlib.sha256(json.dumps([ph.firewall_plan(), self._vpn_phones()], sort_keys=True).encode()).hexdigest() if ph else ""))        # a phone paired or removed counts as a change

    def reconcile(self, force=False, refresh_names=False) -> dict:
        """Make the running firewall match what VMOS knows now (new machines, role changes, schedules, changed web names). Cheap when nothing changed."""
        with self.mu:
            state = self.state(refresh_names=refresh_names)
            built = C.build(state)
            dg = self._dg(built, state)
            if not self.live:
                return {"ok": True, "applied": False}
            if not force and dg == self.applied:
                return {"ok": True, "applied": False}
            res = self._put(state, built)
            if res["ok"]:
                self.applied = dg
            return res

    def refresh(self):
        """After a person, role or machine changed: best effort, never a reason to fail what the administrator was doing."""
        try:
            with self.mu:
                self.sync_machines()
                self.reconcile()
        except Exception as e:
            try:
                self.c.audit.log("fw.refresh_failed", err=str(e)[:200])
            except Exception:
                pass

    LISTS_MAX_AGE_S = 7 * 86400

    def need_lists(self, pol=None) -> list[str]:
        pol = pol or self.policy()
        return sorted({f for p in pol["web_profiles"] for c in p["cats"] for f in M.WEB_CATS[c]["files"]})

    def keep_lists_fresh(self, pol=None):
        """Download the lists profiles use when they are missing, and again weekly. Tries at most once an hour, so an unreachable source does not loop."""
        files = self.need_lists(pol)
        meta = self.lists.meta()
        if files and time.time() - self.lists_try > 3600 and (any(f not in meta for f in files) or self.lists.stale(files, self.LISTS_MAX_AGE_S)):
            self.lists_try = time.time()
            self.lists.start_update(files)

    def keep_threat_fresh(self, pol=None):
        """The lists of known-bad addresses and of the chosen countries: downloaded when missing, then as often as each kind needs (every few hours for attackers, weekly for countries)."""
        files = M.threat_files(pol or self.policy())
        meta = self.threat.meta()
        if files and time.time() - self.threat_try > 3600 and (any(f not in meta for f in files) or self.threat.stale(files)):
            self.threat_try = time.time()
            self.threat.start_update(files)

    def tick(self):
        """Called by the control service's timer: schedules switching on or off, web names changing, a helper restarted."""
        try:
            with self.mu:
                self.sync_machines()
            self.keep_lists_fresh()
            self.keep_threat_fresh()
            res = self.reconcile(refresh_names=time.time() - self.names_at > 300)
            err = "" if res.get("ok") else str(res.get("error"))[:200]
            if err and err != getattr(self, "_tick_err", ""):
                self.c.audit.log("fw.apply_failed", err=err)
            self._tick_err = err
        except Exception as e:
            self.c.audit.log("fw.apply_failed", err=str(e)[:200])

    def change(self, fn, admin_pw, action: str, vpn=False, **detail) -> dict:
        """The one way a policy changes. With vpn=True the change also has to bring its tunnels up: a tunnel that cannot start (no WireGuard, no kernel support) is a failed change."""
        with self.mu:
            self.c.admin(admin_pw, "fw." + action, **detail)
            old = self.policy()
            new = copy.deepcopy(old)
            fn(new)
            new = M.clean(new)
            self._check_roles(new)
            state = self.state(new)
            built = C.build(state)
            self._nft_check(built)
            if self.live:
                res = self._put(state, built)
                bad = (res.get("vpn") or {}).get("errors") if vpn else None
                if res["ok"] and bad:
                    res = {**res, "ok": False, "error": "; ".join(f"{('remote access' if k == 'access' else 'the tunnel ' + k)}: {v}" for k, v in bad.items())}
                if not res["ok"]:
                    ostate = self.state(old)
                    self._put(ostate, C.build(ostate))                   # put things back as they were
                    raise PolicyError("The firewall could not apply this change, so nothing was changed. " + str(res.get("error", ""))[:300])
                self.applied = self._dg(built, state)
            self.ix.kv_set("fw:policy", json.dumps(new))
            self._record(action, new)
            self.c.audit.log("fw.changed", action=action, **{k: v for k, v in detail.items() if isinstance(v, (str, int, bool))})
            self.ix.save()
            return {"ok": True, "applied": self.live}

    def _check_roles(self, pol):
        zones = {z["id"] for z in M.bridge_zones(pol)}
        for r in self.c.accounts.roles():
            n = r.get("net") or {}
            if n and n.get("zone") not in zones:
                raise PolicyError(f"The role “{r['label']}” puts its machines in a zone that this change would remove. Change the role first.")
            try:
                M.clean_role_net(n, pol)
            except PolicyError:
                raise PolicyError(f"The role “{r['label']}” uses an address or service that this change would remove. Change the role first.") from None

    # ---- history ------------------------------------------------------------------------------------------------------
    def _record(self, action, pol):
        n = int(self.ix.kv_get("fw:hist_n", 0)) + 1
        self.ix.kv_set(f"fw:hist:{n:07d}", json.dumps({"n": n, "at": time.time(), "action": action, "policy": pol}))
        self.ix.kv_set("fw:hist_n", n)
        for k in sorted(self.ix.kv_list("fw:hist:"))[:-HIST_MAX]:
            self.ix.kv_del(k)

    def history(self) -> list[dict]:
        out = []
        for k, v in sorted(self.ix.kv_list("fw:hist:").items(), reverse=True):
            h = json.loads(v)
            out.append({"n": h["n"], "at": h["at"], "action": h["action"], "rules": len(h["policy"]["rules"]), "zones": len(h["policy"]["zones"])})
        return out

    def rollback(self, n: int, admin_pw: str) -> dict:
        raw = self.ix.kv_get(f"fw:hist:{int(n):07d}")
        if not raw:
            raise PolicyError("That earlier version is no longer kept.")
        snap = json.loads(raw)["policy"]

        def fn(p):
            p.clear()
            p.update(snap)
        return self.change(fn, admin_pw, "rollback", to=int(n))

    # ---- editing -----------------------------------------------------------------------------------------------------
    def used_by(self, pol, kind, oid) -> list[str]:
        """Where an address, service, schedule or zone is in use (so removing it can be refused with a reason)."""
        out = []
        for r in pol["rules"]:
            if (kind == "address" and oid in (r["src"], r["dst"])) or (kind == "service" and r["service"] == oid) or (kind == "schedule" and r["schedule"] == oid) \
                    or (kind == "zone" and oid in (r["src_zone"], r["dst_zone"])):
                out.append(f"the rule “{r['name']}”")
        for n in pol["nat"]:
            if (kind == "address" and oid in (n.get("src"), n.get("to"))) or (kind == "service" and oid == n.get("service")) or (kind == "zone" and oid in (n.get("src_zone"), n.get("in_zone"))):
                out.append(f"the NAT policy “{n['name']}”")
        if kind == "address":
            out += [f"the group “{a['name']}”" for a in pol["addresses"] if a["type"] == "group" and oid in a["members"]]
            if oid in pol["threat"]["exempt"]:
                out.append("the “never block” list of threat blocking")
        if kind == "service":
            out += [f"the service group “{s['name']}”" for s in pol["services"] if s["type"] == "group" and oid in s["members"]]
        for r in self.c.accounts.roles():
            n = r.get("net") or {}
            if (kind == "zone" and (n.get("zone") == oid or any(g.get("zone") == oid for g in n.get("local", [])))) or (kind in ("address", "service") and any(g.get("dst" if kind == "address" else "service") == oid for g in n.get("local", []))) \
                    or (kind == "service" and (n.get("vpn") or {}).get("service") == oid):
                out.append(f"the role “{r['label']}”")
        if kind == "zone":
            out += [f"the machine “{m['name']}”" for m in self.machines(pol, heal=False) if m["zone"] == oid]
            out += [f"the speed limit given to the zone “{M.zone_name(pol, oid)}”" for a in pol["bw_assign"] if a["who"] == f"zone:{oid}"]
        if kind == "schedule":
            out += [f"the web-filter profile “{p['name']}”" for p in pol["web_profiles"] if p["schedule"] == oid]
        if kind == "zone":
            out += [f"the web-filter profile “{p['name']}”" for p in pol["web_profiles"] if f"zone:{oid}" in p["who"]]
        if kind == "bwclass":
            out += [f"the assignment for {M.who_label(pol, a['who'])}" for a in pol["bw_assign"] if a["class"] == oid]
        return out

    def _guard_delete(self, pol, kind, oid, what):
        u = self.used_by(pol, kind, oid)
        if u:
            raise PolicyError(f"{what} is still used by {', '.join(u[:3])}{' and more' if len(u) > 3 else ''}. Remove that first.")

    def save_zone(self, z: dict, admin_pw, create: bool, internet=True):
        zid = str(z.get("id") or "").strip().lower()

        def fn(p):
            ex = M.by_id(p["zones"], zid)
            if create and ex:
                raise PolicyError("There is already a zone with that short name.")
            if not create and not ex:
                raise PolicyError("That zone does not exist.")
            nz = dict(ex or {}, **{k: v for k, v in z.items() if k in ("name", "subnet", "dhcp", "intra", "lock", "host", "note")}, id=zid, kind="bridge")
            if ipaddress.ip_network(M.network_ok(nz["subnet"])).overlaps(M.PHONEVPN_SUBNET):
                raise PolicyError("A zone cannot use 10.78.0.0/24: that range is reserved for the Yado One VPN phone app's tunnel.")
            if ex:
                p["zones"][p["zones"].index(ex)] = nz
            else:
                p["zones"].append(nz)
                if internet:
                    p["rules"].append({"id": M.new_id("sys"), "name": f"{nz.get('name', zid)} may use the Internet", "enabled": True, "src_zone": zid, "dst_zone": "wan", "src": "any", "dst": "any",
                                       "service": "all", "action": "allow", "log": False, "schedule": "", "comment": "", "origin": "system", "pin": False})
                    p["nat"].append({"id": M.new_id("sys"), "name": f"Share the Internet connection with {nz.get('name', zid)}", "enabled": True, "kind": "masquerade", "src_zone": zid, "src": "any", "comment": "", "origin": "system"})
        return self.change(fn, admin_pw, "zone.create" if create else "zone.edit", zone=zid)

    def delete_zone(self, zid, admin_pw):
        def fn(p):
            if not M.by_id(p["zones"], zid):
                raise PolicyError("That zone does not exist.")
            if len(p["zones"]) == 1:
                raise PolicyError("There must be at least one zone for machines.")
            for r in [r for r in p["rules"] if r.get("origin") == "system" and zid in (r["src_zone"], r["dst_zone"])]:
                p["rules"].remove(r)                                       # the built-in rules that came with the zone go with it
            for n in [n for n in p["nat"] if n.get("origin") == "system" and n.get("src_zone") == zid]:
                p["nat"].remove(n)
            self._guard_delete(p, "zone", zid, "This zone")
            p["zones"] = [z for z in p["zones"] if z["id"] != zid]
        return self.change(fn, admin_pw, "zone.delete", zone=zid)

    def save_object(self, kind, obj, admin_pw, create: bool):
        key = {"address": "addresses", "service": "services", "schedule": "schedules"}[kind]
        oid = str(obj.get("id") or M.new_id({"address": "a", "service": "s", "schedule": "t"}[kind]))

        def fn(p):
            ex = M.by_id(p[key], oid)
            if ex and ex.get("system"):
                raise PolicyError("Built-in objects cannot be changed. Make a copy instead.")
            if create and ex:
                raise PolicyError("That object already exists.")
            if not create and not ex:
                raise PolicyError("That object does not exist.")
            new = dict(obj, id=oid)
            if ex:
                p[key][p[key].index(ex)] = new
            else:
                p[key].append(new)
        return self.change(fn, admin_pw, f"{kind}.{'create' if create else 'edit'}", id=oid), oid

    def delete_object(self, kind, oid, admin_pw):
        key = {"address": "addresses", "service": "services", "schedule": "schedules"}[kind]

        def fn(p):
            ex = M.by_id(p[key], oid)
            if not ex:
                raise PolicyError("That object does not exist.")
            if ex.get("system"):
                raise PolicyError("Built-in objects cannot be removed.")
            self._guard_delete(p, kind, oid, f"“{ex['name']}”")
            p[key] = [x for x in p[key] if x["id"] != oid]
        return self.change(fn, admin_pw, f"{kind}.delete", id=oid)

    def save_rule(self, r: dict, admin_pw, create: bool, position="bottom"):
        rid = str(r.get("id") or M.new_id("r"))

        def fn(p):
            ex = M.by_id(p["rules"], rid)
            if create and ex:
                raise PolicyError("That rule already exists.")
            if not create and not ex:
                raise PolicyError("That rule does not exist.")
            new = {**(ex or {}), **r, "id": rid}
            if ex:
                p["rules"][p["rules"].index(ex)] = new
            else:
                new["origin"] = "manual"
                if position == "top":
                    p["rules"].insert(0, new)
                else:
                    p["rules"].append(new)
        return self.change(fn, admin_pw, f"rule.{'create' if create else 'edit'}", id=rid), rid

    def delete_rule(self, rid, admin_pw):
        def fn(p):
            if not M.by_id(p["rules"], rid):
                raise PolicyError("That rule does not exist.")
            p["rules"] = [r for r in p["rules"] if r["id"] != rid]
        return self.change(fn, admin_pw, "rule.delete", id=rid)

    def move_rule(self, rid, to: int, admin_pw):
        def fn(p):
            ex = M.by_id(p["rules"], rid)
            if not ex:
                raise PolicyError("That rule does not exist.")
            p["rules"].remove(ex)
            p["rules"].insert(max(0, min(int(to), len(p["rules"]))), ex)
        return self.change(fn, admin_pw, "rule.move", id=rid)

    def save_nat(self, n: dict, admin_pw, create: bool):
        nid = str(n.get("id") or M.new_id("n"))

        def fn(p):
            ex = M.by_id(p["nat"], nid)
            if create and ex:
                raise PolicyError("That NAT policy already exists.")
            if not create and not ex:
                raise PolicyError("That NAT policy does not exist.")
            new = {**(ex or {}), **n, "id": nid}
            if ex:
                p["nat"][p["nat"].index(ex)] = new
            else:
                p["nat"].append(new)
        return self.change(fn, admin_pw, f"nat.{'create' if create else 'edit'}", id=nid), nid

    def delete_nat(self, nid, admin_pw):
        def fn(p):
            if not M.by_id(p["nat"], nid):
                raise PolicyError("That NAT policy does not exist.")
            p["nat"] = [x for x in p["nat"] if x["id"] != nid]
        return self.change(fn, admin_pw, "nat.delete", id=nid)

    def set_dns(self, servers, admin_pw):
        def fn(p):
            p["dns"] = list(servers)
        return self.change(fn, admin_pw, "dns")

    def move_machine(self, vid, zone, admin_pw):
        """Put one machine in a different zone, whatever its role says. It must be asleep, because its network port moves."""
        with self.mu:
            self.c.admin(admin_pw, "fw.machine.zone", vm=vid, zone=zone)
            if self.c.is_running(vid):
                raise PolicyError("Freeze or shut the machine down first: its network connection moves with it.")
            pol = self.policy()
            if zone not in {z["id"] for z in M.bridge_zones(pol)}:
                raise PolicyError("That zone does not exist.")
            self.ix.vm(vid)
            used = {x["ip"] for k, x in self._assignments().items() if k != vid and x["zone"] == zone}
            ip = C.free_ip(M.by_id(pol["zones"], zone), used)
            if not ip:
                raise PolicyError("That zone has no free addresses left.")
            self.ix.kv_set(f"net:{vid}", json.dumps({"zone": zone, "ip": ip, "mac": C.mac_for(vid), "pin": True}))
            self.ix.save()
        self.refresh()
        return {"ok": True}

    def set_machine_ip(self, vid, ip, admin_pw):
        """Give one machine a particular address in its zone (or, with an empty address, the next free one). The machine must be asleep: it is told its address when it starts."""
        import ipaddress
        ip = str(ip or "").strip()
        with self.mu:
            self.c.admin(admin_pw, "fw.machine.ip", vm=vid, ip=ip or "automatic")
            if self.c.is_running(vid):
                raise PolicyError("Freeze or shut the machine down first: it is given its address when it starts.")
            pol = self.policy()
            self.ix.vm(vid)
            a = self.ensure(vid, pol)
            z = M.by_id(pol["zones"], a["zone"])
            used = {x["ip"] for k, x in self._assignments().items() if k != vid and x["zone"] == a["zone"]}
            if not ip:
                new, fixed = C.free_ip(z, used), False
                if not new:
                    raise PolicyError("That zone has no free addresses left.")
            else:
                try:
                    addr = ipaddress.IPv4Address(ip)
                except ValueError:
                    raise PolicyError(f"“{ip[:40]}” is not an address such as 10.77.0.50.") from None
                net, pl = M.zone_net(z), C.zone_plan(z)
                if addr not in net:
                    raise PolicyError(f"{ip} is outside the zone “{z['name']}” ({net}).")
                if addr in (net.network_address, net.broadcast_address) or ip == pl["gateway"]:
                    raise PolicyError(f"{ip} is the {'server’s own address' if ip == pl['gateway'] else 'network or broadcast address'} of the zone and cannot be used.")
                if ip in pl["resolvers"]:
                    raise PolicyError(f"{ip} is kept for web-filtering name servers. Pick a lower address.")
                if ip in used:
                    other = next((m["name"] for m in self.machines(pol, heal=False) if m["ip"] == ip and m["vid"] != vid), "another machine")
                    raise PolicyError(f"{ip} is already used by “{other}”.")
                new, fixed = ip, True
            self.ix.kv_set(f"net:{vid}", json.dumps({**a, "ip": new, "fixed": fixed}))
            self.ix.save()
        self.refresh()
        return {"ok": True, "ip": new}

    ITEMS = {"name": ("names_local", "n"), "forwarder": ("names_forward", "f"), "bwclass": ("bw_classes", "b"), "bwassign": ("bw_assign", "w"), "webprofile": ("web_profiles", "p")}

    def save_item(self, kind, obj, admin_pw, create: bool):
        """Names for equipment, domain name servers and speed limits: lists in the policy that are edited one entry at a time."""
        key, pre = self.ITEMS[kind]
        oid = str(obj.get("id") or M.new_id(pre))

        def fn(p):
            ex = M.by_id(p[key], oid)
            if create and ex:
                raise PolicyError("That entry already exists.")
            if not create and not ex:
                raise PolicyError("That entry does not exist.")
            new = {**{k: v for k, v in obj.items() if k != "id"}, "id": oid}
            if ex:
                p[key][p[key].index(ex)] = new
            else:
                p[key].append(new)
        r = self.change(fn, admin_pw, f"{kind}.{'create' if create else 'edit'}", id=oid)
        if kind == "webprofile":
            self.lists_try = 0.0
            self.keep_lists_fresh()                                          # lists this profile needs are fetched now if they are not here yet
        return r, oid

    def delete_item(self, kind, oid, admin_pw):
        key, _ = self.ITEMS[kind]

        def fn(p):
            ex = M.by_id(p[key], oid)
            if not ex:
                raise PolicyError("That entry does not exist.")
            self._guard_delete(p, kind, oid, f"“{ex.get('name', oid)}”")
            p[key] = [x for x in p[key] if x["id"] != oid]
        return self.change(fn, admin_pw, f"{kind}.delete", id=oid)

    # ---- machines coming and going -----------------------------------------------------------------------------------
    def attach(self, vid: str):
        """Give a starting machine its own port on its zone's bridge. Returns ({"ifname", "mac"}, note); (None, note) means it starts without network."""
        if not self.live:
            return None, ""
        try:
            with self.mu:
                a = self.ensure(vid)
                res = self.reconcile()
                if not res.get("ok"):
                    raise RuntimeError(str(res.get("error"))[:200])
                tap = C.tap_name(vid)
                if os.path.exists(f"/sys/class/net/{tap}"):
                    self.run(["ip", "link", "del", tap])
                for args in (["tuntap", "add", "dev", tap, "mode", "tap", "user", str(os.geteuid())], ["link", "set", tap, "master", M.bridge_name(a["zone"])], ["link", "set", tap, "up"]):
                    r = self.run(["ip", *args])
                    if r.returncode:
                        self.run(["ip", "link", "del", tap])
                        raise RuntimeError(r.stderr.strip()[:200])
                lim = {x["vid"]: x for x in C.build(self.state())["limits"]}.get(vid)
                err = self._shape_tap(tap, lim["down"] if lim else 0)
                if err:
                    self.run(["ip", "link", "del", tap])                       # a machine that was meant to be slowed down never starts unlimited
                    raise RuntimeError(err)
                return {"ifname": tap, "mac": a["mac"]}, ""
        except Exception as e:
            return None, f"Yado One couldn't connect this machine to its network, so it started without network access. ({str(e)[:160]}) See Firewall."

    def forget(self, vid: str):
        """A machine was deleted."""
        with self.mu:
            self.ix.kv_del(f"net:{vid}")
            if self.live:
                self.run(["ip", "link", "del", C.tap_name(vid)])
        self.refresh()

    # ---- web filtering -----------------------------------------------------------------------------------------------
    def filter_overview(self) -> dict:
        pol = self.policy()
        st = self.lists.status()
        used = {p["id"]: p for p in C.build(self.state(pol))["filter"]} if pol["web_profiles"] else {}
        cats = [{"id": cid, "group": c["group"], "label": c["label"], "about": c["about"], "files": c["files"], **st["categories"][cid]} for cid, c in M.WEB_CATS.items()]
        by = {c["id"]: c for c in cats}
        profiles = []
        for p in pol["web_profiles"]:
            sel = [by[c] for c in p["cats"]]
            n = sum(c["entries"] for c in sel)
            u = used.get(p["id"])
            profiles.append({"id": p["id"], "machines": len(u["machines"]) if u else 0, "waiting": [c["label"] for c in sel if not c["ready"]], "entries": n, "mb": round(n * 105 / 1e6),
                             "active": bool(u and u["active"]), "too_big": n > M.MAX_FILTER_ENTRIES, "safe_ready": {t: bool(self.safe.get(t)) for t in M.WEB_SAFE} if p["safe"] else {}})
        return {"groups": M.WEB_GROUPS, "categories": cats, "profiles": profiles, "job": st["job"], "max_entries": M.MAX_FILTER_ENTRIES, "source": st["source"],
                "safe_names": {t: len(n) for t, n in M.WEB_SAFE.items()}}

    def update_lists(self, which: str, admin_pw) -> dict:
        self.c.admin(admin_pw, "fw.filter.update", which=which)
        files = M.WEB_FILES if which == "all" else self.need_lists()
        if not files:
            raise PolicyError("No web-filter profile uses a category yet, so there is nothing to download.")
        if not self.lists.start_update(files):
            raise PolicyError("The lists are already being downloaded.")
        return {"ok": True, "files": len(files)}

    def filter_check(self, domain) -> dict:
        """Would this website be blocked, and why? Looks the name up in the downloaded lists and applies each profile's own allow and block lists."""
        d, hits = self.lists.check(domain)
        pol = self.policy()
        cat_of = {f: cid for cid, c in M.WEB_CATS.items() for f in c["files"]}
        found = {}
        for h in hits:
            cid = cat_of[h["file"]]
            f = found.setdefault(cid, {"category": cid, "label": M.WEB_CATS[cid]["label"], "exact": False, "names": []})
            f["exact"] = f["exact"] or d in h["names"]
            f["names"] = sorted(set(f["names"]) | set(h["names"]))
        under = lambda x, y: x == y or x.endswith("." + y)
        out = []
        for p in pol["web_profiles"]:
            allow = next((a for a in p["allow"] if under(d, a)), None)
            block = next((b for b in p["block"] if under(d, b)), None)
            cats = [found[c] for c in p["cats"] if c in found and found[c]["exact"]]
            if block and not (allow and under(allow, block)):
                out.append({"id": p["id"], "name": p["name"], "blocked": True, "why": f"Your own block list contains {block}."})
            elif cats and not allow:
                out.append({"id": p["id"], "name": p["name"], "blocked": True, "why": "It is in the category " + ", ".join(c["label"] for c in cats) + "."})
            elif cats and allow:
                out.append({"id": p["id"], "name": p["name"], "blocked": False, "why": f"It is in the category {cats[0]['label']}, but {allow} is on this profile's allowed list."})
            else:
                out.append({"id": p["id"], "name": p["name"], "blocked": False, "why": "No category or list of this profile blocks it."})
        have = self.lists.meta()
        return {"domain": d, "found": list(found.values()), "profiles": out, "lists_ready": len(have), "lists_total": len(M.WEB_FILES)}

    # ---- threat blocking ---------------------------------------------------------------------------------------------
    def save_threat(self, data: dict, admin_pw):
        def fn(p):
            p["threat"] = data
        r = self.change(fn, admin_pw, "threat")
        self.threat_try = 0.0                                                    # start fetching whatever the new settings need, now rather than within the hour
        self.keep_threat_fresh()
        return r

    def bans(self) -> list[dict]:
        """Machines and outside addresses the flood protection has put in quarantine right now."""
        if not self.live or not shutil.which("nft"):
            return []
        r = self.run(["nft", "-j", "list", "set", "inet", "vmosthreat", "ban"])
        out = []
        try:
            by_ip = {m["ip"]: m["name"] for m in self.machines(heal=False)}
            for item in json.loads(r.stdout or "{}").get("nftables", []):
                for el in (item.get("set") or {}).get("elem", []):
                    e = el.get("elem", el)
                    if isinstance(e.get("val"), str):
                        out.append({"ip": e["val"], "seconds_left": int(e.get("expires", 0)), "machine": by_ip.get(e["val"], "")})
        except (ValueError, KeyError, TypeError, AttributeError):
            return []
        return sorted(out, key=lambda b: b["ip"])

    def release_ban(self, ip, admin_pw) -> dict:
        ip = M.host_ok(ip)
        self.c.admin(admin_pw, "fw.threat.release", ip=ip)
        if self.live:
            self.run(["nft", "delete", "element", "inet", "vmosthreat", "ban", "{", ip, "}"])
        return {"ok": True}

    # ---- VPN: WireGuard remote access and site-to-site tunnels --------------------------------------------------------
    def _vpn_keys(self, pol) -> dict:
        """The server's private WireGuard keys: one for remote access and one per site tunnel. Made when first needed and kept only in the encrypted index."""
        try:
            k = json.loads(self.ix.kv_get("fw:vpn:keys") or "{}")
        except ValueError:
            k = {}
        k = {"access": str(k.get("access") or ""), "sites": dict(k.get("sites") or {})}
        changed = False
        if not k["access"]:
            k["access"], changed = V.new_keypair()[0], True
        for st in pol["vpn"]["sites"]:
            if st["id"] not in k["sites"]:
                k["sites"][st["id"]], changed = V.new_keypair()[0], True
        if changed:
            self.ix.kv_set("fw:vpn:keys", json.dumps(k))
            self.ix.save()                                                  # a key that was given out must never be lost to a restart
        return k

    def _wanted_keys(self, pol) -> dict:
        v = pol["vpn"]
        if not v["enabled"] and not any(st["enabled"] for st in v["sites"]):
            return {}
        k = self._vpn_keys(pol)
        return {"access": k["access"] if v["enabled"] else "", "sites": {st["id"]: k["sites"][st["id"]] for st in v["sites"] if st["enabled"]}}

    def _wg_status(self, ifname: str) -> dict:
        """What `wg show` says about each peer of an interface: last handshake, data moved, where it connects from. Empty when the interface is not up."""
        if not self.live or not shutil.which("wg"):
            return {}
        out = []
        for what in ("latest-handshakes", "transfer", "endpoints"):
            try:
                r = self.run(["wg", "show", ifname, what])
            except (OSError, subprocess.SubprocessError):
                return {}
            if r.returncode:
                return {}
            out.append(r.stdout)
        return V.peer_status(*out)

    def vpn_overview(self) -> dict:
        pol = self.policy()
        v = pol["vpn"]
        keys = self._vpn_keys(pol)
        people = self.ix.q("SELECT name, display, role FROM users WHERE state='active' AND disabled=0 ORDER BY name COLLATE NOCASE")
        roles = {r["name"]: r for r in self.c.accounts.roles()}
        acc = self._wg_status(M.VPN_IF) if v["enabled"] else {}
        devices = []
        for d in v["devices"]:
            who = next((p for p in people if p["name"] == d["person"]), None)
            role = roles.get(who["role"]) if who else None
            mode = ((role or {}).get("net") or {}).get("vpn", {}).get("mode", "none")
            devices.append({**d, "role": who["role"] if who else "", "role_label": role["label"] if role else "", "role_vpn": mode, "person_ok": bool(who) or not d["person"], "status": acc.get(d["pub"])})
        sites = []
        for st in v["sites"]:
            sites.append({**st, "our_pub": V.pub_of(keys["sites"][st["id"]]), "status": next(iter(self._wg_status(M.site_if(st["id"])).values()), None) if st["enabled"] else None})
        errs = ((self.last or {}).get("vpn") or {}).get("errors") or {}
        return {"settings": {k: v[k] for k in ("enabled", "port", "subnet", "endpoint", "dns", "route", "intra", "ping", "portal")}, "server_pub": V.pub_of(keys["access"]), "devices": devices, "sites": sites,
                "people": [{"name": p["name"], "display": p["display"], "role": p["role"]} for p in people], "live": self.live, "wg": bool(shutil.which("wg")), "errors": errs,
                "web_port": self.c.cfg.port, "limits": {"devices": M.LIMITS["vpn_devices"], "sites": M.LIMITS["vpn_sites"]}, "zones": [{"id": z["id"], "name": z["name"], "subnet": z["subnet"]} for z in pol["zones"]]}

    def save_vpn(self, data: dict, admin_pw) -> dict:
        """The settings of remote access: on or off, port, network, the name devices connect to, DNS, what they send through the tunnel, whether they may talk to each other."""
        def fn(p):
            v = p["vpn"]
            if "subnet" in data and M.network_ok(data["subnet"]) != v["subnet"] and v["devices"]:
                raise PolicyError("Devices already have addresses in the VPN's network. Remove them first, or keep the network.")
            for k in ("enabled", "port", "subnet", "endpoint", "dns", "route", "intra", "ping", "portal"):
                if k in data:
                    v[k] = data[k]
        return self.change(fn, admin_pw, "vpn", vpn=True)

    def _person(self, name) -> str:
        """The exact sign-in name of someone who may sign in now, or "" when the device belongs to nobody in particular."""
        name = str(name or "").strip()
        if not name:
            return ""
        r = self.ix.q("SELECT name FROM users WHERE name=? COLLATE NOCASE AND state='active' AND disabled=0", name)
        if not r:
            raise PolicyError(f"“{name[:40]}” is not a person who can sign in. Choose someone from the list.")
        return r[0]["name"]

    @staticmethod
    def _free_vpn_ip(v) -> str:
        net = ipaddress.ip_network(v["subnet"])
        used = {d["ip"] for d in v["devices"]}
        for h in list(net.hosts())[1:]:                                       # the first address is the server's own
            if str(h) not in used:
                return str(h)
        raise PolicyError("The VPN's network has no free addresses left. Choose a bigger network, or remove a device.")

    def _device_package(self, pol, dev, priv, host) -> dict:
        """The one-time result of making a device: its file, QR code and the words to go with them. The private key is in here and nowhere else."""
        keys = self._vpn_keys(pol)
        conf = V.client_conf(pol, dev, priv, V.pub_of(keys["access"]), host)
        return {"device": dev, "config": conf, "qr": V.qr_data_uri(conf), "filename": V.file_name(dev["name"])}

    def vpn_add_device(self, name, person, admin_pw, host="") -> dict:
        with self.mu:
            pol = self.policy()
            V.endpoint_of(pol, host)                                           # say so before anything is made if people would not know where to connect
            person = self._person(person)
            priv, pub = V.new_keypair()
            made = {}

            def fn(p):
                v = p["vpn"]
                dev = {"id": M.new_id("dev"), "name": name, "person": person, "pub": pub, "ip": self._free_vpn_ip(v), "enabled": True, "created": int(time.time())}
                v["devices"].append(dev)
                made["id"] = dev["id"]
            self.change(fn, admin_pw, "vpn.device", vpn=True, added=str(name)[:40])
            pol = self.policy()
            return self._device_package(pol, M.by_id(pol["vpn"]["devices"], made["id"]), priv, host)

    def vpn_reissue_device(self, did, admin_pw, host="") -> dict:
        """A new key for an existing device (lost phone, new phone): the old one stops working the moment this is applied."""
        with self.mu:
            pol = self.policy()
            V.endpoint_of(pol, host)
            if not M.by_id(pol["vpn"]["devices"], did):
                raise PolicyError("That device does not exist.")
            priv, pub = V.new_keypair()

            def fn(p):
                M.by_id(p["vpn"]["devices"], did)["pub"] = pub
            self.change(fn, admin_pw, "vpn.device", vpn=True, reissued=did)
            pol = self.policy()
            return self._device_package(pol, M.by_id(pol["vpn"]["devices"], did), priv, host)

    def vpn_edit_device(self, did, data: dict, admin_pw) -> dict:
        person = self._person(data["person"]) if "person" in data else None

        def fn(p):
            d = M.by_id(p["vpn"]["devices"], did)
            if not d:
                raise PolicyError("That device does not exist.")
            if "name" in data:
                d["name"] = data["name"]
            if person is not None:
                d["person"] = person
            if "enabled" in data:
                d["enabled"] = bool(data["enabled"])
        return self.change(fn, admin_pw, "vpn.device", vpn=True, edited=did)

    def vpn_remove_device(self, did, admin_pw) -> dict:
        def fn(p):
            if not M.by_id(p["vpn"]["devices"], did):
                raise PolicyError("That device does not exist.")
            p["vpn"]["devices"] = [d for d in p["vpn"]["devices"] if d["id"] != did]
        return self.change(fn, admin_pw, "vpn.device", vpn=True, removed=did)

    @staticmethod
    def _nets(raw) -> list[str]:
        if isinstance(raw, str):
            raw = re.split(r"[,\s]+", raw.strip())
        return [x for x in (raw or []) if x]

    def vpn_save_site(self, data: dict, admin_pw, create: bool) -> tuple[dict, str]:
        sid = "s" + secrets.token_hex(3) if create else str(data.get("id") or "")

        def fn(p):
            sites = p["vpn"]["sites"]
            cur = M.by_id(sites, sid)
            if create == bool(cur):
                raise PolicyError("That site already exists." if create else "That site does not exist.")
            used = {x["port"] for x in sites} | {p["vpn"]["port"]}
            new = dict(cur or {"id": sid, "port": next(n for n in range(51821, 65536) if n not in used), "keepalive": 25, "enabled": True})        # each tunnel listens on a port of its own
            for k in ("name", "enabled", "port", "endpoint", "pub", "keepalive", "note"):
                if k in data:
                    new[k] = data[k]
            if "nets" in data:
                new["nets"] = self._nets(data["nets"])
            if cur:
                sites[sites.index(cur)] = new
            else:
                sites.append(new)
        return self.change(fn, admin_pw, "vpn.site", vpn=True, site=sid), sid

    def vpn_remove_site(self, sid, admin_pw) -> dict:
        pol = self.policy()
        if not M.by_id(pol["vpn"]["sites"], sid):
            raise PolicyError("That site does not exist.")
        use = self.used_by(pol, "zone", sid)
        if use:
            raise PolicyError("This tunnel is still used by " + ", ".join(use[:4]) + ". Remove those first.")

        def fn(p):
            p["vpn"]["sites"] = [x for x in p["vpn"]["sites"] if x["id"] != sid]
        r = self.change(fn, admin_pw, "vpn.site", vpn=True, removed=sid)
        with self.mu:
            k = json.loads(self.ix.kv_get("fw:vpn:keys") or "{}")
            if sid in (k.get("sites") or {}):
                del k["sites"][sid]
                self.ix.kv_set("fw:vpn:keys", json.dumps(k))
                self.ix.save()
        return r

    def vpn_site_snippet(self, sid, host="") -> dict:
        pol = self.policy()
        st = M.by_id(pol["vpn"]["sites"], sid)
        if not st:
            raise PolicyError("That site does not exist.")
        keys = self._vpn_keys(pol)
        return {"text": V.site_snippet(pol, st, V.pub_of(keys["sites"][sid]), host), "our_pub": V.pub_of(keys["sites"][sid])}

    def vpn_new_key(self, which, admin_pw) -> dict:
        """A new server key for remote access or for one site (after a suspected leak). Devices of remote access, or the other end of a tunnel, need the new public key."""
        self.c.admin(admin_pw, "fw.vpn.key", which=str(which)[:20])
        with self.mu:
            pol = self.policy()
            keys = self._vpn_keys(pol)
            if which == "access":
                keys["access"] = V.new_keypair()[0]
            elif which in keys["sites"]:
                keys["sites"][which] = V.new_keypair()[0]
            else:
                raise PolicyError("That tunnel does not exist.")
            self.ix.kv_set("fw:vpn:keys", json.dumps(keys))
            self.ix.save()
            res = self.reconcile(force=True)
            if not res.get("ok"):
                raise PolicyError("The new key could not be put into use: " + str(res.get("error", ""))[:200])
            return {"ok": True}

    def threat_overview(self) -> dict:
        pol = self.policy()
        t = pol["threat"]
        meta = self.threat.meta()
        shown = sorted(set(M.THREAT_LISTS) | set(M.threat_files(pol)) | {f for f in meta if f.startswith("cc-")})
        st = self.threat.status(shown)
        lists = [{"id": i, "group": c["group"], "label": c["label"], "about": c["about"], "licence": c["licence"], **st["files"][i]} for i, c in M.THREAT_LISTS.items()]
        countries = [{"code": c, "name": n, **st["files"].get(M.geo_file(c), {"entries": 0, "at": 0, "ready": False})} for c, n in sorted(M.COUNTRIES.items(), key=lambda x: x[1])]
        return {"settings": t, "lists": lists, "countries": countries, "job": st["job"], "errors": st["errors"], "last": (self.last or {}).get("threat") or {},
                "bans": self.bans(), "levels": M.FLOOD_LEVELS, "bounds": M.FLOOD_BOUNDS, "live": self.live, "max_entries": M.MAX_THREAT_ENTRIES,
                "addresses": [{"id": a["id"], "name": a["name"]} for a in pol["addresses"]]}

    def update_threat(self, which: str, admin_pw) -> dict:
        self.c.admin(admin_pw, "fw.threat.update", which=which)
        pol = self.policy()
        files = sorted(M.THREAT_LISTS) if which == "known" else M.threat_files(pol)
        if not files:
            raise PolicyError("Nothing is switched on yet, so there is nothing to download.")
        if not self.threat.start_update(files):
            raise PolicyError("The lists are already being downloaded.")
        return {"ok": True, "files": len(files)}

    def threat_check(self, addr) -> dict:
        """Would an address be blocked, and why? Looks it up in the downloaded lists and applies the settings."""
        a = M.host_ok(addr)
        pol = self.policy()
        t = pol["threat"]
        plan = C.threat_plan(pol, self.machines(pol, heal=False), self.resolve_names(pol))
        ip = ipaddress.ip_address(a)
        if any(ip in n for n in TH.RESERVED):
            return {"address": a, "kind": "local", "verdict": "This is a local or reserved address. Threat blocking never judges those.", "in_lists": [], "countries": [], "out": False, "in": False}
        meta = self.threat.meta()
        in_known = self.threat.check([f for f in M.THREAT_LISTS if f in meta], a)
        in_geo = self.threat.check([f for f in meta if f.startswith("cc-")], a)
        exempt = any(ip in ipaddress.ip_network(n) for n in plan["exempt"])
        codes = [f[3:].upper() for f in in_geo]
        k, g = t["known"], t["geo"]
        why_out, why_in = [], []
        for f in in_known:
            if f in k["lists"]:
                if k["out"]:
                    why_out.append(M.THREAT_LISTS[f]["label"])
                if k["in"]:
                    why_in.append(M.THREAT_LISTS[f]["label"])
        if g["codes"]:
            hit = [c for c in codes if c in g["codes"]]
            blocked_geo = bool(hit) if g["mode"] == "block" else not hit
            if blocked_geo and not (g["mode"] == "only" and any(M.geo_file(c) not in meta for c in g["codes"])):
                label = ", ".join(M.COUNTRIES[c] for c in (hit if g["mode"] == "block" else codes)) or "outside the chosen countries"
                if g["out"]:
                    why_out.append(label)
                if g["in"]:
                    why_in.append(label)
        out_b, in_b = bool(why_out) and not exempt, bool(why_in) and not exempt
        return {"address": a, "kind": "public", "exempt": exempt, "in_lists": [{"id": f, "label": M.THREAT_LISTS[f]["label"], "on": f in k["lists"]} for f in in_known],
                "countries": [{"code": c, "name": M.COUNTRIES[c], "on": c in g["codes"]} for c in codes], "out": out_b, "in": in_b, "why_out": why_out, "why_in": why_in,
                "lists_ready": len(meta), "countries_known": len([f for f in meta if f.startswith("cc-")])}

    # ---- looking at it -----------------------------------------------------------------------------------------------
    def simulate(self, src, dst, proto, port, icmp="echo-request") -> dict:
        st = self.state()
        r = S.evaluate(st, src, dst, proto, port, icmp)
        r["rule"] = None if not r["rule"] else {k: r["rule"][k] for k in ("id", "name", "action", "origin", "tier", "comment")}
        r["src_zone_name"], r["dst_zone_name"] = M.zone_name(st["policy"], r["src_zone"]), M.zone_name(st["policy"], r["dst_zone"])
        return r

    def stats(self) -> dict:
        """Packets that matched each rule since the last change (from the kernel's own counters)."""
        out: dict[str, int] = {}
        if not self.live or not shutil.which("nft"):
            return out
        for fam, tbl in (("inet", "vmosfw"), ("bridge", "vmosfw"), ("inet", "vmosthreat")):
            r = self.run(["nft", "-j", "list", "table", fam, tbl])
            if r.returncode:
                continue
            try:
                for item in json.loads(r.stdout)["nftables"]:
                    rule = item.get("rule")
                    cm = rule and rule.get("comment")
                    if not cm:
                        continue
                    for ex in rule["expr"]:
                        if "counter" in ex:
                            key = cm[:-6] if cm.endswith(".reply") else cm
                            out[key] = out.get(key, 0) + ex["counter"]["packets"]
            except (ValueError, KeyError):
                continue
        return out

    def connections(self, limit=300) -> list[dict]:
        """Who is talking to whom right now (the kernel's connection table), with machine names where they are known."""
        if not self.live or not shutil.which("conntrack"):
            return []
        r = self.run(["conntrack", "-L"], timeout=10)
        pol = self.policy()
        by_ip = {m["ip"]: m for m in self.machines(pol, heal=False)}
        out = []
        for c in parse_conntrack(r.stdout):
            src, dst = c["src"], c["dst"]
            if c["reply_src"] in by_ip and dst not in by_ip:            # a published service: the visitor asked for this server's address and was passed on to the machine
                dst = c["reply_src"]
            if not (src in by_ip or dst in by_ip):
                continue
            out.append({"proto": c["proto"], "src": src, "dst": dst, "sport": c["sport"], "dport": c["dport"], "state": c["state"], "ttl": c["ttl"],
                        "src_name": by_ip.get(src, {}).get("name", ""), "dst_name": by_ip.get(dst, {}).get("name", "")})
            if len(out) >= limit:
                break
        return out

    def overview(self) -> dict:
        pol = self.policy()
        ms = self.machines(pol, heal=False)
        awake = set(self.c.running_ids())
        zones = []
        for z in pol["zones"]:
            pl = C.zone_plan(z)
            zones.append({**z, "gateway": pl["gateway"], "resolvers": pl["resolvers"], "machines": [
                {"vid": m["vid"], "name": m["name"], "ip": m["ip"], "role": m["role"], "pin": m["pin"], "fixed": m["fixed"], "awake": m["vid"] in awake, "limit": C.bandwidth_for(pol, m)}
                for m in ms if m["zone"] == z["id"]]})
        return {"live": self.live, "zones": zones, "fixed": [{"id": k, "name": v} for k, v in M.FIXED_ZONES.items()], "last": self.last, "rules": len(pol["rules"]), "nat": len(pol["nat"]),
                "dns": pol["dns"], "history": len(self.history())}
