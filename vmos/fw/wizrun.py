"""The firewall's side of the guided set-ups: what the wizard page needs to know, the preview (nothing is changed), the one real change, and "My set-ups".

Mixed into `Firewall` (store.py), which owns the policy, the lock and the one way a policy changes (`change`).
"""
from __future__ import annotations

import copy

from .. import dirmodel as D
from ..crypto import PolicyError
from . import compile as C
from . import model as M
from . import outside as O
from . import simulate as S
from . import wizard as W

VPN_SCENARIOS = ("vpn-people", "site-vpn")
ACTIONS = ("vpn-add-device", "vpn-settings", "move-machine")          # "change something that already exists": done with the same calls as the other tabs, no set-up is kept


class WizardMixin:
    # ---- what the page needs -------------------------------------------------------------------------------------------------------------------------
    def _directory_ctx(self, pol: dict, machines: list[dict]) -> dict:
        d = getattr(self.c, "directory", None)
        try:
            c = d.conf() if d is not None else None
        except Exception:  # noqa: BLE001 - a question about the directory never stops the firewall
            c = None
        if not c or not c.get("enabled"):
            return {"enabled": False}
        z = M.by_id(pol["zones"], c.get("zone"))
        if not z:
            return {"enabled": False}
        if c.get("demo") and not any(m["vid"] == D.DIR_VID for m in machines):          # the preview site has no real directory server: show one so that the set-up can be tried
            machines.append({"vid": D.DIR_VID, "name": "Directory server", "zone": z["id"], "ip": c.get("ip") or C.free_ip(z, set()) or "", "mac": C.mac_for(D.DIR_VID), "role": "", "owner": "", "pin": True, "fixed": True, "awake": True})
        return {"enabled": True, "vid": D.DIR_VID, "zone": z["id"], "zone_name": z["name"], "subnet": z["subnet"], "ip": c.get("ip") or next((m["ip"] for m in machines if m["vid"] == D.DIR_VID), ""),
                "domain": c.get("domain", ""), "netbios": c.get("netbios", ""), "host": c.get("host", "dc1"), "kind": c.get("kind", "other"), "demo": bool(c.get("demo"))}

    def wizard_context(self, pol=None) -> dict:
        """Everything a set-up is made from: the machines (with their zone, address, and whether they are awake now), zones, services, people, the directory and the VPN."""
        pol = pol or self.policy()
        self.sync_machines(pol)                                          # a machine made a moment ago is listed at once
        awake = set(self.c.running_ids())
        machines = [{**m, "awake": m["vid"] in awake} for m in self.machines(pol, heal=False)]
        directory = self._directory_ctx(pol, machines)
        people = self.ix.q("SELECT name, display, role FROM users WHERE state='active' AND disabled=0 ORDER BY name COLLATE NOCASE")
        v = pol["vpn"]
        return {"machines": machines,
                "zones": [{"id": z["id"], "name": z["name"], "subnet": z["subnet"], "intra": z["intra"]} for z in M.bridge_zones(pol)],
                "all_zones": [{"id": z, "name": M.zone_name(pol, z)} for z in (["wan", "lan"] + [z["id"] for z in M.bridge_zones(pol)] + M.vpn_zone_ids(pol)) if z != M.VPN_ZONE or v["enabled"]],
                "services": [{"id": s["id"], "name": s["name"], "system": s["system"]} for s in pol["services"]],
                "people": [{"name": p["name"], "display": p["display"] or p["name"]} for p in people],
                "vpn": {"enabled": v["enabled"], "endpoint": v["endpoint"], "port": v["port"], "devices": len(v["devices"]), "sites": len(v["sites"])},
                "directory": directory, "host_ip": O.host_lan_ip(getattr(self.c.cfg, "egress_if", "")), "live": self.live}

    # ---- preview and change --------------------------------------------------------------------------------------------------------------------------
    @staticmethod
    def _patch_moves(st: dict, b: W.Build):
        """For the checks, machines that the set-up moves are already in their new zone (and the directory server of the preview site, which is not a real machine, is there)."""
        have = {m["vid"] for m in st["machines"]}
        st["machines"] += [dict(m) for m in b.ctx["machines"] if m["vid"] not in have and m.get("fixed")]
        for m in st["machines"]:
            if m["vid"] in b.moved:
                m["zone"], m["ip"] = b.moved[m["vid"]]

    @staticmethod
    def _run_checks(st: dict, checks: list[dict]) -> list[dict]:
        out = []
        for c in checks:
            try:
                r = S.evaluate(st, c["src"], c["dst"], c["proto"], c["port"])
                ok = bool(r["allowed"]) == (c["expect"] == "allow")
                out.append({"text": c["text"], "ok": ok, "expect": c["expect"], "allowed": bool(r["allowed"]), "rule": (r.get("rule") or {}).get("name", "") or ("the default: nothing is allowed" if not r["allowed"] else "")})
            except (PolicyError, ValueError, KeyError) as e:
                out.append({"text": c["text"], "ok": False, "expect": c["expect"], "allowed": None, "rule": str(e)[:120]})
        return out

    def wizard_plan(self, scenario: str, answers: dict, sid: str | None = None) -> dict:
        """What the set-up would do, in words, and what it would be checked against. Nothing is changed. Raises PolicyError (with a sentence to act on) if the answers do not make a working set-up."""
        if scenario in ACTIONS:
            return self._action(scenario, answers, None)
        with self.mu:
            ctx = self.wizard_context()
            p = copy.deepcopy(self.policy())
            b = W.make(p, ctx, scenario, answers, sid)
            new = M.clean(p)
            self._check_roles(new)
            st = self.state(new)
            self._patch_moves(st, b)
            built = C.build(st)
            self._nft_check(built)
            checks = self._run_checks(st, b.checks)
        return {"ok": True, "scenario": scenario, "name": b.name, "will": b.says, "warnings": b.warns, "checks": checks, "moves": b.moves, "extras": [e["kind"] for e in b.extras],
                "counts": {k: len(v) for k, v in b.made.items() if v}, "changing": sid is not None}

    def wizard_apply(self, scenario: str, answers: dict, admin_pw, sid: str | None = None) -> dict:
        """The real change: one change of the firewall (so one line in the history, and either all of it works or none of it is done), then the machines are moved if they are asleep."""
        if scenario in ACTIONS:
            return self._action(scenario, answers, admin_pw)
        with self.mu:
            ctx = self.wizard_context()
            hold: dict = {}

            def fn(p):
                hold["b"] = W.make(p, ctx, scenario, answers, sid)
            name = str((answers or {}).get("name") or "")[:40]
            self.change(fn, admin_pw, "setup", vpn=scenario in VPN_SCENARIOS, scenario=scenario, setup=name)
            b: W.Build = hold["b"]
            moved, pending = [], []
            for mv in b.moves:
                if mv["awake"]:
                    pending.append({**mv, "why": "It is awake now. Freeze or shut it down, then move it."})
                    continue
                try:
                    self.move_machine(mv["vid"], mv["zone"], admin_pw)
                    moved.append(mv)
                except PolicyError as e:
                    pending.append({**mv, "why": str(e)})
            extras: dict = {}
            for ex in b.extras:
                if ex["kind"] == "vpn-device":
                    extras["vpn_device"] = self.vpn_add_device(ex["name"], ex["person"], admin_pw, ex["host"])
                elif ex["kind"] == "site-snippet":
                    extras["site"] = self.vpn_site_snippet(ex["sid"])
                elif ex["kind"] == "outside-guide":
                    extras["outside"] = self.outside_info()
            st = self.state()
            left = {m["vid"]: (m["zone"], m["ip"]) for m in pending}
            b.moved = {k: v for k, v in b.moved.items() if k in left}
            self._patch_moves(st, b)
            checks = self._run_checks(st, b.checks)
            setup = next((s for s in self.policy()["setups"] if s["id"] == b.setup["id"]), b.setup)
        return {"ok": True, "setup": {k: setup[k] for k in ("id", "scenario", "name", "enabled")}, "will": b.says, "warnings": b.warns, "checks": checks, "moved": moved, "pending": pending, "extras": extras}

    def _action(self, scenario: str, answers: dict, pw) -> dict:
        """Changing something that already exists. With no password it is only described (the preview); with one it is done."""
        a = W.clean_answers(answers)
        ctx = self.wizard_context()
        will, warns, extras = [], [], {}
        if scenario == "vpn-add-device":
            if not ctx["vpn"]["enabled"]:
                raise PolicyError("The VPN is switched off. Use “Change the VPN settings” to turn it on first.")
            name = W._text(a.get("device"), "The device's name", 40)
            will.append(f"Make a new VPN device called “{name}”. Its file and QR code are shown once when you finish.")
            if a.get("person"):
                will.append(f"It belongs to {a['person']}: if that person is switched off, so is the device.")
            if pw is not None:
                extras["vpn_device"] = self.vpn_add_device(name, str(a.get("person") or ""), pw, ctx["vpn"]["endpoint"])
        elif scenario == "vpn-settings":
            data = {"enabled": bool(a.get("enabled")), "endpoint": str(a.get("endpoint") or "").strip(), "port": W._num(a.get("port"), "The port"), "route": "full" if a.get("route") == "full" else "split"}
            if data["enabled"] and not data["endpoint"]:
                raise PolicyError("Type the public name or address that devices connect to.")
            will.append("Remote access will be " + ("on." if data["enabled"] else "off. Everyone connected is disconnected at once; devices are kept."))
            if data["enabled"]:
                will.append(f"Devices connect to {data['endpoint']} on port {data['port']} (UDP).")
                will.append("Everything a device does goes through Yado One." if data["route"] == "full" else "Only traffic for Yado One goes through the VPN.")
                if ctx["vpn"]["devices"] and (data["endpoint"] != ctx["vpn"]["endpoint"] or data["port"] != ctx["vpn"]["port"]):
                    warns.append("Devices that are already set up connect to the old address or port. They need a new file (replace them in the VPN tab).")
            if pw is not None:
                self.save_vpn(data, pw)
            else:
                M.clean({**copy.deepcopy(self.policy()), "vpn": {**self.policy()["vpn"], **data}})                           # say so now if it could not work
        else:                                                                                                              # move-machine
            m = next((m for m in ctx["machines"] if m["vid"] == str(a.get("machine") or "")), None)
            zid = str(a.get("zone") or "")
            z = next((z for z in ctx["zones"] if z["id"] == zid), None)
            if not m or m.get("fixed"):
                raise PolicyError("Pick a machine from the list.")
            if not z:
                raise PolicyError("Pick a zone from the list.")
            if m["zone"] == zid:
                raise PolicyError(f"“{m['name']}” is already in that zone.")
            if m["awake"]:
                raise PolicyError("Freeze or shut the machine down first: its network connection moves with it.")
            will.append(f"Move “{m['name']}” from {M.zone_name(self.policy(), m['zone'])} to {z['name']}. It gets a new address there the next time it starts.")
            warns.append("Rules that name this machine follow it. Rules that name its old zone no longer apply to it.")
            if pw is not None:
                self.move_machine(m["vid"], zid, pw)
        return {"ok": True, "scenario": scenario, "name": "", "will": will, "warnings": warns, "checks": [], "moves": [], "extras": extras if pw is not None else [], "counts": {}, "changing": False, "setup": None,
                "moved": [], "pending": []}

    # ---- "My set-ups" ---------------------------------------------------------------------------------------------------------------------------------
    def setups_list(self) -> list[dict]:
        pol = self.policy()
        rules = {r["id"]: r for r in pol["rules"]}
        nats = {n["id"]: n for n in pol["nat"]}
        out = []
        for s in pol["setups"]:
            sc = W.BY_ID.get(s["scenario"]) or {}
            lines = [M.sentence(pol, rules[i]) for i in s["made"]["rules"] if i in rules] + [n["name"] for n in (nats[i] for i in s["made"]["nat"] if i in nats)]
            zones = [{"id": z, "name": M.zone_name(pol, z), "machines": sum(1 for m in self.machines(pol, heal=False) if m["zone"] == z)} for z in s["made"]["zones"]]
            out.append({**s, "title": sc.get("title", s["scenario"]), "icon": sc.get("icon", "tools"), "lines": lines[:12], "more": max(0, len(lines) - 12), "zones": zones})
        return out

    def setup_toggle(self, sid: str, on: bool, admin_pw) -> dict:
        return self.change(lambda p: W.set_enabled(p, sid, on), admin_pw, "setup.on" if on else "setup.off", setup=sid)

    def setup_remove(self, sid: str, admin_pw) -> dict:
        return self.change(lambda p: W.remove(p, sid), admin_pw, "setup.remove", setup=sid)

    def setup_test(self, sid: str) -> list[dict]:
        pol = self.policy()
        s = next((s for s in pol["setups"] if s["id"] == sid), None)
        if not s:
            raise PolicyError("That set-up no longer exists.")
        return self._run_checks(self.state(), s["checks"])

    # ---- computers outside VMOS that reach Active Directory ------------------------------------------------------------------------------------------
    def outside_info(self) -> dict:
        pol = self.policy()
        ctx = self.wizard_context(pol)
        d = ctx["directory"]
        s = next((s for s in pol["setups"] if s["scenario"] == "ad-outside"), None)
        out = {"directory": bool(d.get("enabled")), "setup": None, "computers": [], "instructions": None, "host_ip": ctx["host_ip"], "domain": d.get("domain", ""), "dc_ip": d.get("ip", "")}
        if s:
            a = s["answers"]
            try:
                comps = O.parse_computers(a.get("computers"))
            except PolicyError:
                comps = []
            out["setup"] = {"id": s["id"], "name": s["name"], "enabled": s["enabled"], "lan": bool(a.get("lan", True)), "vpn": bool(a.get("vpn", False)), "mode": "any" if a.get("mode") == "any" else "listed", "health": bool(a.get("health", False))}
            out["computers"] = comps
        if d.get("enabled") and d.get("domain") and d.get("ip"):
            out["instructions"] = O.instructions({"domain": d["domain"], "netbios": d["netbios"], "fqdn": f"{d['host']}.{d['domain']}", "dc_ip": d["ip"], "subnet": d["subnet"],
                                                  "host_ip": ctx["host_ip"], "kind": d["kind"]})
        return out

    def outside_edit(self, op: str, data: dict, admin_pw) -> dict:
        """Add or remove a computer, or change who may reach the directory, by running the same guided set-up again with the changed answers."""
        pol = self.policy()
        s = next((s for s in pol["setups"] if s["scenario"] == "ad-outside"), None)
        if not s:
            raise PolicyError("Outside computers are not set up yet. Start with “Computers outside Yado One need to reach Active Directory”.")
        a = dict(s["answers"])
        comps = O.parse_computers(a.get("computers"))
        if op == "add":
            name, ip, os_ = str(data.get("name") or "").strip(), str(data.get("ip") or "").strip(), str(data.get("os") or "windows")
            comps = O.parse_computers([f"{c['name']}|{c['ip']}|{c['os']}" for c in comps] + [f"{name}|{ip}|{os_}"])
        elif op == "remove":
            ip = str(data.get("ip") or "")
            if not any(c["ip"] == ip for c in comps):
                raise PolicyError("That computer is not on the list.")
            comps = [c for c in comps if c["ip"] != ip]
            if not comps and a.get("mode", "listed") == "listed" and a.get("lan", True):
                raise PolicyError("That is the last computer on the list. Remove the whole set-up from “My set-ups” instead, or choose “any computer on my local network”.")
        elif op == "access":
            for k in ("lan", "vpn"):
                if k in data:
                    a[k] = bool(data[k])
            if data.get("mode") in ("listed", "any"):
                a["mode"] = data["mode"]
        else:
            raise PolicyError("That is not something this page can do.")
        a["computers"] = [f"{c['name']}|{c['ip']}|{c['os']}" for c in comps]
        return self.wizard_apply("ad-outside", a, admin_pw, s["id"])

