"""Directory Services Policy, the part of the Directory manager that talks to the directory server: list, make, change, switch off, order and delete policies, keep a library of
saved custom policies, and work out what a single computer ends up with. The catalog and the file formats are in dirpolicy.py."""
from __future__ import annotations

import base64
import time
from pathlib import Path

from . import dirmodel as D
from . import dirpolicy as P
from . import dirtemplates as TPL
from .dirmodel import DirError

LIB_MAX = 100


class PolicyMixin:
    # ---- the server's answers -------------------------------------------------------------------------------------------------------
    def _pol_dc(self) -> P.DemoDC:
        dc = getattr(self, "_pdc", None)
        if dc is None:
            names = [c["name"] for c in self.joined()]
            dc = self._pdc = P.DemoDC(self.conf()["domain"] or "corp.local", names)
            self._seed_demo_policies(dc)
        return dc

    def _seed_demo_policies(self, dc):
        """A preview starts with a few policies, made by the same code that makes real ones, so the page has something to show and to change."""
        names = {c["name"].upper(): c["name"] for c in self.joined()}
        for spec in ({"name": "Recommended baseline for every computer", "template": "dom_baseline", "target": {"mode": "domain", "computers": []}},
                     {"name": "Design PC: no USB drives", "template": "mach_no_usb", "target": {"mode": "machines", "computers": [names[n] for n in ("DESIGN-PC",) if n in names]}},
                     {"name": "Linux login warning", "template": "mach_linux_banner", "target": {"mode": "machines", "computers": [names[n] for n in ("LAB-LINUX",) if n in names]}}):
            if spec["target"]["mode"] == "machines" and not spec["target"]["computers"]:
                continue
            t = P.T_BY_ID[spec["template"]]
            try:
                self._write_policy({**spec, "settings": dict(t["settings"]), "raw": [], "description": t["blurb"]}, None)
            except DirError:
                pass

    def _agent_old(self, minv: int) -> bool:
        """True when the directory server is running an older system disc than `minv` (so the page can ask for a newer one)."""
        if self._demo():
            return False
        hl = self.guest.get("hello") or {}
        v = hl.get("agent")
        return hl.get("phase") == "running" and isinstance(v, int) and not isinstance(v, bool) and v < minv

    def _policy_old(self) -> bool:
        return self._agent_old(D.AGENT_POLICY)

    def _gpo(self, cmd: str, args=None, timeout=120):
        if self._demo():
            return self._pol_dc().handle(cmd, args or {})
        self._live()
        try:
            return self.call(cmd, args or {}, timeout=timeout)
        except DirError as e:
            if "Unknown request" in str(e):
                raise DirError("The directory server needs a newer system disc before it can manage policies. On the Directory page, press “Build a newer system disc”, then “Switch to the newer system”.") from None
            raise

    def _pol_ctx(self) -> dict:
        return {"realm": (self.conf()["domain"] or "").lower()}

    def _pol_computers(self) -> list[dict]:
        if self._demo():
            comps = self.joined()
        else:
            try:
                comps = self.computers()
            except DirError:
                comps = self.joined()
            comps = [c for c in comps if not c.get("controller")]
        out = []
        for c in comps:
            kind = P.computer_kind(c.get("os", ""))
            out.append({"name": c["name"], "os": c.get("os", ""), "kind": kind, "kind_label": P.KIND_LABEL[kind], "last": c.get("last", ""), "disabled": bool(c.get("disabled"))})
        return sorted(out, key=lambda c: c["name"].lower())

    # ---- the Windows policy templates (ADMX), imported once from the administrator's own PolicyDefinitions folder -----------------------------------------
    @property
    def tpl(self) -> TPL.Templates:
        t = self.__dict__.get("_tpl")
        if t is None:
            t = self.__dict__["_tpl"] = TPL.Templates(Path(self.cfg.vault_dir) / "policy-templates")
        return t

    @staticmethod
    def _tpl_call(fn, *a, **kw):
        try:
            return fn(*a, **kw)
        except TPL.TemplateError as e:
            raise DirError(str(e)) from None

    def policy_templates_status(self) -> dict:
        return self.tpl.status()

    def policy_templates_import(self, admin_pw: str, data: bytes, name: str, merge: bool) -> dict:
        self.c.admin(admin_pw, "directory.policy-templates", name=name[:80], merge=bool(merge))
        st = self._tpl_call(self.tpl.import_zip, data, name, merge)
        self.audit("policy-templates-import", name=name[:80], policies=st["count"], merge=bool(merge))
        return st

    def policy_templates_forget(self, admin_pw: str) -> dict:
        self.c.admin(admin_pw, "directory.policy-templates-forget")
        st = self.tpl.forget()
        self.audit("policy-templates-forget")
        return st

    def policy_templates_tree(self, scope: str) -> dict:
        return self._tpl_call(self.tpl.tree, scope)

    def policy_templates_search(self, q: str, scope: str, cat: str, offset: int, limit: int) -> dict:
        return self._tpl_call(self.tpl.search, q, scope, cat, offset, limit)

    def policy_templates_detail(self, pid: str) -> dict:
        return self._tpl_call(self.tpl.detail, pid)

    # ---- reading policies -----------------------------------------------------------------------------------------------------------
    def policy_catalog(self) -> dict:
        return P.public_catalog()

    def _decoded(self, s: dict) -> dict:
        cache = self.__dict__.setdefault("_pcache", {})
        key = (s["guid"], s["version"], s["changed"], s["name"])
        hit = cache.get(s["guid"])
        if hit and hit[0] == key:
            return hit[1]
        r = self._gpo("gpo.read", {"guid": s["guid"]})
        files = {k: (base64.b64decode(v) if v else None) for k, v in (r.get("files") or {}).items()}
        meta = P.meta_decode(files.get("meta"))
        try:
            have = P._maps(files)[0]
            adm = [dict(a, id=pid) for pid, a in (meta.get("admx") or {}).items() if isinstance(a, dict) and any((k[0], k[1].lower(), k[2].lower()) in have for k in a.get("keys") or [])]
            skip = {(k[0], k[1].lower(), k[2].lower()) for a in adm for k in a.get("keys") or []}
            dec = P.decode_files(files, self._pol_ctx(), skip)
            dec["admx"] = adm
            dec["unreadable"] = False
        except ValueError:
            dec = {"settings": {}, "raw": [], "admx": [], "unreadable": True}
        dec["meta"] = meta
        dec["has_files"] = any(files.get(k) for k in ("machine_pol", "user_pol", "audit"))
        cache[s["guid"]] = (key, dec)
        return dec

    def _view(self, s: dict, comps: dict) -> dict:
        dec = {"settings": {}, "raw": [], "admx": [], "meta": {}, "unreadable": False, "has_files": False} if s["builtin"] else self._decoded(s)
        meta = dec["meta"]
        link = next((x for x in s["links"] if x["domain"]), None)
        ap = s["applies"]
        names = [comps.get(n.upper(), n) for n in ap["names"]]
        t = P.T_BY_ID.get(meta.get("template", ""))
        return {"guid": s["guid"], "name": s["name"], "builtin": s["builtin"], "version": s["version"], "changed": s["changed"], "created": s["created"], "linked": bool(link),
                "enabled": bool(link) and not link["off"], "place": link["place"] if link else 0, "applies": {"all": ap["all"], "names": names},
                "mode": "domain" if ap["all"] else "machines", "managed": bool(meta), "kind": meta.get("kind", ""), "template": meta.get("template", ""), "template_title": t["title"] if t else "",
                "description": meta.get("description", ""), "values": dec["settings"], "settings": P.describe(dec["settings"]), "unreadable": dec["unreadable"],
                "raw": [dict(e, friendly=self.tpl.friendly(e["scope"], e["key"], e["name"])) for e in dec["raw"]],
                "admx": [{"id": a["id"], "title": a.get("title", a["id"]), "path": a.get("path", ""), "scope": a.get("scope", "machine"), "state": a.get("state", ""), "label": a.get("label", ""),
                          "values": a.get("values") or {}} for a in dec["admx"]],
                "empty": not dec["settings"] and not dec["raw"] and not dec["admx"] and not dec["unreadable"], "account": meta.get("account")}

    def policy_overview(self) -> dict:
        c = self.conf()
        comps = self._pol_computers()
        base = {"demo": self._demo(), "account": c["policy"], "library": self.policy_library(), "computers": comps, "policies": [], "order": [], "domain": c["domain"],
                "needs_update": False, "offline": "", "templates": self.policy_templates_status()}
        if self._policy_old():
            return {**base, "needs_update": True}
        try:
            r = self._gpo("gpo.list")
        except DirError as e:
            return {**base, "offline": str(e)}
        names = {x["name"].upper(): x["name"] for x in comps}
        views = [self._view(s, names) for s in r["policies"]]
        by = {v["guid"]: v for v in views}
        order = [g for g in r.get("domain_order", []) if g in by]                    # weakest first, as applied
        return {**base, "policies": views, "order": order, "strongest_first": list(reversed(order))}

    def policy_effective(self, name: str) -> dict:
        ov = self.policy_overview()
        comp = next((x for x in ov["computers"] if x["name"].lower() == str(name).lower()), None)
        if not comp:
            raise DirError("That computer is not in the domain.")
        if ov["needs_update"] or ov["offline"]:
            raise DirError(ov["offline"] or "The directory server needs a newer system disc before it can manage policies.")
        out = P.effective(comp, ov["policies"], ov["order"], ov["account"])
        out["account_note"] = "Password rules and account lockout are set for the whole domain, not per computer."
        return out

    # ---- the library of saved policies ---------------------------------------------------------------------------------------------
    def policy_library(self) -> list[dict]:
        return [dict(x) for x in (self._doc_get("policy_library", []) or []) if isinstance(x, dict)]

    def policy_library_save(self, name: str, description: str, settings: dict, raw, lib_id: str = "", admx=None) -> list[dict]:
        name = str(name or "").strip()
        if not name or len(name) > 64:
            raise DirError("Give the policy a name of 1 to 64 characters.")
        rawc, problems = P.clean_raw(raw)
        adm = {}
        if admx:
            probe = P.compile_policy({}, None, self._pol_ctx(), "domain", admx, self.tpl)
            problems += probe["problems"]
            adm = {pid: {"state": a["state"], "values": a["values"]} for pid, a in probe["admx"].items()}
        for sid, v in (settings or {}).items():
            st = P.BY_ID.get(sid)
            why = f"“{sid}” is not a setting this version knows." if not st else P.check_value(st, v)
            if why:
                problems.append(f"{st['title']}: {why}" if st else why)
        if problems:
            raise DirError(" ".join(problems[:3]))
        if not settings and not rawc and not adm:
            raise DirError("Pick at least one setting before saving.")
        lib = self.policy_library()
        item = {"id": lib_id or P.new_library_id(), "name": name, "description": str(description or "")[:400], "settings": dict(settings), "raw": rawc, "admx": adm, "saved": int(time.time())}
        hit = next((i for i, x in enumerate(lib) if x["id"] == item["id"]), None)
        if hit is None:
            if any(x["name"].lower() == name.lower() for x in lib):
                raise DirError("A saved policy with that name exists already. Pick another name, or open it and save over it.")
            if len(lib) >= LIB_MAX:
                raise DirError("The library is full. Delete a saved policy first.")
            lib.append(item)
        else:
            if any(x["name"].lower() == name.lower() and x["id"] != item["id"] for x in lib):
                raise DirError("A saved policy with that name exists already.")
            lib[hit] = item
        self._doc_set("policy_library", lib)
        return lib

    def policy_library_delete(self, lib_id: str) -> list[dict]:
        lib = [x for x in self.policy_library() if x["id"] != lib_id]
        self._doc_set("policy_library", lib)
        return lib

    # ---- making and changing policies -----------------------------------------------------------------------------------------------
    def _prepare(self, spec: dict) -> dict:
        """Check a request and build everything that will be written. Problems come back in words; nothing is written."""
        problems: list[str] = []
        name = str(spec.get("name") or "").strip()
        settings = spec.get("settings") or {}
        if not isinstance(settings, dict):
            raise DirError("The settings are not valid.")
        tgt = spec.get("target") or {}
        mode = tgt.get("mode", "domain")
        if mode not in ("domain", "machines"):
            raise DirError("Choose the whole domain or single computers.")
        chosen = [str(x) for x in (tgt.get("computers") or [])][:200]
        comps = {c["name"].upper(): c for c in self._pol_computers()}
        picked = []
        if mode == "machines":
            if not chosen:
                problems.append("Choose at least one computer.")
            for n in chosen:
                c = comps.get(n.upper())
                if not c:
                    problems.append(f"{n} is not a computer of this domain.")
                else:
                    picked.append(c)
        acct = spec.get("account")
        if acct:
            if mode != "domain":
                problems.append("Password rules apply to every account, so they cannot be limited to chosen computers.")
            else:
                try:
                    acct = D.clean_policy(acct)
                except DirError as e:
                    problems.append(str(e))
        admx = spec.get("admx") or {}
        comp = P.compile_policy(settings, spec.get("raw"), self._pol_ctx(), "machines" if mode == "machines" else "domain", admx, self.tpl)
        problems += comp["problems"]
        rawc = P.clean_raw(spec.get("raw"))[0]
        if not settings and not rawc and not admx and not acct:
            problems.append("Pick at least one setting.")
        tid = str(spec.get("template") or "")
        tmpl = P.T_BY_ID.get(tid)
        for c in picked:
            why = (P.template_fits(tmpl["os"], c["kind"]) if tmpl and not spec.get("custom") else "") or P.settings_fit(settings, rawc, c["kind"], admx)
            if why:
                problems.append(f"{c['name']}: {why}")
        if settings or rawc or admx:
            if not name:
                problems.append("Give the policy a name.")
            elif len(name) > 64:
                problems.append("The name can have at most 64 characters.")
        return {"name": name, "settings": dict(settings), "raw": rawc, "admx": comp["admx"], "mode": mode, "computers": [c["name"] for c in picked], "account": acct or None, "compiled": comp,
                "problems": problems, "template": tid if tmpl else "", "description": str(spec.get("description") or "")[:400], "files": bool(settings or rawc or admx)}

    def policy_plan(self, spec: dict) -> dict:
        """The review step: what would be written, what could go wrong, what each chosen computer would get. Writes nothing."""
        p = self._prepare(spec)
        comp = p["compiled"]
        restart = [d["title"] for d in P.describe(p["settings"]) if d["restart"]]
        notes = []
        if comp["tattoo"]:
            notes.append("Some settings stay on a computer after this policy is removed (they are not “policy” settings in Windows). To undo them, set the opposite choice instead of deleting the policy.")
        if any(P.BY_ID[s]["os"] == "linux" for s in p["settings"] if s in P.BY_ID):
            notes.append("Linux settings are read by Samba's policy client (samba-gpupdate). A Linux computer joined only with the SSSD steps does not read them, and Yado One cannot check that from here.")
        if any(P.BY_ID[s]["scope"] == "user" for s in p["settings"] if s in P.BY_ID) or any(a["scope"] == "user" for a in p["admx"].values()):
            notes.append("Settings for people apply to everyone who signs in to a computer of the domain.")
        if p["admx"]:
            notes.append("Settings from the Windows policy templates are written the way the Group Policy editor writes them. Yado One has checked the files against Samba's own reader, but not on a real Windows computer.")
        return {"ok": not p["problems"], "problems": p["problems"], "changes": P.describe(p["settings"]) + P.describe_admx(p["admx"]), "raw": p["raw"], "restart": restart, "notes": notes, "tattoo": comp["tattoo"],
                "account": p["account"], "mode": p["mode"], "computers": p["computers"], "name": p["name"]}

    def _write_policy(self, spec: dict, guid: str | None) -> dict:
        p = self._prepare(spec)
        if p["problems"]:
            raise DirError(" ".join(p["problems"][:3]))
        out = {"guid": guid or "", "name": p["name"]}
        if not p["files"]:
            return out
        comp = p["compiled"]
        existing = None
        if guid:
            ov = self._gpo("gpo.list")
            existing = next((x for x in ov["policies"] if x["guid"] == guid), None)
            if not existing:
                raise DirError("That policy does not exist any more. Refresh the page.")
            old_meta = self._decoded(existing)["meta"]
            if not old_meta:
                raise DirError("This policy was not made in Yado One, so it cannot be edited here. You can switch it off or delete it.")
        else:
            old_meta = {}
        meta = {"title": p["name"], "description": p["description"], "template": p["template"], "kind": "template" if p["template"] and not spec.get("custom") else "custom", "settings": p["settings"],
                "raw": p["raw"], "admx": p["admx"], "target": {"mode": p["mode"], "computers": p["computers"]}, "account": p["account"], "created": old_meta.get("created", int(time.time())), "updated": int(time.time())}
        files = {k: (base64.b64encode(v).decode() if v else None) for k, v in comp["files"].items()}
        files["inf"] = None
        meta_raw = P.meta_encode(meta)
        if len(meta_raw) > P.MAX_FILE:
            raise DirError("This policy holds too many settings to store. Split it into two policies.")
        files["meta"] = base64.b64encode(meta_raw).decode()
        args = {"files": files, "machine_ext": comp["machine_ext"], "user_ext": comp["user_ext"], "filter": "all" if p["mode"] == "domain" else p["computers"]}
        if guid:
            args.update(guid=guid, name=p["name"])
        else:
            args.update(name=p["name"], link=True, off=False)
        r = self._gpo("gpo.write", args, timeout=300)
        out["guid"] = r["guid"]
        return out

    def policy_apply(self, admin_pw: str, spec: dict) -> dict:
        """Make a policy (or change one: `guid` in the request), and for the password rules of the domain change those too."""
        guid = str(spec.get("guid") or "") or None
        p = self._prepare(spec)
        if p["problems"]:
            raise DirError(" ".join(p["problems"][:3]))
        self.c.admin(admin_pw, "directory.policy-apply", name=p["name"] or "password rules", where=p["mode"])
        done = {"guid": "", "name": p["name"]}
        if p["files"]:                                                      # the policy first: it is the part that can fail, and nothing else has changed yet
            done.update(self._write_policy(spec, guid))
        if p["account"]:
            if self._demo():
                self.update_conf(policy=p["account"])
            else:
                self.set_policy(admin_pw, p["account"])
            done["account"] = True
        self.audit("policy-apply", name=p["name"], computers=len(p["computers"]) or "all", template=p["template"], account=bool(p["account"]), edited=bool(guid))
        self.last["status"] = 0.0
        return {**done, "overview": self.policy_overview()}

    # ---- deploying the check-in program to domain computers by Group Policy (no manual GPMC) --------------------------------------
    def deploy_health_agent(self, admin_pw: str, script: str) -> dict:
        """Create or update the "Yado One health check" GPO that installs the check-in program on every domain computer at
        start-up, written straight into SYSVOL: a PowerShell start-up script, a psscripts.ini that names it, and the Scripts
        client-side extension so Windows runs it. Linked to the whole domain (no security filter), so it reaches every computer.
        `script` is the finished PowerShell text (built by vmos.agent.gpo_deploy_script with the server address, pin and domain
        secret). The guest agent writes the files; it must be new enough to accept Machine\\Scripts files (AGENT_SCRIPTS)."""
        self.c.admin(admin_pw, "directory.deploy-health")
        if not self._demo() and self._agent_old(D.AGENT_SCRIPTS):
            raise DirError("The directory server needs a newer system disc before it can write a start-up GPO. On the Directory page, press \u201cBuild a newer system disc\u201d, then \u201cSwitch to the newer system\u201d.")
        name = P.DEPLOY_GPO_NAME
        ov = self._gpo("gpo.list")
        existing = next((x for x in ov["policies"] if (x.get("name") or "").strip().lower() == name.lower() and not x.get("builtin")), None)
        if existing and not self._decoded(existing)["meta"]:
            raise DirError("A policy called \u201cYado One health check\u201d already exists but was not made in Yado One. Rename or remove it first.")
        meta = {"title": name, "description": "Installs the Yado One check-in program on domain computers at start-up.", "template": "", "kind": "deploy",
                "settings": {}, "raw": [], "admx": None, "target": {"mode": "domain", "computers": []}, "account": None,
                "created": (self._decoded(existing)["meta"].get("created") if existing else int(time.time())) or int(time.time()), "updated": int(time.time()), "deploy": True}
        meta_raw = P.meta_encode(meta)
        files = {"ps_startup": base64.b64encode(script.encode("utf-8")).decode(),
                 "psscripts_ini": base64.b64encode(P.psscripts_ini()).decode(),
                 "meta": base64.b64encode(meta_raw).decode()}
        args = {"files": files, "machine_ext": P.SCRIPTS_CSE, "filter": "all"}
        if existing:
            args.update(guid=existing["guid"], name=name)
        else:
            args.update(name=name, link=True, off=False)
        r = self._gpo("gpo.write", args, timeout=300)
        self.audit("deploy-health", guid=r["guid"], created=bool(r.get("created")))
        self.last["status"] = 0.0
        return {"guid": r["guid"], "name": name, "created": bool(r.get("created")), "linked_all": True, "overview": self.policy_overview()}

    def _policy_known(self, guid: str) -> dict:
        r = self._gpo("gpo.list")
        s = next((x for x in r["policies"] if x["guid"] == guid), None)
        if not s:
            raise DirError("That policy does not exist any more. Refresh the page.")
        if s["builtin"]:
            raise DirError("The built-in policies are not changed from here.")
        return s

    def policy_state(self, admin_pw: str, guid: str, enabled: bool) -> dict:
        s = self._policy_known(guid)
        self.c.admin(admin_pw, "directory.policy-state", name=s["name"], enabled=bool(enabled))
        self._gpo("gpo.write", {"guid": guid, "link": True, "off": not enabled})
        self.audit("policy-state", name=s["name"], enabled=bool(enabled))
        return self.policy_overview()

    def policy_delete(self, admin_pw: str, guid: str) -> dict:
        s = self._policy_known(guid)
        self.c.admin(admin_pw, "directory.policy-delete", name=s["name"])
        self._gpo("gpo.delete", {"guid": guid})
        self.__dict__.setdefault("_pcache", {}).pop(guid, None)
        self.audit("policy-delete", name=s["name"])
        return self.policy_overview()

    def policy_order(self, admin_pw: str, strongest_first: list[str]) -> dict:
        r = self._gpo("gpo.list")
        known = {x["guid"] for x in r["policies"] if not x["builtin"]}
        builtin = {x["guid"] for x in r["policies"] if x["builtin"]}
        guids = [g for g in (str(x).upper() for x in strongest_first[:500]) if g not in builtin]          # the built-in policies keep their place
        if any(g not in known for g in guids):
            raise DirError("The list of policies changed. Refresh the page.")
        self.c.admin(admin_pw, "directory.policy-order", count=len(guids))
        self._gpo("gpo.link", {"order": list(reversed(guids))})
        self.audit("policy-order", count=len(guids))
        return self.policy_overview()
