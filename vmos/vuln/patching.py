"""Patching: preview what would be done, do it on one machine or on all of them, restart if needed, and then read the machine again to prove it worked."""
from __future__ import annotations

import re
import secrets

from . import plan as P


class PatchMixin:
    # ------------------------------------------------------------------------------------------------ preview
    def plan_preview(self, vids=None, cves=None) -> dict:
        """What 'patch' would do, per machine, from what is known now. Changes nothing and needs no password."""
        from .service import HOST
        rules, awake = self._ignores(), self.c.runtime.active
        want = set(vids) if vids else None
        rows = []
        for t in self.targets():
            if want is not None and t["vid"] not in want:
                continue
            d = self._mdoc(t["vid"])
            rep = d.get("report")
            row = {"vid": t["vid"], "name": t["name"], "template": t["template"], "state": t["state"], "awake": t["vid"] == awake, "private": t["private"], "skip": "", "plan": None}
            if t["private"]:
                row["skip"] = "Belongs to one person; it cannot be patched from here."
            elif not rep:
                row["skip"] = "Not read yet. Check it first."
            else:
                pl = P.build(rep, d.get("findings", []), cves, skip=lambda f, v=t["vid"]: bool(self._ignored(rules, f["cve"], v)))
                row["plan"] = {"debs": pl["debs"], "kbs": pl["kbs"], "items": len(pl["items"]), "cves": sorted({r["cve"] for r in pl["items"]}), "manual": pl["manual"][:30], "nofix": pl["nofix"][:30],
                               "restart_advised": pl["restart_advised"], "family": pl["family"], "empty": pl["empty"], "manual_n": len(pl["manual"]), "nofix_n": len(pl["nofix"])}
                if pl["empty"]:
                    row["skip"] = "Nothing here can be installed automatically." if (pl["manual"] or pl["nofix"]) else "Nothing to patch."
            rows.append(row)
        work = [r for r in rows if r["plan"] and not r["plan"]["empty"]]
        return {"machines": rows, "work": len(work), "packages": sum(len(r["plan"]["debs"]) + len(r["plan"]["kbs"]) for r in work), "wakes": sum(1 for r in work if not r["awake"]),
                "awake": next((r["name"] for r in rows if r["awake"]), ""), "host": self.host_commands() if self._mdoc(HOST).get("report") else None}

    def host_commands(self) -> dict:
        """This server is not patched by VMOS (it would be changing the system underneath the control program). The commands are given instead."""
        from .service import HOST
        d = self._mdoc(HOST)
        rules = self._ignores()
        pk = sorted({p for f in d.get("findings", []) if f["how"] == "apt" and not self._ignored(rules, f["cve"], HOST) for p in f["pkgs"]})
        none = sum(1 for f in d.get("findings", []) if f["how"] != "apt" and not self._ignored(rules, f["cve"], HOST))
        cmds = []
        if pk:
            cmds = ["sudo apt-get update", "sudo apt-get install --only-upgrade " + " ".join(pk[:80])]
            if any(re.match(r"^linux-", f["item"]["n"]) for f in d.get("findings", [])):
                cmds.append("sudo reboot        # only if a new kernel was installed; save work in your machines first")
        return {"commands": cmds, "packages": len(pk), "other": none}

    # ------------------------------------------------------------------------------------------------ patching
    def patch(self, admin_pw, vids=None, cves=None, restart=None, restore_point=None):
        """Patch the listed machines (None = every machine that has something to install). One job, one machine at a time."""
        from .service import VulnError
        prev = self.plan_preview(vids, cves)
        work = [r for r in prev["machines"] if r["plan"] and not r["plan"]["empty"]]
        if not work:
            raise VulnError("There is nothing to patch automatically." + (" Some fixes need a manual update; they are listed under each machine." if any(r["plan"] and (r["plan"]["manual_n"]) for r in prev["machines"]) else ""))
        cur = next((t for t in self.targets() if t["vid"] == self.c.runtime.active), None)
        if cur and cur["private"] and any(not r["awake"] for r in work):
            raise VulnError(f"“{cur['name']}” belongs to a person who is using it now. Patching other machines would freeze their session. Try again when they have signed out.")
        s = self.settings()
        opts = {"restart": s["restart_after"] if restart is None else bool(restart), "restore_point": s["restore_point"] if restore_point is None else bool(restore_point)}
        self.c.admin(admin_pw, "vuln.patch", vms=[r["vid"] for r in work][:20], cves=len(cves) if cves else "all")
        names = ", ".join(r["name"] for r in work[:3]) + (f" and {len(work) - 3} more" if len(work) > 3 else "")
        title = f"Patching {names}" if len(work) <= 3 else f"Patching {len(work)} machines"
        order = [r["vid"] for r in sorted(work, key=lambda r: not r["awake"])]
        return self._start("patch", title, lambda job: self._patch_job(job, order, cves, opts), {"vids": order, "opts": opts})

    def _patch_job(self, job, order, cves, opts) -> dict:
        tg = {t["vid"]: t for t in self.targets()}
        origin = self.c.runtime.active
        results = []
        self._hold_job("installing updates")
        try:
            for i, vid in enumerate(order):
                self._check_cancel()
                t = tg.get(vid)
                if not t:
                    continue
                job["pct"] = max(job["pct"], int(100 * i / len(order)))
                results.append(self._patch_machine(t, cves, opts, job))
        finally:
            self._release()
            if origin and self.c.runtime.active != origin:
                try:
                    self.c.open_vm(origin, _hold_ok=True)
                    job["log"].append("The machine that was open before has been resumed.")
                except Exception as e:
                    job["log"].append(f"Could not resume the machine that was open before: {str(e)[:120]}")
        fixed = sum(r["tally"].get("fixed", 0) for r in results)
        wait = sum(r["tally"].get("restart", 0) for r in results)
        open_ = sum(r["tally"].get("still", 0) + r["tally"].get("partial", 0) for r in results)
        bad = [r for r in results if not r["ok"]]
        title = f"Patched {len(results)} machine{'s' if len(results) != 1 else ''}: {fixed} fixed" + (f", {wait} waiting for a restart" if wait else "") + (f", {open_} still open" if open_ else "") + (f", {len(bad)} had problems" if bad else "")
        body = "\n".join(f"{r['name']}: " + (r["error"] if r["error"] else f"{r['tally'].get('fixed', 0)} fixed" + (f", {r['tally'].get('restart', 0)} need a restart" if r["tally"].get("restart") else "") + (f", {r['tally'].get('still', 0) + r['tally'].get('partial', 0)} still open" if r["tally"].get("still", 0) + r["tally"].get("partial", 0) else "") + (" (restarted)" if r["restarted"] else "")) for r in results)
        note = {"id": secrets.token_hex(4), "at": self.now(), "kind": "patched", "title": title, "body": body, "sev": "high" if (bad or open_) else "info", "cves": [], "machines": [r["name"] for r in results], "read": False}
        if bad or open_:
            note["sent"] = self.notifier.deliver(self.settings(), note)                 # good news stays in the app; trouble is sent out
        self._put("notes", ([note] + self._get("notes", []))[:100])
        self._audit("vuln.patch.done", machines=len(results), fixed=fixed, restart=wait, still=open_, problems=len(bad))
        self.db.set_meta("last_patch", self.now())
        return {"machines": results, "fixed": fixed, "restart": wait, "still": open_, "problems": len(bad)}

    def _patch_machine(self, t, cves, opts, job) -> dict:
        from .service import Cancelled, VulnError
        vid, name, prior = t["vid"], t["name"], t["state"]
        was_awake = self.c.runtime.active == vid
        rec = {"id": secrets.token_hex(4), "at": self.now(), "vid": vid, "name": name, "ok": False, "error": "", "steps": [], "results": [], "tally": {}, "restore_point": None, "restarted": False,
               "installed": [], "manual": [], "nofix": [], "note": "", "restart_needed": False}
        step = self._step(job, f"Patching “{name}”")
        try:
            if t["private"]:
                raise VulnError("Belongs to one person; it cannot be patched from here.")
            link = self._helper(t, 25, job, step) if was_awake else self._wake(t, job, step)
            self._say(job, step, "Reading what is installed right now…", 5)
            rep0 = self._scan_via(t, link, job, step)
            self.rematch()
            rules = self._ignores()
            before = self._mdoc(vid).get("findings", [])
            plan = P.build(rep0, before, cves, skip=lambda f: bool(self._ignored(rules, f["cve"], vid)))
            rec["manual"], rec["nofix"] = plan["manual"][:50], plan["nofix"][:50]
            if plan["empty"]:
                rec.update(ok=True, note="Nothing was left to install automatically.")
                self._end(step, True, rec["note"])
                return rec
            if opts["restore_point"]:
                self._say(job, step, "Making a restore point…")
                try:
                    rec["restore_point"] = self.c.snapshot(vid, "pre-patch")["id"]
                except Exception as e:
                    raise VulnError(f"A restore point could not be made ({str(e)[:140]}). Nothing was changed in “{name}”. Free a snapshot, or switch off “make a restore point first”, and try again.")
            self._say(job, step, f"Installing {len(plan['debs']) + len(plan['kbs'])} update{'s' if len(plan['debs']) + len(plan['kbs']) != 1 else ''}…", 15)
            res = link.request("patch", {"plan": {"debs": plan["debs"], "kbs": plan["kbs"], "restart": False, "refresh": True}}, timeout=self.wait["patch"], idle=300, on_progress=lambda s, p: self._say(job, step, s, p))
            rec["steps"], rec["installed"] = res.get("steps", [])[:6], res.get("installed", [])[:100]
            patch_ok, patch_err = bool(res.get("ok")), str(res.get("error") or "")[:300]
            self._say(job, step, "Checking that it worked…", 60)
            rep1 = self._scan_via(t, link, job, step)
            self.rematch()
            rows = P.verify(before, self._mdoc(vid).get("findings", []), rep1, plan, patch_ok, patch_err)
            if opts["restart"] and (rep1["reboot_required"] or any(r["status"] == "restart" for r in rows)):
                self._say(job, step, f"Restarting “{name}”…", 70)
                link = self._restart(t, link, job, step)
                rep1 = self._scan_via(t, link, job, step)
                self.rematch()
                rows = P.verify(before, self._mdoc(vid).get("findings", []), rep1, plan, patch_ok, patch_err)
                rec["restarted"] = True
            rec["results"], rec["tally"] = rows, P.tally(rows)
            rec["restart_needed"] = bool(rep1["reboot_required"]) or rec["tally"].get("restart", 0) > 0
            bad = rec["tally"].get("still", 0) + rec["tally"].get("partial", 0)
            rec["ok"] = patch_ok and not bad
            rec["error"] = "" if rec["ok"] else (patch_err or f"{bad} weakness{'es are' if bad != 1 else ' is'} still there after patching.")
            self._end(step, rec["ok"], f"{rec['tally'].get('fixed', 0)} fixed" + (f", {rec['tally'].get('restart', 0)} waiting for a restart" if rec["tally"].get("restart") else "") + (f", {bad} still open" if bad else ""))
        except Cancelled:
            self._end(step, False, "Cancelled")
            rec["error"] = "Cancelled."
            raise
        except Exception as e:
            why = str(e) if isinstance(e, VulnError) or type(e).__name__ in ("AgentError", "VMOSError", "VMLocked") else f"{type(e).__name__}: {str(e)[:160]}"
            rec["error"] = why
            self._fail(t, why)
            self._end(step, False, why)
        finally:
            if not was_awake:
                self._settle(t, prior, job)
            self._release()
            self._put("history", ([rec] + self._get("history", []))[:80])
            self._audit("vuln.patch", vm=vid, ok=rec["ok"], fixed=rec["tally"].get("fixed", 0), restart=rec["tally"].get("restart", 0), restore_point=rec["restore_point"] or "", error=rec["error"][:120])
        return rec

    def _restart(self, t, link, job, step):
        """Restart the machine through its helper and wait until the helper comes back (and stays back). Returns the link to use afterwards."""
        from .service import VulnError
        old = link.session
        link.request("restart", timeout=60)
        end = self.now() + self.wait["back"]
        seen = None
        while True:
            self._check_cancel()
            a = self.c.agent
            if self.c.runtime.active != t["vid"]:
                raise VulnError(f"“{t['name']}” was switched off while it restarted.")
            if a and a.connected and a.session != old:
                if seen is None or a.session != seen[0]:
                    seen = (a.session, self.now())                                 # said hello; wait a little in case it restarts again (Windows often does)
                elif self.now() - seen[1] >= self.wait["stable"]:
                    return a
            if self.now() >= end:
                raise VulnError(f"“{t['name']}” did not come back within {self.wait['back'] // 60} minutes of restarting. Look at its screen.")
            self._say(job, step, f"Waiting for “{t['name']}” to start again…")
            self.sleep(1)

    def restart_machine(self, admin_pw, vid):
        from .service import VulnError
        t = next((x for x in self.targets() if x["vid"] == vid), None)
        if not t:
            raise KeyError(vid)
        if t["private"]:
            raise VulnError("Belongs to one person; it cannot be restarted from here.")
        self.c.admin(admin_pw, "vuln.restart", vm=vid)

        def work(job):
            self._hold_job(f"restarting “{t['name']}”")
            step = self._step(job, f"Restarting “{t['name']}”")
            prior, was = t["state"], self.c.runtime.active == vid
            try:
                link = self._helper(t, 25, job, step) if was else self._wake(t, job, step)
                link = self._restart(t, link, job, step)
                self._scan_via(t, link, job, step)
                self.rematch()
                self._end(step, True, "Restarted and read again.")
            except Exception as e:
                self._end(step, False, str(e)[:200])
                raise
            finally:
                if not was:
                    self._settle(t, prior, job)
                self._release()
            return {"ok": True}
        return self._start("restart", f"Restarting {t['name']}", work, {"vids": [vid]})
