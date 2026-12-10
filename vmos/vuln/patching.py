"""Patching: preview what would be done, do it on one machine or on all of them, restart if needed, and then read the machine again to prove it worked."""
from __future__ import annotations

import re
import secrets

from . import plan as P

WINDOWS_NOTE = ("Windows installs its own updates (Windows Update). VMOS cannot install them from outside the machine, but it reads the result from the disk afterwards. "
                "Open the machine and let Windows Update run, or put the optional helper inside it (Help page) so VMOS can do it.")
DOWNLOAD_FAIL = re.compile(r"Could not resolve|Failed to fetch|Temporary failure|Unable to connect|Connection (timed out|failed)|Network is unreachable")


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
                else:
                    row["how"], row["how_note"] = self._how(t, pl["family"])
                    if not row["how"]:
                        row["skip"] = row["how_note"]
            rows.append(row)
        work = [r for r in rows if r["plan"] and not r["plan"]["empty"] and r.get("how")]
        return {"machines": rows, "work": len(work), "packages": sum(len(r["plan"]["debs"]) + len(r["plan"]["kbs"]) for r in work),
                "wakes": sum(1 for r in work if r["how"] == "helper" and not r["awake"]),                                             # started so the helper inside can do it, then put back
                "shutdowns": sum(1 for r in work if r["how"] == "disk" and (r["awake"] or r["state"] == "suspended")),                 # switched off to be updated from outside
                "awake": next((r["name"] for r in rows if r["awake"]), ""), "host": self.host_commands() if self._mdoc(HOST).get("report") else None}

    def _how(self, t, family) -> tuple[str, str]:
        """How a machine would be patched: 'helper' (the helper inside it does it), 'disk' (switched off, its own package manager runs on its disk from outside),
        or '' when it cannot be. The second part is a word of warning, or the reason."""
        vid = t["vid"]
        if self._helper_now(t) is not None:
            return "helper", ""
        seen = bool(self.c.index.kv_get(f"agent_seen:{vid}"))
        if family == "windows":
            return ("helper", "It will be started so the helper inside it can install the updates.") if seen else ("", WINDOWS_NOTE)
        if self.c.maint.available():
            if vid == self.c.runtime.active:
                return "disk", "It will be shut down, updated from outside and started again."
            if t["state"] == "suspended":
                return "disk", "It is frozen. It will be switched off to be updated, and stays switched off (starting it afterwards is a fresh start)."
            return "disk", ""
        return ("helper", "") if seen else ("", self.c.maint.problem())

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
        work = [r for r in prev["machines"] if r["plan"] and not r["plan"]["empty"] and r.get("how")]
        if not work:
            blocked = next((r["how_note"] for r in prev["machines"] if r["plan"] and not r["plan"]["empty"] and not r.get("how") and r.get("how_note")), "")
            raise VulnError(blocked or "There is nothing to patch automatically." + (" Some fixes need a manual update; they are listed under each machine." if any(r["plan"] and (r["plan"]["manual_n"]) for r in prev["machines"]) else ""))
        cur = next((t for t in self.targets() if t["vid"] == self.c.runtime.active), None)
        if cur and cur["private"] and any(not r["awake"] and r["how"] == "helper" for r in work):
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

    def _first_look(self, t, was_awake, job, step):
        """Choose how this machine is patched and read it first. Returns (how, helper link or None, report).
        An awake machine whose helper answers is read and patched through it. Anything else is read straight from its disk and, if it is a Linux that keeps its
        packages in apt, patched from outside while it is switched off. A machine that is known to have the helper but whose disk cannot be read from outside
        (encrypted, logical volumes, Windows) is started so the helper can do it, as before."""
        from .service import VulnError
        vid = t["vid"]
        link = self._helper_now(t) if was_awake else None
        if link is not None:
            self._say(job, step, "Reading what is installed right now…", 5)
            return "helper", link, self._scan_via(t, link, job, step)
        seen = bool(self.c.index.kv_get(f"agent_seen:{vid}"))
        reason = ""
        try:
            rep = self._read_disk(t, job, step)
        except VulnError as e:
            reason = str(e)
        else:
            if rep["os"]["family"] == "windows":
                if not seen:
                    raise VulnError(WINDOWS_NOTE)
            elif self.c.maint.available():
                return "disk", None, rep
            elif not seen:
                raise VulnError(self.c.maint.problem())
        try:
            link = self._helper(t, 25, job, step) if was_awake else self._wake(t, job, step)
        except VulnError as e:
            if reason:
                raise VulnError(f"{reason} There is no helper inside it to ask instead ({str(e)[:140]})")
            raise
        self._say(job, step, "Reading what is installed right now…", 5)
        return "helper", link, self._scan_via(t, link, job, step)

    def _switch_off(self, t, job, step):
        """Make the machine completely off, the way a person would: a running machine is asked to shut down; a frozen one is resumed and then asked to."""
        from .service import VulnError
        vid, name, c = t["vid"], t["name"], self.c
        if c.runtime.active != vid:
            if c.maint.cold(vid) != "frozen":
                return                                                                          # already off
            self._hold(vid, name, "updating")
            self._say(job, step, f"“{name}” is frozen. Waking it only to shut it down properly…", 8)
            c.open_vm(vid, _hold_ok=True)
        self._say(job, step, f"Asking “{name}” to shut down…", 10)
        try:
            c.shutdown_active(timeout=self.wait["settle"], _hold_ok=True)
        except Exception as e:
            raise VulnError(f"“{name}” did not shut down when asked ({str(e)[:120]}). Nothing was changed. Save your work in it, shut it down yourself, then patch again.")
        if c.maint.cold(vid):
            raise VulnError(f"“{name}” is still not completely off, so its disk was not touched.")

    def _install_from_outside(self, t, plan, rep0, opts, rec, job, step, was_awake):
        """Update a switched-off Linux from outside: its own package manager runs on its own disk. Returns (patch_ok, patch_error, report read afterwards)."""
        from .service import VulnError
        from .offline import agent as agent_mod
        vid, name, c = t["vid"], t["name"], self.c
        try:
            self._switch_off(t, job, step)
            if opts["restore_point"]:
                self._say(job, step, "Making a restore point…", 12)
                try:
                    rec["restore_point"] = c.snapshot(vid, "pre-patch")["id"]
                except Exception as e:
                    raise VulnError(f"A restore point could not be made ({str(e)[:140]}). Nothing was changed in “{name}”. Free a snapshot, or switch off “make a restore point first”, and try again.")
            debs = list(plan["debs"])
            try:
                debs = agent_mod().with_kernel_meta(debs, rep0["items"], (rep0.get("kernel") or {}).get("running", ""))                  # a kernel update arrives as a NEW package
            except Exception:
                pass
            self._say(job, step, f"Installing {len(debs)} package update{'s' if len(debs) != 1 else ''} on the disk of “{name}”…", 15)

            def line(s):
                if "apt-get update" in s:
                    self._say(job, step, "Getting the list of available updates…", 25)
                elif "apt-get install" in s:
                    self._say(job, step, f"Installing the updates inside “{name}” (this can take several minutes)…", 35)
                elif "Examining the guest" in s:
                    self._say(job, step, f"Opening the disk of “{name}”…", 18)
                elif "Finishing off" in s:
                    self._say(job, step, "Closing the disk…", 55)                                # a cancel waits for the end of the install: stopping apt halfway is like pulling the plug
            try:
                rc, out = c.maint.run_commands(vid, c.maint.apt_commands(debs), on_line=line, network=True, timeout=self.wait["patch"])
            except Exception as e:
                if type(e).__name__ == "MaintError":
                    raise VulnError(str(e))
                raise
            ok = rc == 0
            err = "" if ok else ("The updates could not be downloaded. The server's own Internet connection is used for this; check that it works and that the machine's package sources are reachable." if DOWNLOAD_FAIL.search(out)
                                 else "The package manager did not finish in time." if rc == -2 else "The package manager reported a problem.")
            rec["steps"] = [{"name": "Install the updates inside the switched-off machine", "ok": ok, "text": (out or "").strip()[-1500:]}]
            self._say(job, step, "Checking that it worked…", 60)
            rep1 = self._read_disk(t, job, step)
            was = {i["n"]: i["v"] for i in rep0["items"] if i["k"] == "deb"}
            rec["installed"] = [{"n": i["n"], "v": i["v"]} for i in rep1["items"] if i["k"] == "deb" and was.get(i["n"]) != i["v"]][:300]
            return ok, err, rep1
        finally:
            if was_awake:                                                                        # the person had it open: give it back, freshly started
                try:
                    self._say(job, step, f"Starting “{name}” again…", 80)
                    c.open_vm(vid, _hold_ok=True)
                    rec["restarted"] = True
                except Exception as e:
                    job["log"].append(f"“{name}” could not be started again: {str(e)[:120]}")

    def _patch_machine(self, t, cves, opts, job) -> dict:
        from .service import Cancelled, VulnError
        vid, name, prior = t["vid"], t["name"], t["state"]
        was_awake = self.c.runtime.active == vid
        rec = {"id": secrets.token_hex(4), "at": self.now(), "vid": vid, "name": name, "ok": False, "error": "", "steps": [], "results": [], "tally": {}, "restore_point": None, "restarted": False,
               "installed": [], "manual": [], "nofix": [], "note": "", "restart_needed": False, "how": ""}
        step = self._step(job, f"Patching “{name}”")
        try:
            if t["private"]:
                raise VulnError("Belongs to one person; it cannot be patched from here.")
            how, link, rep0 = self._first_look(t, was_awake, job, step)
            rec["how"] = how
            self.rematch()
            rules = self._ignores()
            before = self._mdoc(vid).get("findings", [])
            plan = P.build(rep0, before, cves, skip=lambda f: bool(self._ignored(rules, f["cve"], vid)))
            rec["manual"], rec["nofix"] = plan["manual"][:50], plan["nofix"][:50]
            if plan["empty"]:
                rec.update(ok=True, note="Nothing was left to install automatically.")
                self._end(step, True, rec["note"])
                return rec
            if how == "disk":
                patch_ok, patch_err, rep1 = self._install_from_outside(t, plan, rep0, opts, rec, job, step, was_awake)
                self.rematch()
                rows = P.verify(before, self._mdoc(vid).get("findings", []), rep1, plan, patch_ok, patch_err)
                if prior == "suspended":
                    rec["note"] = "It was frozen. It is now switched off; opening it starts it fresh from its disk."
            else:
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
            self._audit("vuln.patch", vm=vid, ok=rec["ok"], how=rec["how"], fixed=rec["tally"].get("fixed", 0), restart=rec["tally"].get("restart", 0), restore_point=rec["restore_point"] or "", error=rec["error"][:120])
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

    def _restart_outside(self, t, was, job, step):
        """Restart without any helper: ask the machine to shut down (the way its power button does), read its disk while it is off, and start it again."""
        name, vid = t["name"], t["vid"]
        frozen = self.c.maint.cold(vid) == "frozen"
        self._switch_off(t, job, step)
        try:
            self._read_disk(t, job, step)
            self.rematch()
        except Exception as e:
            job["log"].append(f"Its disk could not be read afterwards: {str(e)[:120]}")
        if was:
            self._say(job, step, f"Starting “{name}” again…", 80)
            self.c.open_vm(vid, _hold_ok=True)
            self._end(step, True, "Shut down and started again. Give it a minute to finish starting.")
        elif frozen:
            self._end(step, True, "It was frozen. It is now switched off; opening it starts it fresh.")
        else:
            self._end(step, True, "It is switched off, so there is nothing to restart: it starts fresh the next time you open it.")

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
            seen = bool(self.c.index.kv_get(f"agent_seen:{vid}"))
            outside = self._helper_now(t) is None and not (seen and not was)             # no helper to ask: shut it down properly and start it again from outside
            try:
                if outside:
                    self._restart_outside(t, was, job, step)
                else:
                    link = self._helper(t, 25, job, step) if was else self._wake(t, job, step)
                    link = self._restart(t, link, job, step)
                    self._scan_via(t, link, job, step)
                    self.rematch()
                    self._end(step, True, "Restarted and read again.")
            except Exception as e:
                self._end(step, False, str(e)[:200])
                raise
            finally:
                if not was and not outside:
                    self._settle(t, prior, job)
                self._release()
            return {"ok": True}
        return self._start("restart", f"Restarting {t['name']}", work, {"vids": [vid]})
