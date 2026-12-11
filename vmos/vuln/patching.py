"""Patching: preview what would be done, do it on one machine or on all of them, restart if needed, and then read the machine again to prove it worked."""
from __future__ import annotations

import re
import secrets

from . import plan as P

WINDOWS_NOTE = ("Windows installs its own updates (Windows Update). The tools VMOS uses to arrange that from outside are not available on this server, so open the machine and let Windows Update run; "
                "VMOS reads the result from the disk afterwards. (Or put the optional helper inside it, Help page.)")
JOB_MINUTES = "This usually takes 30 to 90 minutes."
IDLE_BYTES = 4 << 20                                                                                  # a machine that wrote less than this to its disk in 5 minutes is doing nothing
RECOVER_RETRY = 1800                                                                                  # seconds before a clean-up that failed is tried again
NOT_WRITABLE = re.compile(r"read-only|did not shut down completely|unclean|hibernat", re.I)                 # a Windows disk that was not shut down completely can only be read from outside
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
                "shutdowns": sum(1 for r in work if r["how"] in ("disk", "job") and (r["awake"] or r["state"] == "suspended")),        # switched off to be updated from outside
                "jobs": sum(1 for r in work if r["how"] == "job"),                                                                     # Windows machines: started so Windows installs its own updates
                "awake": next((r["name"] for r in rows if r["awake"]), ""), "host": self.host_commands() if self._mdoc(HOST).get("report") else None}

    def _how(self, t, family) -> tuple[str, str]:
        """How a machine would be patched: 'helper' (the helper inside it does it), 'disk' (switched off, its own package manager runs on its disk from outside),
        or '' when it cannot be. The second part is a word of warning, or the reason."""
        vid = t["vid"]
        if self._helper_now(t) is not None:
            return "helper", ""
        seen = bool(self.c.index.kv_get(f"agent_seen:{vid}"))
        if family == "windows":
            if self.c.maint.available():
                if vid == self.c.runtime.active:
                    return "job", f"It will be shut down, then started so Windows installs its own updates, and switched off again, then started again. {JOB_MINUTES}"
                if t["state"] == "suspended":
                    return "job", f"It is frozen. It will be switched off, started so Windows installs its own updates, and left switched off. {JOB_MINUTES}"
                return "job", f"It will be started so Windows installs its own updates, and it switches itself off when done. {JOB_MINUTES}"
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
    def patch(self, admin_pw, vids=None, cves=None, restart=None, restore_point=None, dry_run=False):
        """Patch the listed machines (None = every machine that has something to install). One job, one machine at a time."""
        from .service import VulnError
        prev = self.plan_preview(vids, cves)
        work = [r for r in prev["machines"] if r["plan"] and not r["plan"]["empty"] and r.get("how")]
        if dry_run:
            work = [r for r in work if r["how"] == "job"]                                      # a practice run exists only for Windows machines updated from outside
            if not work:
                raise VulnError("A practice run needs a Windows machine that VMOS can update from outside, with something waiting to be fixed.")
        if not work:
            blocked = next((r["how_note"] for r in prev["machines"] if r["plan"] and not r["plan"]["empty"] and not r.get("how") and r.get("how_note")), "")
            raise VulnError(blocked or "There is nothing to patch automatically." + (" Some fixes need a manual update; they are listed under each machine." if any(r["plan"] and (r["plan"]["manual_n"]) for r in prev["machines"]) else ""))
        cur = next((t for t in self.targets() if t["vid"] == self.c.runtime.active), None)
        if cur and cur["private"] and any(not r["awake"] and r["how"] in ("helper", "job") for r in work):
            raise VulnError(f"“{cur['name']}” belongs to a person who is using it now. Patching other machines would freeze their session. Try again when they have signed out.")
        s = self.settings()
        opts = {"restart": s["restart_after"] if restart is None else bool(restart), "restore_point": s["restore_point"] if restore_point is None else bool(restore_point), "dry": bool(dry_run)}
        self.c.admin(admin_pw, "vuln.patch", vms=[r["vid"] for r in work][:20], cves=len(cves) if cves else "all", dry_run=bool(dry_run))
        names = ", ".join(r["name"] for r in work[:3]) + (f" and {len(work) - 3} more" if len(work) > 3 else "")
        title = (f"Practice run on {names}" if len(work) <= 3 else f"Practice run on {len(work)} machines") if dry_run else f"Patching {names}" if len(work) <= 3 else f"Patching {len(work)} machines"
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
        if opts.get("dry"):
            return self._practice_done(results)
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

    def _practice_done(self, results) -> dict:
        bad = [r for r in results if not r["ok"]]
        title = f"Practice run on {len(results)} machine{'s' if len(results) != 1 else ''}: nothing was installed" + (f", {len(bad)} had problems" if bad else "")
        body = "\n".join(f"{r['name']}: " + (r["error"] or r["note"] or "done") for r in results)
        note = {"id": secrets.token_hex(4), "at": self.now(), "kind": "patched", "title": title, "body": body, "sev": "high" if bad else "info", "cves": [], "machines": [r["name"] for r in results], "read": False}
        self._put("notes", ([note] + self._get("notes", []))[:100])
        self._audit("vuln.patch.done", machines=len(results), practice=True, problems=len(bad))
        return {"machines": results, "fixed": 0, "restart": 0, "still": 0, "problems": len(bad), "practice": True}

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
                if self.c.maint.available():
                    return "job", None, rep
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

    def _make_restore_point(self, t, opts, rec, job, step):
        from .service import VulnError
        if not opts["restore_point"]:
            return
        self._say(job, step, "Making a restore point…", 12)
        try:
            rec["restore_point"] = self.c.snapshot(t["vid"], "pre-patch")["id"]
        except Exception as e:
            raise VulnError(f"A restore point could not be made ({str(e)[:140]}). Nothing was changed in “{t['name']}”. Free a snapshot, or switch off “make a restore point first”, and try again.")

    def _install_from_outside(self, t, plan, rep0, opts, rec, job, step, was_awake):
        """Update a switched-off Linux from outside: its own package manager runs on its own disk. Returns (patch_ok, patch_error, report read afterwards)."""
        from .service import VulnError
        from .offline import agent as agent_mod
        vid, name, c = t["vid"], t["name"], self.c
        try:
            self._switch_off(t, job, step)
            self._make_restore_point(t, opts, rec, job, step)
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

    # ------------------------------------------------------------------------------------------------ Windows: a one-shot job on the switched-off disk
    def _win_disk(self, vid):
        from .service import VulnError
        from . import offline
        try:
            fs = offline.filesystems(self.c._store(vid))
        except offline.Unreadable as e:
            raise VulnError(str(e))
        return next((f for f in fs if f.exists(offline.HIVE)), None)

    def _job_existing(self, t) -> dict:
        from .service import VulnError
        f = self._win_disk(t["vid"])
        if f is None:
            raise VulnError(f"The Windows disk of “{t['name']}” could not be found, so nothing was changed.")
        from .. import winjob
        return {"scripts.ini": f.read(winjob.SCRIPTS_INI), "gpt.ini": f.read(winjob.GPT_INI)}

    def _job_seen(self, vid, jid) -> bool:
        """True when the job ever started inside the machine (it leaves a log and a state file before it does anything)."""
        from .. import winjob
        try:
            f = self._win_disk(vid)
            return bool(f and (f.exists(f"{winjob.DIR}/job-{jid}.log") or f.exists(f"{winjob.DIR}/job-{jid}.state.json") or f.exists(f"{winjob.DIR}/job-{jid}.json")))
        except Exception:
            return False

    def _job_read(self, vid, jid):
        """(checked result or None, the end of the job's own log) from the machine's disk."""
        from .. import winjob
        f = self._win_disk(vid)
        if f is None:
            return None, ""
        res = winjob.parse_result(f.read(f"{winjob.DIR}/job-{jid}.json", cap=1 << 20))
        if res is not None and res["id"] != jid:
            res = None
        raw = f.read(f"{winjob.DIR}/job-{jid}.log", cap=1 << 20) or b""
        return res, raw[-2500:].decode("utf-8", "replace").replace("\x00", "").strip()

    def _job_clean(self, t, jid, job):
        """Take the job's script and its way of starting away again from outside (whatever the job did or did not remove itself)."""
        from .. import winjob
        try:
            f = self._win_disk(t["vid"])
            ini = f.read(winjob.SCRIPTS_INI) if f else None
            items, ops = winjob.cleanup(jid, ini)
            if f:
                ops += winjob.stale_ops(f.listdir(winjob.DIR), f.listdir(winjob.STARTUP_DIR), keep=jid)                  # what an earlier, interrupted run left
            res = self.c.maint.write_files(t["vid"], items, ops=ops, timeout=600)
            bad = [r for r in res if r["status"] not in ("applied", "unmapped")]
            if bad:
                job["log"].append(f"Some of the job's files could not be removed from “{t['name']}”: {str(bad[0].get('detail'))[:100]}")
                return False
            return True
        except Exception as e:
            job["log"].append(f"The update job could not be removed from “{t['name']}”: {str(e)[:120]}")
            return False

    def _journal_add(self, jid, t):
        """Note, before anything is written onto a machine, that it has an update job on it (so a restart in the middle cannot leave it there unnoticed)."""
        d = dict(self._get("winjobs", {}))
        d[t["vid"]] = {"jid": jid, "name": t["name"], "at": self.now()}
        self._put("winjobs", d)

    def _journal_drop(self, vid):
        d = dict(self._get("winjobs", {}))
        if d.pop(vid, None) is not None:
            self._put("winjobs", d)

    def _journal_later(self, vid):
        """A clean-up that did not work is not tried again at once: every try opens the disk, and holds the machine bay while it does."""
        d = dict(self._get("winjobs", {}))
        if vid in d:
            d[vid] = dict(d[vid], next=self.now() + RECOVER_RETRY, tries=int(d[vid].get("tries", 0)) + 1)
            self._put("winjobs", d)

    def recover_jobs(self) -> bool:
        """An update job that was cut off (the service restarted, the server lost power) leaves its script and start entry on the machine's disk, and Windows would run it
        at the next ordinary start. Once the machine is completely off, take them away from outside. Returns True when a clean-up was started."""
        d = self._get("winjobs", {})
        if not d or not self.c.maint.available():
            return False
        have = {t["vid"]: t for t in self.targets()}
        for vid in [v for v in d if v not in have]:
            self._journal_drop(vid)                                                          # the machine is gone
        now = self.now()
        todo = [(have[v], e) for v, e in self._get("winjobs", {}).items() if v in have and e.get("next", 0) <= now and self.c.maint.cold(v) == ""]
        if not todo:
            return False

        def work(job):
            self._hold_job("cleaning up after an interrupted update")
            n = 0
            try:
                for t, e in todo:
                    step = self._step(job, f"Cleaning up “{t['name']}”")
                    ok = self._job_clean(t, e["jid"], job)
                    if ok:
                        self._journal_drop(t["vid"])
                        n += 1
                    else:
                        self._journal_later(t["vid"])
                    self._end(step, ok, "The leftover update job was removed from its disk." if ok else "It could not be cleaned up (if Windows was not shut down completely, start it once and switch it off from the Start menu); it will be tried again later.")
            finally:
                self._release()
            return {"cleaned": n}
        self._start("recover", "Cleaning up after an interrupted update", work)
        self._audit("vuln.patch.recover", machines=len(todo))
        return True

    def _job_write(self, t, jid, mode, launcher, job, step):
        from .service import VulnError
        from .. import winjob
        name = t["name"]
        self._say(job, step, f"Putting the update job on the disk of “{name}”…", 18)
        items, ops = winjob.build(jid, mode, launcher, self._job_existing(t))
        try:
            res = self.c.maint.write_files(t["vid"], items, ops=ops, timeout=900)
        except Exception as e:
            if type(e).__name__ == "MaintError":
                err = VulnError(str(e))
                err.not_writable = bool(NOT_WRITABLE.search(str(e)))
                raise err
            raise
        bad = [r for r in res if r["status"] != "applied"]
        if bad:
            why = str(bad[0].get("detail") or bad[0]["status"])
            err = VulnError(f"The update job could not be put on the disk of “{name}” ({why[:140]}). Nothing was installed.")
            err.not_writable = bool(NOT_WRITABLE.search(why))
            raise err

    def _job_write_settled(self, t, jid, mode, launcher, job, step):
        """Write the job; when the disk can only be read because Windows was not shut down completely (it was cut off, or switched off the hard way), start it once so Windows
        finishes what it was doing, let it shut down properly, and write again."""
        from .service import VulnError
        try:
            return self._job_write(t, jid, mode, launcher, job, step)
        except VulnError as e:
            if not getattr(e, "not_writable", False):
                raise
        name = t["name"]
        job["log"].append(f"“{name}” was not shut down completely, so its disk cannot be changed from outside. Starting it once so Windows can finish and shut down properly.")
        self._check_cancel()
        self._run_guest(t, "00000000", job, step, settle=True)
        self._check_cancel()
        try:
            return self._job_write(t, jid, mode, launcher, job, step)
        except VulnError as e:
            if getattr(e, "not_writable", False):
                raise VulnError(f"The disk of “{name}” is still marked as not shut down completely, even after VMOS started it once and switched it off. Restart it from the Start menu, switch it off, and try again. Nothing was installed.")
            raise

    def _run_guest(self, t, jid, job, step, settle=False) -> str:
        """Start the machine and wait until it switches itself off. 'off': it did. 'idle': nothing seemed to run (no sign of the job on its disk and the disk was nearly untouched
        for minutes), so it was asked to shut down. 'late': it ran out of time and was asked to shut down. A machine that is busy writing to its disk is never interrupted early."""
        from collections import deque
        c, vid, name = self.c, t["vid"], t["name"]
        self._hold(vid, name, "updating")
        c.runtime.last_exit = None
        c.open_vm(vid, _hold_ok=True)
        store = c._store(vid)
        t0 = self.now()
        seen, due, marks = False, self.wait.get("settle_start", 240) if settle else self.wait.get("job_start", 900), deque()
        window = 120 if settle else 300                                                       # a start only to let Windows finish: quiet disk for two minutes, and it is asked to shut down
        while True:
            c.reap()
            if c.runtime.active != vid:
                le = getattr(c.runtime, "last_exit", None) or {}
                if le.get("vm") == vid and isinstance(le.get("code"), int) and le["code"] < 0:
                    from .service import VulnError
                    raise VulnError(f"“{name}” was killed from outside in the middle of the update (signal {-le['code']}); the usual cause is that the server ran out of memory. "
                                    "Give the server more memory (or free some) and try again. Windows did not get to shut down, so VMOS starts it once and shuts it down properly before the next try.")
                return "off"
            now = self.now()
            waited = now - t0
            marks.append((now, getattr(store, "written", 0)))
            while len(marks) > 1 and marks[1][0] <= now - window:
                marks.popleft()
            if settle:
                self._say(job, step, f"Starting “{name}” once so that Windows can finish what it was doing and shut down properly ({int(waited // 60)} min)…", min(30, 18 + int(waited // 60)))
            else:
                self._say(job, step, f"Windows is starting and installing its updates inside “{name}” ({int(waited // 60)} min). This cannot be cancelled once it has started.", min(85, 25 + int(waited // 90)))
            if not seen and waited >= due:
                due = waited + 60
                if self._job_seen(vid, jid):
                    seen = True
                elif marks[-1][1] - marks[0][1] < IDLE_BYTES:
                    self._ask_off(t, job, step)
                    return "idle"
            if waited >= self.wait["patch"]:
                self._ask_off(t, job, step)
                return "late"
            self.sleep(1)

    def _enough_memory(self, t):
        """A Windows machine that updates uses all of the memory it was given. When the server cannot spare that, Linux stops the machine in the middle of the update. Say so before anything is changed."""
        from .service import VulnError
        try:
            need = int(self.c.index.vm(t["vid"])["mem"]) << 20
            total, avail = self.c._meminfo()
        except Exception:
            return
        margin = 512 << 20                                                                      # the server's own needs, and a little room
        if not total or avail >= need + margin:
            return
        own = 0
        try:
            own = next(int(l.split()[1]) << 10 for l in open("/proc/self/status") if l.startswith("VmRSS:"))
        except (OSError, StopIteration, ValueError):
            pass
        more = f" VMOS itself is using {own / 2 ** 30:.1f} GB of it; restarting the VMOS service gives most of that back." if own > (1 << 30) else ""
        raise VulnError(f"The server has {avail / 2 ** 30:.1f} GB of free memory, and “{t['name']}” needs {need / 2 ** 30:.1f} GB while Windows updates (plus about half a GB for the server), "
                        f"so Linux would stop the machine in the middle of the update.{more} Free some memory, give the machine less memory in its settings, or add RAM to the server. Nothing was changed.")

    def _ask_off(self, t, job, step):
        from .service import VulnError
        self._say(job, step, f"Asking “{t['name']}” to shut down…")
        try:
            self.c.shutdown_active(timeout=self.wait["settle"] + 120, _hold_ok=True)
        except Exception as e:
            raise VulnError(f"“{t['name']}” did not shut down when asked ({str(e)[:120]}). The update job is still on its disk; look at its screen.")

    def _install_via_job(self, t, plan, rep0, opts, rec, job, step, was_awake):
        """Update a Windows machine with nothing installed inside it: a one-shot job is written onto its switched-off disk, Windows runs it once at the next start, installs what
        Windows Update offers, and switches the machine off. VMOS reads the result and the registry from the disk. Returns (patch_ok, patch_error, report read afterwards)."""
        from .service import VulnError
        from .. import winjob
        vid, name, c = t["vid"], t["name"], self.c
        dry = bool(opts.get("dry"))
        mode = "dryrun" if dry else "update"
        rec["dry"] = dry
        pref = str(self.settings().get("winjob_launcher") or "auto")
        order = ["gpo", "service"] if pref == "auto" else [pref]
        jid = secrets.token_hex(4)
        written, result, log, tried = False, None, "", []
        try:
            self._switch_off(t, job, step)
            self._enough_memory(t)
            if not dry:
                self._make_restore_point(t, opts, rec, job, step)
            self._journal_add(jid, t)
            for launcher in order:
                self._check_cancel()
                written = True                                                                  # even a write that fails halfway has to be taken away again
                self._job_write_settled(t, jid, mode, launcher, job, step)
                how = self._run_guest(t, jid, job, step)
                self._say(job, step, f"Reading what Windows did inside “{name}”…", 88)
                result, log = self._job_read(vid, jid)
                if result is not None:
                    rec["launcher"] = launcher
                    break
                if self._job_seen(vid, jid):
                    break                                                                      # it started and did not finish: trying another way would only start it twice
                tried.append(launcher)
                job["log"].append(f"Windows did not run the job the “{launcher}” way ({how}).")
                self._job_clean(t, jid, job)
                written = False
            if result is None:
                if not tried or len(tried) < len(order):
                    why = ("The update job started inside Windows but did not finish" + (": " + log.splitlines()[-1][:160] if log else "") + ". Open the machine and let Windows Update run, or look at C:\\ProgramData\\VMOS\\ in it.")
                else:
                    why = "Windows did not run the update job, so nothing was installed. Open the machine and let Windows Update run instead."
                rec["steps"] = [{"name": "Windows runs the update job", "ok": False, "text": (log or "")[-1500:]}]
                rep1 = self._read_disk(t, job, step)
                return False, why, rep1
            rec["steps"] = [{"name": "Windows Update inside the machine", "ok": result["ok"], "text": (log or "")[-1500:]}]
            rec["offered"] = result["offered"][:100]
            rec["installed"] = [{"n": r["title"] or r["kb"], "v": r["kb"]} for r in result["installed"]][:100]
            rec["failed"] = result["failed"][:100]
            if dry:
                n = len(result["offered"])
                rec["note"] = (f"Practice run: Windows says it would install {n} update{'s' if n != 1 else ''}. Nothing was installed." if n
                               else "Practice run: Windows says nothing is waiting to be installed. Nothing was installed.")
            self._say(job, step, "Checking that it worked…", 92)
            rep1 = self._read_disk(t, job, step)
            if result["reboot_pending"]:
                rec["restart_needed"] = True
            err = "" if result["ok"] else (result["error"] or "Windows Update reported a problem.")
            return result["ok"], err, rep1
        finally:
            clean = True
            if written:
                clean = c.maint.cold(vid) == "" and self._job_clean(t, jid, job)
            if clean:
                self._journal_drop(vid)                                                         # otherwise it stays noted, and is cleaned up as soon as the machine is off
            if was_awake:                                                                       # the person had it open: give it back, freshly started
                try:
                    self._say(job, step, f"Starting “{name}” again…", 96)
                    c.open_vm(vid, _hold_ok=True)
                    rec["restarted"] = True
                except Exception as e:
                    job["log"].append(f"“{name}” could not be started again: {str(e)[:120]}")

    def _patch_machine(self, t, cves, opts, job) -> dict:
        from .service import Cancelled, VulnError
        vid, name, prior = t["vid"], t["name"], t["state"]
        was_awake = self.c.runtime.active == vid
        rec = {"id": secrets.token_hex(4), "at": self.now(), "vid": vid, "name": name, "ok": False, "error": "", "steps": [], "results": [], "tally": {}, "restore_point": None, "restarted": False,
               "installed": [], "manual": [], "nofix": [], "note": "", "restart_needed": False, "how": "", "dry": False}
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
            if how in ("disk", "job"):
                if how == "job":
                    patch_ok, patch_err, rep1 = self._install_via_job(t, plan, rep0, opts, rec, job, step, was_awake)
                else:
                    patch_ok, patch_err, rep1 = self._install_from_outside(t, plan, rep0, opts, rec, job, step, was_awake)
                self.rematch()
                rows = [] if rec.get("dry") else P.verify(before, self._mdoc(vid).get("findings", []), rep1, plan, patch_ok, patch_err)
                if prior == "suspended":
                    rec["note"] = (rec["note"] + " " if rec["note"] else "") + "It was frozen. It is now switched off; opening it starts it fresh from its disk."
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
            rec["restart_needed"] = bool(rep1["reboot_required"]) or rec["tally"].get("restart", 0) > 0 or rec["restart_needed"]
            bad = rec["tally"].get("still", 0) + rec["tally"].get("partial", 0)
            rec["ok"] = patch_ok and not bad
            rec["error"] = "" if rec["ok"] else (patch_err or f"{bad} weakness{'es are' if bad != 1 else ' is'} still there after patching.")
            self._end(step, rec["ok"], rec["note"] if rec["dry"] and rec["ok"] and rec["note"] else f"{rec['tally'].get('fixed', 0)} fixed" + (f", {rec['tally'].get('restart', 0)} waiting for a restart" if rec["tally"].get("restart") else "") + (f", {bad} still open" if bad else ""))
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
            self._audit("vuln.patch", vm=vid, ok=rec["ok"], how=rec["how"], dry_run=rec["dry"], fixed=rec["tally"].get("fixed", 0), restart=rec["tally"].get("restart", 0), restore_point=rec["restore_point"] or "", error=rec["error"][:120])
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
