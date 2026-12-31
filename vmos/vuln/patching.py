"""Patching: preview what would be done, do it on one machine or on all of them, restart if needed, and then read the machine again to prove it worked."""
from __future__ import annotations

import os
import re
import secrets

from . import collect
from . import plan as P

WINDOWS_NOTE = ("Windows installs its own updates (Windows Update). The tools Yado One uses to arrange that from outside are not available on this server, so open the machine and let Windows Update run; "
                "Yado One reads the result from the disk afterwards.")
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
        rules, awake, held = self._ignores(), set(self.c.running_ids()), set(self._kb_rejected())
        want = set(vids) if vids else None
        rows = []
        for t in self.targets():
            if want is not None and t["vid"] not in want:
                continue
            d = self._mdoc(t["vid"])
            rep = d.get("report")
            row = {"vid": t["vid"], "name": t["name"], "template": t["template"], "state": t["state"], "awake": t["vid"] in awake, "private": t["private"], "skip": "", "plan": None}
            if t["private"]:
                row["skip"] = "Belongs to one person; it cannot be patched from here."
            elif not rep:
                row["skip"] = "Not read yet. Check it first."
            else:
                pl = P.build(rep, d.get("findings", []), cves, skip=lambda f, v=t["vid"]: bool(self._ignored(rules, f["cve"], v)), held=held)
                row["plan"] = {"debs": pl["debs"], "kbs": pl["kbs"], "items": len(pl["items"]), "cves": sorted({r["cve"] for r in pl["items"]}), "manual": pl["manual"][:30], "nofix": pl["nofix"][:30],
                               "restart_advised": pl["restart_advised"], "family": pl["family"], "empty": pl["empty"], "manual_n": len(pl["manual"]), "nofix_n": len(pl["nofix"]),
                               "held_kbs": sorted({r["kb"] for r in pl["held"]}), "held_cves": sorted({r["cve"] for r in pl["held"]})}
                if pl["empty"]:
                    row["skip"] = (f"You rejected the update that fixes this ({', '.join('KB' + k for k in row['plan']['held_kbs'][:3])}). Approve it again under Sources & alerts to install it." if pl["held"]
                                   else "Nothing here can be installed automatically." if (pl["manual"] or pl["nofix"]) else "Nothing to patch.")
                else:
                    row["how"], row["how_note"] = self._how(t, pl["family"])
                    if not row["how"]:
                        row["skip"] = row["how_note"]
            rows.append(row)
        work = [r for r in rows if r["plan"] and not r["plan"]["empty"] and r.get("how")]
        return {"machines": rows, "work": len(work), "packages": sum(len(r["plan"]["debs"]) + len(r["plan"]["kbs"]) for r in work),
                "shutdowns": sum(1 for r in work if r["how"] in ("disk", "job") and (r["awake"] or r["state"] == "suspended")),        # switched off to be updated from outside
                "jobs": sum(1 for r in work if r["how"] == "job"),                                                                     # Windows machines: started so Windows installs its own updates
                "awake": next((r["name"] for r in rows if r["awake"]), ""), "host": self.host_commands() if self._mdoc(HOST).get("report") else None}

    def _how(self, t, family) -> tuple[str, str]:
        """How a machine would be patched: 'disk' (switched off, its own package manager runs on its disk from outside), 'job' (Windows: started so Windows installs
        its own updates), or '' when it cannot be. The second part is a word of warning, or the reason."""
        vid = t["vid"]
        if family == "windows":
            if self.c.maint.available():
                if self.c.is_running(vid):
                    return "job", f"It will be shut down, then started so Windows installs its own updates, and switched off again, then started again. {JOB_MINUTES}"
                if t["state"] == "suspended":
                    return "job", f"It is frozen. It will be switched off, started so Windows installs its own updates, and left switched off. {JOB_MINUTES}"
                return "job", f"It will be started so Windows installs its own updates, and it switches itself off when done. {JOB_MINUTES}"
            return "", WINDOWS_NOTE
        if self.c.maint.available():
            if self.c.is_running(vid):
                return "disk", "It will be shut down, updated from outside and started again."
            if t["state"] == "suspended":
                return "disk", "It is frozen. It will be switched off to be updated, and stays switched off (starting it afterwards is a fresh start)."
            return "disk", ""
        return "", self.c.maint.problem()

    def host_security_packages(self) -> list[str]:
        """The non-kernel packages on this server that have a standard apt security fix waiting. These are what the one-click "Apply
        security updates" button installs (apt-get install --only-upgrade). The kernel is left out on purpose -- a kernel move needs a
        reboot, which the administrator does deliberately."""
        from .service import HOST
        d = self._mdoc(HOST)
        rules = self._ignores()
        return sorted({p for f in d.get("findings", []) if f["how"] == "apt" and not self._ignored(rules, f["cve"], HOST)
                       for p in f["pkgs"] if not re.match(r"^linux-", p)})

    def host_commands(self) -> dict:
        """This server is not patched by VMOS (it would be changing the system underneath the control program). The commands are given instead."""
        from .service import HOST
        d = self._mdoc(HOST)
        rules = self._ignores()
        pk = sorted({p for f in d.get("findings", []) if f["how"] == "apt" and not self._ignored(rules, f["cve"], HOST) for p in f["pkgs"]})
        none = sum(1 for f in d.get("findings", []) if f["how"] != "apt" and not self._ignored(rules, f["cve"], HOST))
        rep = d.get("report") or {}
        k = rep.get("kernel") or {}
        restart = bool(rep.get("reboot_required")) or bool(k.get("newest") and k.get("running") and not collect.kernel_active(k["newest"], k["running"]))   # a newer kernel is installed than the one running
        kernel = any(re.match(r"^linux-", f["item"]["n"]) for f in d.get("findings", []) if f["how"] == "apt" and not self._ignored(rules, f["cve"], HOST))
        cmds = []
        if pk:
            # Not "--only-upgrade <names>": a kernel's packages carry their version in the name (linux-azure-tools-5.15.0-1005), so apt answers "already the newest
            # version" for them for ever. A full upgrade moves the kernel's own package (linux-image-azure and friends) on to the newest one.
            cmds = ["sudo apt-get update", "sudo apt-get dist-upgrade"]
        if kernel or restart:
            cmds.append("sudo reboot        # a new kernel only takes over after a restart; save work in your machines first")
        unused = sorted({it["n"] for it in rep.get("items", []) if it.get("i") and collect.KERNEL_PKG.match(it["n"]) and collect.DEB_NAME.match(it["n"])})
        tidy = ("sudo apt-get purge " + " ".join(unused[:40])) if unused else ""       # optional: the files of kernels that are installed but not running (never counted, never patched)
        return {"commands": cmds, "packages": len(pk), "other": none, "restart": restart, "kernel": kernel, "unused": len(unused), "tidy": tidy}

    # ------------------------------------------------------------------------------------------------ patching
    def patch(self, admin_pw, vids=None, cves=None, restart=None, restore_point=None, dry_run=False, kb_choices=None, approved=False):
        """Patch the listed machines (None = every machine that has something to install). One job, one machine at a time. kb_choices: the administrator's choice for each update that is
        listed as having a problem ([{"kb", "reject"}]); it is stored first, so the install honours it. approved=True: the caller already authorised this on a paired phone (core.admin_phone),
        so the admin-password gate is skipped (the phone approval is the authorisation and is already in the audit log)."""
        from .service import VulnError
        if kb_choices:
            if approved:
                raise VulnError("Updates that still need a decision cannot be approved by phone. Use the admin password for these.")
            self.kb_decide(admin_pw, kb_choices)
        prev = self.plan_preview(vids, cves)
        work = [r for r in prev["machines"] if r["plan"] and not r["plan"]["empty"] and r.get("how")]
        if dry_run:
            work = [r for r in work if r["how"] == "job"]                                      # a practice run exists only for Windows machines updated from outside
            if not work:
                raise VulnError("A practice run needs a Windows machine that Yado One can update from outside, with something waiting to be fixed.")
        if not work:
            blocked = next((r["how_note"] for r in prev["machines"] if r["plan"] and not r["plan"]["empty"] and not r.get("how") and r.get("how_note")), "")
            held = sorted({k for r in prev["machines"] if r["plan"] for k in r["plan"]["held_kbs"]})
            if held and not blocked:
                raise VulnError(f"Nothing was installed: you rejected {', '.join('KB' + k for k in held[:4])}, the update{'s' if len(held) > 1 else ''} that would fix {'these' if len(held) > 1 else 'this'}. Approve {'them' if len(held) > 1 else 'it'} again under Sources & alerts to install {'them' if len(held) > 1 else 'it'}.")
            raise VulnError(blocked or "There is nothing to patch automatically." + (" Some fixes need a manual update; they are listed under each machine." if any(r["plan"] and (r["plan"]["manual_n"]) for r in prev["machines"]) else ""))
        cur = None if self.c.multi_on() else next((t for t in self.targets() if t["vid"] == self.c.runtime.active), None)       # with several awake at once, patching one machine does not freeze another
        if cur and cur["private"] and any(not r["awake"] and r["how"] == "job" for r in work):
            raise VulnError(f"“{cur['name']}” belongs to a person who is using it now. Patching other machines would freeze their session. Try again when they have signed out.")
        s = self.settings()
        opts = {"restart": s["restart_after"] if restart is None else bool(restart), "restore_point": s["restore_point"] if restore_point is None else bool(restore_point), "dry": bool(dry_run)}
        if not approved:                                        # a phone approval (core.admin_phone) has already authorised and audited this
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

    def _first_look(self, t, job, step):
        """Choose how this machine is patched and read it first. Returns (how, report). The machine is read straight from its disk. A Linux that keeps its
        packages in apt is patched from outside while it is switched off; a Windows machine is started so that Windows installs its own updates."""
        from .service import VulnError
        rep = self._read_disk(t, job, step)
        if rep["os"]["family"] == "windows":
            if not self.c.maint.available():
                raise VulnError(WINDOWS_NOTE)
            return "job", rep
        if not self.c.maint.available():
            raise VulnError(self.c.maint.problem())
        return "disk", rep

    def _check_names(self, t, job, step):
        """Before a Windows machine is shut down and started for a job that takes an hour: ask the name servers the machines use one real question. If none answers from this
        server, Windows cannot look up the update servers either (error 0x8024402C), so stop now, with the machine untouched, and say what to change."""
        from .service import VulnError
        try:
            servers = list(self.c.fw.policy().get("dns") or [])
        except Exception:
            return                                                                              # the firewall settings could not be read: do not block on that
        if not servers:
            return
        self._say(job, step, "Checking that the machines' name servers answer…", 4)
        try:
            tried = self.dns_probe(servers)
        except Exception:
            return
        if not tried or any(r["ok"] for r in tried):
            return
        listed = "; ".join(f"{r['server']} ({r['detail']})" for r in tried)
        raise VulnError(f"Nothing was changed in “{t['name']}”. The name servers the machines use did not answer from this server: {listed}. Without them Windows cannot look up the update servers. "
                        "Open the Network page, Overview tab, “Name servers machines use”, and choose servers your network allows (your router's address, or 8.8.8.8 and 1.1.1.1), then patch again.")

    def _switch_off(self, t, job, step):
        """Make the machine completely off, the way a person would: a running machine is asked to shut down; a frozen one is resumed and then asked to."""
        from .service import VulnError
        vid, name, c = t["vid"], t["name"], self.c
        if not c.is_running(vid):
            if c.maint.cold(vid) != "frozen":
                return                                                                          # already off
            self._hold(vid, name, "updating")
            self._say(job, step, f"“{name}” is frozen. Waking it only to shut it down properly…", 8)
            c.open_vm(vid, _hold_ok=True)
        self._say(job, step, f"Asking “{name}” to shut down…", 10)
        try:
            c.shutdown_active(vid, timeout=self.wait["settle"], _hold_ok=True)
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
        vid, name, c = t["vid"], t["name"], self.c
        try:
            self._switch_off(t, job, step)
            self._make_restore_point(t, opts, rec, job, step)
            debs = list(plan["debs"])                                                            # what is wrong; the install itself brings every package up to date (a kernel arrives as a NEW package)
            self._say(job, step, f"Installing every available update on the disk of “{name}” ({len(debs)} of them fix a known weakness)…", 15)

            def line(s):
                if "apt-get update" in s:
                    self._say(job, step, "Getting the list of available updates…", 25)
                elif "apt-get install" in s or "dist-upgrade" in s:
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
                        try:                                                                      # it may have finished its updates by itself since: read it again, so the page tells the truth
                            self._read_disk(t, job, step)
                            self.rematch()
                            self._audit("vuln.patch.reread", vm=t["vid"])
                        except Exception as ex:
                            job["log"].append(f"“{t['name']}” could not be read again: {str(ex)[:120]}")
                    else:
                        self._journal_later(t["vid"])
                    self._end(step, ok, "The leftover update job was removed from its disk." if ok else "It could not be cleaned up (if Windows was not shut down completely, start it once and switch it off from the Start menu); it will be tried again later.")
            finally:
                self._release()
            return {"cleaned": n}
        self._start("recover", "Cleaning up after an interrupted update", work)
        self._audit("vuln.patch.recover", machines=len(todo))
        return True

    def _left_out(self, plan, skipped) -> list[dict]:
        """The updates that were not installed because the administrator rejected them: the KB number, Windows' name for it when the job saw it, the weaknesses it would have fixed, and
        the problems that were listed for it (with the site and a link) when it was rejected."""
        rej, by = self._kb_rejected(), {}
        for r in plan.get("held", []):
            by.setdefault(r["kb"], {"kb": r["kb"], "title": "", "cves": []})["cves"].append(r["cve"])
        for r in skipped:
            if r.get("kb"):
                by.setdefault(r["kb"], {"kb": r["kb"], "title": "", "cves": []})["title"] = r.get("title") or ""
        out = []
        for kb, e in sorted(by.items()):
            e["cves"] = sorted(set(e["cves"]))[:40]
            e["reasons"] = self._kb_rejected_view(rej[kb])["reasons"] if kb in rej else []
            out.append(e)
        return out[:50]

    def _job_write(self, t, jid, mode, launcher, job, step, skip=()):
        from .service import VulnError
        from .. import winjob
        name = t["name"]
        self._say(job, step, f"Putting the update job on the disk of “{name}”…", 18)
        items, ops = winjob.build(jid, mode, launcher, self._job_existing(t), skip)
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

    def _job_write_settled(self, t, jid, mode, launcher, job, step, skip=()):
        """Write the job; when the disk can only be read because Windows was not shut down completely (it was cut off, or switched off the hard way), start it once so Windows
        finishes what it was doing, let it shut down properly, and write again."""
        from .service import VulnError
        try:
            return self._job_write(t, jid, mode, launcher, job, step, skip)
        except VulnError as e:
            if not getattr(e, "not_writable", False):
                raise
        name = t["name"]
        job["log"].append(f"“{name}” was not shut down completely, so its disk cannot be changed from outside. Starting it once so Windows can finish and shut down properly.")
        self._check_cancel()
        self._run_guest(t, "00000000", job, step, settle=True)
        self._check_cancel()
        try:
            return self._job_write(t, jid, mode, launcher, job, step, skip)
        except VulnError as e:
            if getattr(e, "not_writable", False):
                raise VulnError(f"The disk of “{name}” is still marked as not shut down completely, even after Yado One started it once and switched it off. Restart it from the Start menu, switch it off, and try again. Nothing was installed.")
            raise

    def _run_guest(self, t, jid, job, step, settle=False) -> str:
        """Start the machine and wait until it switches itself off. 'off': it did. 'idle': nothing seemed to run (no sign of the job on its disk and the disk was nearly untouched
        for minutes), so it was asked to shut down. 'late': it ran out of time, was quiet, and was asked to shut down. 'running': it is still in the middle of its updates (it kept writing
        to its disk past the long limit, or it ignored the request to shut down): it is left running, never cut off and never frozen. A machine that is busy writing to its disk is never interrupted early."""
        from collections import deque
        from .service import VulnError
        c, vid, name = self.c, t["vid"], t["name"]
        self._hold(vid, name, "updating")
        c.runtime.last_exit = None
        c.open_vm(vid, _hold_ok=True)
        store = c._store(vid)
        t0 = self.now()
        seen, due, marks, logged = False, self.wait.get("settle_start", 240) if settle else self.wait.get("job_start", 900), deque(), -1
        window = 120 if settle else 300                                                       # a start only to let Windows finish: quiet disk for two minutes, and it is asked to shut down
        while True:
            c.reap()
            if not c.is_running(vid):
                le = getattr(c.runtime, "last_exit", None) or {}
                if le.get("vm") == vid and isinstance(le.get("code"), int) and le["code"] < 0:
                    raise VulnError(f"“{name}” was killed from outside in the middle of the update (signal {-le['code']}); the usual cause is that the server ran out of memory. "
                                    "Give the server more memory (or free some) and try again. Windows did not get to shut down, so Yado One starts it once and shuts it down properly before the next try.")
                return "off"
            now = self.now()
            waited = now - t0
            marks.append((now, getattr(store, "written", 0)))
            while len(marks) > 1 and marks[1][0] <= now - window:
                marks.popleft()
            mins = int(waited // 60)
            note = mins != logged and mins % 5 == 0                                       # the screen's line is renewed every second; the log keeps one line in five minutes, not thousands
            logged = mins if note else logged
            if settle:
                self._say(job, step, f"Starting “{name}” once so that Windows can finish what it was doing and shut down properly ({mins} min)…", min(30, 18 + mins), log=note)
            else:
                gb = getattr(store, "written", 0) / (1 << 30)
                self._say(job, step, f"Windows is starting and installing its updates inside “{name}” ({mins} min" + (f", {gb:.1f} GB written to its disk so far" if gb >= 0.05 else "") + "). "
                          "This cannot be cancelled once it has started.", min(85, 25 + int(waited // 90)), log=note)
            if not seen and waited >= due:
                due = waited + 60
                if self._job_seen(vid, jid):
                    seen = True
                elif marks[-1][1] - marks[0][1] < IDLE_BYTES:
                    self._ask_off(t, job, step)
                    return "idle"
            if waited >= self.wait["patch"]:
                busy = marks[-1][1] - marks[0][1] >= IDLE_BYTES                                  # still writing to its disk: Windows is working, so it is given more time
                if not busy:
                    try:
                        self._ask_off(t, job, step)
                    except VulnError:
                        return "running"                                                          # it ignored the request: in the middle of its updates, which must never be cut off
                    return "late"
                if waited >= self.wait.get("patch_max", self.wait["patch"] * 3):
                    return "running"                                                              # even the long limit is over: neither asked to shut down nor frozen, left to finish
            self.sleep(1)

    def _slow_note(self) -> str:
        """'' on a server that gives its machines hardware virtualization; otherwise one plain sentence, because Windows updates then take hours instead of minutes."""
        try:
            fast = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
        except OSError:
            return ""
        return "" if fast else ("This server has no usable hardware virtualization (the Home page says Slow mode), so Windows runs in software emulation and its updates can take several hours. "
                                "Yado One keeps waiting while Windows is busy.")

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
        more = f" Yado One itself is using {own / 2 ** 30:.1f} GB of it; restarting the Yado One service gives most of that back." if own > (1 << 30) else ""
        raise VulnError(f"The server has {avail / 2 ** 30:.1f} GB of free memory, and “{t['name']}” needs {need / 2 ** 30:.1f} GB while Windows updates (plus about half a GB for the server), "
                        f"so Linux would stop the machine in the middle of the update.{more} Free some memory, give the machine less memory in its settings, or add RAM to the server. Nothing was changed.")

    def _ask_off(self, t, job, step):
        from .service import VulnError
        self._say(job, step, f"Asking “{t['name']}” to shut down…")
        try:
            self.c.shutdown_active(t["vid"], timeout=self.wait["settle"] + 120, _hold_ok=True)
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
        skip = sorted(self._kb_rejected())                                                       # the updates the administrator rejected: the job leaves them out
        written, result, log, tried = False, None, "", []
        try:
            self._switch_off(t, job, step)
            self._enough_memory(t)
            if not dry:
                self._make_restore_point(t, opts, rec, job, step)
            self._journal_add(jid, t)
            slow = self._slow_note()
            if slow:
                job["log"].append(slow)
                rec["slow"] = True
            for launcher in order:
                self._check_cancel()
                written = True                                                                  # even a write that fails halfway has to be taken away again
                self._job_write_settled(t, jid, mode, launcher, job, step, skip)
                began = self.now()
                how = self._run_guest(t, jid, job, step)
                if how == "running":
                    rec["running"] = True
                    mins = int((self.now() - began) // 60)
                    job["log"].append(f"“{name}” was still installing its updates after {mins} minutes; Yado One stopped waiting and left it running.")
                    return False, (f"Windows was still installing its updates inside “{name}” after {mins // 60} h {mins % 60} min, so Yado One stopped waiting. Nothing was cut off, and the machine was left running: "
                                   "look at its screen. When Windows has finished and has switched the machine off by itself, Yado One takes the update job off its disk and checks it again on its own. "
                                   "Until then the weakness is still shown as open."), rep0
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
            rec["timing"] = winjob.timing(log, result)
            rec["offered"] = result["offered"][:100]
            rec["left_out"] = self._left_out(plan, result["skipped"])
            rec["installed"] = [{"n": r["title"] or r["kb"], "v": r["kb"]} for r in result["installed"]][:100]
            rec["failed"] = result["failed"][:100]
            if dry:
                n, k = len(result["offered"]), len(result["skipped"])
                rec["note"] = (f"Practice run: Windows says it would install {n} update{'s' if n != 1 else ''}" + (f" and leave out {k} you rejected" if k else "") + ". Nothing was installed." if n
                               else "Practice run: Windows says nothing is waiting to be installed" + (f" apart from {k} update{'s' if k != 1 else ''} you rejected" if k else "") + ". Nothing was installed.")
            self._say(job, step, "Checking that it worked…", 92)
            rep1 = self._read_disk(t, job, step)
            if result["reboot_pending"]:
                rec["restart_needed"] = True
            err = "" if result["ok"] else winjob.explain_error(result["error"] or "Windows Update reported a problem.")
            return result["ok"], err, rep1
        finally:
            clean = True
            if written:
                clean = c.maint.cold(vid) == "" and self._job_clean(t, jid, job)
            if clean:
                self._journal_drop(vid)                                                         # otherwise it stays noted, and is cleaned up as soon as the machine is off
            if was_awake and not rec.get("running"):                                           # the person had it open: give it back, freshly started
                try:
                    self._say(job, step, f"Starting “{name}” again…", 96)
                    c.open_vm(vid, _hold_ok=True)
                    rec["restarted"] = True
                except Exception as e:
                    job["log"].append(f"“{name}” could not be started again: {str(e)[:120]}")

    def _patch_machine(self, t, cves, opts, job) -> dict:
        from .service import Cancelled, VulnError
        vid, name, prior = t["vid"], t["name"], t["state"]
        was_awake = self.c.is_running(vid)
        rec = {"id": secrets.token_hex(4), "at": self.now(), "vid": vid, "name": name, "ok": False, "error": "", "steps": [], "results": [], "tally": {}, "restore_point": None, "restarted": False,
               "installed": [], "manual": [], "nofix": [], "note": "", "restart_needed": False, "how": "", "dry": False}
        step = self._step(job, f"Patching “{name}”")
        try:
            if t["private"]:
                raise VulnError("Belongs to one person; it cannot be patched from here.")
            how, rep0 = self._first_look(t, job, step)
            rec["how"] = how
            self.rematch()
            rules = self._ignores()
            before = self._mdoc(vid).get("findings", [])
            plan = P.build(rep0, before, cves, skip=lambda f: bool(self._ignored(rules, f["cve"], vid)), held=set(self._kb_rejected()))
            rec["manual"], rec["nofix"] = plan["manual"][:50], plan["nofix"][:50]
            rec["left_out"] = self._left_out(plan, [])
            if plan["empty"]:
                rec.update(ok=True, note=("Nothing was installed: you rejected the update that fixes this." if plan["held"] else "Nothing was left to install automatically."))
                self._end(step, True, rec["note"])
                return rec
            if how == "job":
                self._check_names(t, job, step)
                patch_ok, patch_err, rep1 = self._install_via_job(t, plan, rep0, opts, rec, job, step, was_awake)
            else:
                patch_ok, patch_err, rep1 = self._install_from_outside(t, plan, rep0, opts, rec, job, step, was_awake)
            self.rematch()
            rows = [] if rec.get("dry") else P.verify(before, self._mdoc(vid).get("findings", []), rep1, plan, patch_ok, patch_err)
            if prior == "suspended":
                rec["note"] = (rec["note"] + " " if rec["note"] else "") + "It was frozen. It is now switched off; opening it starts it fresh from its disk."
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
            why = str(e) if isinstance(e, VulnError) or type(e).__name__ in ("VMOSError", "VMLocked") else f"{type(e).__name__}: {str(e)[:160]}"
            rec["error"] = why
            self._fail(t, why)
            self._end(step, False, why)
        finally:
            if not was_awake and not rec.get("running"):                                       # one still in the middle of its updates is left running: freezing it would stall them
                self._settle(t, prior, job)
            self._release()
            self._put("history", ([rec] + self._get("history", []))[:80])
            self._audit("vuln.patch", vm=vid, ok=rec["ok"], how=rec["how"], dry_run=rec["dry"], fixed=rec["tally"].get("fixed", 0), restart=rec["tally"].get("restart", 0), restore_point=rec["restore_point"] or "", error=rec["error"][:120])
        return rec

    def _restart_outside(self, t, was, job, step):
        """Restart a machine from outside: ask it to shut down (the way its power button does), read its disk while it is off, and start it again."""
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
            was = self.c.is_running(vid)
            try:
                self._restart_outside(t, was, job, step)
            except Exception as e:
                self._end(step, False, str(e)[:200])
                raise
            finally:
                self._release()
            return {"ok": True}
        return self._start("restart", f"Restarting {t['name']}", work, {"vids": [vid]})
