"""The Public Preview: visitors try Yado One by joining with their own e-mail address (vmos/signup.py), kept apart from your real people, that you can switch on and off, reset, and collect
comments from. There is no shared password and no way to sign in without an e-mail address of your own: that access route was removed as a needless risk once e-mail sign-up existed.

What it is. A hidden person called **Preview**, made in the user portal when you turn the feature on from the Developers page. It is an ordinary person of an ordinary role (never an
administrator or auditor, so it has no console and no Developers page at all), with one difference: it is *hidden*. The Directory Services page (Users and groups) does not list it, and every
operator call that changes a person (change, delete, re-invite, bookmarks, provision, assign) answers "not found" for it. Only the Developers page manages it. Nobody signs in to this account
directly: its password is a throwaway nobody is ever told, and the portal's own sign-in route refuses it outright even so. It exists so that a machine can be given to one place, and so every
visitor who joins by e-mail is made with the same role.

Its machine. Preview is given no machine by its role. You give it one yourself, from the Machines page (**Assign to Preview**): an ordinary machine of yours, shared with every visitor who has
joined by e-mail, and *not* sealed under a key of its own. You can still open, back up and restore it; a visitor signs in at the portal and opens it there, and in their limited console they can
use it but never delete it, hand it to themselves or rotate its restore points. It also goes back to how it stood when it was given (disk, settings, restore points), on its own: once a day, and whenever a visitor's own time is over. **Take back** (Machines page)
ends both. A visitor may also make a machine of their own (core.create_for_visitor): small, with no network, one at a time, seen and used by that visitor alone, and switched off and deleted
MADE_MINUTES after it was made.

Turning it off signs everyone out and stops anyone joining or signing in; the account and the machines are kept, and turning it on again brings them back. **Revert all Previewer changes** signs
everyone out and deletes the machines only a visitor could open (the ones made by a visitor, if any are still kept from before this was locked down). Nothing of yours is touched: a machine you
gave it, a machine somebody else can also open, and the comments are kept.

The comments visitors leave (the **Leave Comments / Recommend Improvements** window on the Home page) are kept in the encrypted index, newest first, and read and deleted on the Developers page.
They are plain text, never markup; length, how often one person may send, and how many are kept are all limited so a public sign-in cannot fill the vault.

The visitor log (table `preview_visits`) holds one line for each successful sign-in as Preview: when, the visitor's real address and the place Cloudflare gave for it (`vmos/visitor.py`; nothing is sent to
any other company). Each comment carries the same address and place. The log and the comments are saved as CSV files and deleted from the Developers page; a revert and turning the
Preview off leave the log alone, and it keeps the newest MAX_VISITS lines.
"""
from __future__ import annotations

import re
import contextvars
import json
import threading
import time
import uuid

from .accounts import make_password
from .crypto import PolicyError
from .fetcher import VISITOR_MAX_ISO
from .limits import Limiter
from .visitor import csv_bytes


PREVIEW_CTX: contextvars.ContextVar[str] = contextvars.ContextVar("yado_preview", default="")     # for the length of one request from a visitor's console: that visitor's person id; otherwise empty
MAX_GB, MAX_MEM, MAX_CPUS = 16.0, 2048, 2                           # the size of a machine it makes
MADE_MINUTES = 30                                                  # a machine a visitor makes is switched off and deleted this long after it was made (and at once when their session ends)
MAX_MADE, MAX_MADE_ALL = 1, 8                                      # how many such machines one visitor, and all visitors together, may have at once
OWN_MEM = 4096                                                     # memory of a machine a visitor makes: enough for a live desktop
MADE_PER_HOUR = 6                                                  # and how many one visitor may make in an hour
NOT_ALLOWED = "This Action is Not Allowed"                        # what the Preview sign-in is told when it tries anything that belongs to an administrator
RESET_HOURS = 24                                                  # a machine given to Preview goes back to how it was when it was given, at least this often (and when a visitor's time is over: signup.expire_stale)


class PreviewError(PolicyError):                                   # a PolicyError, so the web API answers it as a plain 400 with this message
    pass


NAME = "Preview"
KINDS = ("comment", "idea")                                         # what the window offers: a comment, or an improvement to recommend
MAX_BODY, MAX_NAME, MAX_NOTES = 2000, 80, 500
MAX_VISITS = 5000                                                   # sign-ins kept in the visitor log; the oldest go first
SHOWN_VISITS = 100                                                  # how many the Developers page lists (the downloaded file has them all)
GAP_S, PER_HOUR = 5, 12                                             # one sender: at least this long between two, and no more than this many in an hour
CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u2028\u2029\u202a-\u202e\u2066-\u2069]")      # control and direction-changing characters; line breaks are kept


def clean(text: str, limit: int, lines: bool = True) -> str:
    t = CTRL.sub("", str(text or "")).replace("\r\n", "\n").replace("\r", "\n")
    if not lines:
        t = " ".join(t.split())
    return t.strip()[:limit]


class Visitor:
    """The machines one visitor may see and use: what previewgate.py asks about."""

    def __init__(self, pv, uid: str):
        self.pv, self.uid = pv, uid

    def own_ids(self) -> set[str]:
        return self.pv.own_ids(self.uid)

    def owns(self, vid: str) -> bool:
        return self.pv.owns(vid, self.uid)

    def made(self, vid: str) -> bool:
        return vid in self.pv.made_by(self.uid)

    def downloading(self, jid: str) -> bool:
        return any(j["id"] == jid and j["by"] == self.uid for j in self.pv.c.downloads.list()) if self.uid else False


class Previewer:
    def __init__(self, core, clock=time.time):
        self.c, self.now = core, clock
        self.mu = threading.RLock()
        self._sent: dict[str, list[float]] = {}
        self.lim = Limiter(lambda: self.now())
        self._stuck: set[str] = set()                                    # machines whose deletion failed and was written down once

    # ---- the account ---------------------------------------------------------------------------------------------------------------
    def _kv(self, k, d=""):
        return self.c.index.kv_get("preview:" + k, d)

    def _set(self, k, v):
        self.c.index.kv_set("preview:" + k, v)

    def uid(self) -> str:
        """The Preview person's id, or '' when there is none (never made, or deleted by hand from the database)."""
        uid = self._kv("uid")
        if not uid or not self.c.accounts:
            return ""
        try:
            return uid if self.c.accounts.get(uid)["hidden"] else ""
        except KeyError:
            return ""

    def enabled(self) -> bool:
        """On means: the account exists, and visitors (e-mail members) are let in."""
        return bool(self.c.accounts) and self._kv("on") == "1" and bool(self.uid())

    def role(self) -> str:
        """The role the Preview person has now, or ''."""
        uid = self.uid()
        try:
            return self.c.accounts.get(uid)["role"] if uid else ""
        except KeyError:
            return ""

    def is_preview(self, uid) -> bool:
        """The Preview sign-in itself, and the visitors who joined by e-mail (members): all of them get the same limited console and nothing else."""
        if not uid or self.c.index is None:
            return False
        return uid == self.uid() or uid in self.members()

    # ---- members: visitors who joined with their own e-mail address (vmos/signup.py) ------------------------------------------------------
    def members(self) -> dict:
        """{person id: {"email", "at"}}. Read often (every request), so it is parsed only when the stored text changes."""
        raw = self._kv("members", "") if self.c.index is not None else ""
        if raw != getattr(self, "_mraw", None):
            try:
                d = json.loads(raw or "{}")
            except ValueError:
                d = {}
            self._mraw, self._mval = raw, d if isinstance(d, dict) else {}
        return self._mval

    def add_member(self, uid: str, email: str):
        with self.mu:
            d = dict(self.members())
            d[uid] = {"email": email, "at": self.now()}
            self._set("members", json.dumps(d))

    def drop_member(self, uid: str):
        with self.mu:
            d = dict(self.members())
            d.pop(uid, None)
            self._set("members", json.dumps(d))

    def end_member_sessions(self) -> int:
        return sum(self.end_sessions(u) for u in list(self.members()))

    def _need_open(self):
        if not self.c.vault.unlocked or self.c.accounts is None or self.c.index is None:
            raise PreviewError("Yado One is locked. Unlock it first.")

    def roles(self) -> list[dict]:
        """The roles the Preview person can have: ordinary people only. Never one that can run the system or read the audit log."""
        out = []
        for r in self.c.accounts.roles():
            if r["kind"] == "user":
                gets = {"template": "a copy of its template machine", "kiosk": "a browser-only machine"}.get(r["machine"], "no machine of its own")
                out.append({"name": r["name"], "label": r["label"], "gets": gets})
        return out

    def _role_ok(self, role: str) -> str:
        try:
            r = self.c.accounts.role(role)
        except PolicyError:
            raise PreviewError("There is no such role.") from None
        if r["kind"] != "user":
            raise PreviewError("The Preview person can only have an ordinary role, never one that can run the system or read the audit log.")
        return r["name"]

    def _machines(self, uid: str) -> list[dict]:
        ac, names = self.c.accounts, {v["id"]: v for v in self.c.index.vms()}
        out = [{"id": r["vm_id"], "name": names[r["vm_id"]]["name"], "state": names[r["vm_id"]]["state"], "alone": ac.holders(r["vm_id"]) == [uid]}
               for r in self.c.index.q("SELECT vm_id FROM keywraps WHERE subject=?", "u:" + uid) if r["vm_id"] in names]
        have = {m["id"] for m in out}
        out += [{"id": i, "name": names[i]["name"], "state": names[i]["state"], "alone": True, "until": self.until(i), "by": self.maker(i)} for i in self.made() if i not in have]       # made by a visitor
        have |= {m["id"] for m in out}
        out += [{"id": i, "name": names[i]["name"], "state": names[i]["state"], "alone": False, "given": True, "held": self.held(i)} for i in self.given() if i not in have and i in names]      # yours, shared with it
        return out

    # ---- machines a visitor made: that visitor's alone, and gone MADE_MINUTES after they were made -----------------------------------------------------
    def _made(self) -> dict:
        """{machine id: {"by": the visitor's person id, "until": when it goes}}. (The older form, a plain list with nobody's name on it, reads as machines whose time is over.)"""
        try:
            d = json.loads(self._kv("made", "{}") or "{}")
        except ValueError:
            d = {}
        if isinstance(d, list):
            d = {i: {"by": "", "until": 0} for i in d}
        have = {v["id"] for v in self.c.index.vms()}
        return {i: m for i, m in d.items() if i in have}

    def made(self) -> list[str]:
        return list(self._made())

    def made_by(self, uid: str) -> set[str]:
        """The machines this visitor may still use. From the second its time is over a machine is out of reach, even if deleting it takes a moment."""
        now = self.now()
        return {i for i, m in self._made().items() if uid and m.get("by") == uid and m.get("until", 0) > now}

    def until(self, vid: str) -> float:
        return float(self._made().get(vid, {}).get("until", 0))

    def maker(self, vid: str) -> str:
        """The e-mail address of the visitor who made it, for the administrator."""
        return (self.members().get(self._made().get(vid, {}).get("by", "")) or {}).get("email", "")

    def mark_made(self, vid: str, uid: str):
        with self.mu:
            self._set("made", json.dumps({**self._made(), vid: {"by": uid, "until": self.now() + MADE_MINUTES * 60}}))
            self.c.index.save()

    def expire_made(self):
        """Switch off and delete every machine a visitor made whose time is over, or whose visitor is gone. Runs every few seconds on a thread of its own (core._visitor_machines)."""
        if not self.c.index or not self.c.vault.unlocked:
            return
        now, people = self.now(), self.members()
        off = not self.enabled()
        self.c.downloads.tidy_visitors(lambda by: off or by not in people, MADE_MINUTES * 60)
        full = self.c.disk_status()["block"]                                 # the server's drive is nearly full: what strangers put on it goes first
        for vid, m in self._made().items():
            if m.get("until", 0) > now and m.get("by") in people and not full:
                continue
            if vid in self.c._cloning or (self.c._rolling.get(vid) or {}).get("status") == "running":
                continue                                                     # its disc is still being copied in, or its disk rolled back: a moment later
            try:
                self.c._purge_vm(vid)
                self._stuck.discard(vid)
                self.c.audit.log("preview.made_deleted", vm=vid, why="time" if m.get("until", 0) <= now else "disk full" if full else "visitor gone")
            except Exception as e:
                if vid not in self._stuck:
                    self._stuck.add(vid)
                    self.c.audit.log("preview.made_delete_failed", vm=vid, why=str(e)[:160])

    def scrub(self, uid: str):
        """A visitor's session has ended (they left the site or closed the browser): delete every machine they made and every download they started, even if their time was not up, so nothing of
        theirs is left on the server. Machines the administrator gave to Preview (shared) are never touched; their own comments are kept as feedback."""
        if not uid or not self.c.index or not self.c.vault.unlocked:
            return
        mine = [vid for vid, m in self._made().items() if m.get("by") == uid]
        for vid in mine:
            try:
                self.c._purge_vm(vid)
                self._stuck.discard(vid)
                self.c.audit.log("preview.made_deleted", vm=vid, why="visitor left")
            except Exception:
                pass
        if mine:
            with self.mu:
                self._set("made", json.dumps({k: v for k, v in self._made().items() if k not in mine}))
                self.c.index.save()
        try:
            self.c.downloads.tidy_visitors(lambda by: by == uid, 0)      # stop and forget their downloads, and delete any installer file left behind
        except Exception:
            pass

    def given(self) -> list[str]:
        """The machines the administrator has given to Preview (Machines page, Assign to Preview): the administrator's own, shared with it, not sealed."""
        try:
            ids = json.loads(self._kv("given", "[]") or "[]")
        except ValueError:
            ids = []
        have = {v["id"] for v in self.c.index.vms()}
        return [i for i in ids if i in have]

    def is_given(self, vid: str) -> bool:
        return vid in self.given()

    def give(self, vid: str):
        """Share one of the administrator's machines with Preview (the checks on the machine itself are core.give_to_preview's)."""
        if not self.uid():
            raise PreviewError("Make the Preview person first: turn the Public Preview on from the Developers page.")
        with self.mu:
            ids = self.given()
            if vid not in ids:
                ids.append(vid)
            self._set("given", json.dumps(ids))
            self.c.index.save()
        self.c.audit.log("preview.given", vm=vid)

    def ungive(self, vid: str):
        with self.mu:
            self._set("given", json.dumps([i for i in self.given() if i != vid]))
        self.clear_reset(vid)

    def take(self, vid: str) -> int:
        """Take a machine back. Whoever is signed in as Preview is signed out (that freezes the machine if it was awake). Returns how many were signed out."""
        uid = self.uid()
        if vid not in self.given():
            raise PreviewError("That machine is not one Preview was given.")
        n = (self.end_sessions(uid) if uid else 0) + self.end_member_sessions()      # the portal's lock is never taken while holding the core's
        self.ungive(vid)
        self.c.audit.log("preview.taken_back", vm=vid, signed_out=n)
        return n

    # ---- resetting a given machine on a schedule, so visitors never build on what an earlier one left behind --------------------------------------
    def reset_point(self, vid: str) -> str:
        return self._kv(f"resetpoint:{vid}")

    def last_reset(self, vid: str) -> float:
        try:
            return float(self._kv(f"lastreset:{vid}", "0") or 0)
        except ValueError:
            return 0.0

    def mark_given_baseline(self, vid: str, sid: str):
        """Called once, right after a machine is given: sid is the restore point to go back to every RESET_HOURS from now on."""
        with self.mu:
            self._set(f"resetpoint:{vid}", sid)
            self._set(f"lastreset:{vid}", str(self.now()))
            self._remember(vid)
            self.c.index.save()

    def _remember(self, vid: str):
        """What a reset puts back besides the disk: the machine's settings and its start-up (firmware) memory. The restore points there are now are the administrator's: visitors never see them."""
        self._set(f"settings:{vid}", json.dumps(self.c.vm_settings(vid)))
        self.c.keep_nvram(vid)
        self.hide_points(vid)

    def _json(self, k, d):
        try:
            v = json.loads(self._kv(k) or "null")
        except ValueError:
            v = None
        return v if isinstance(v, type(d)) else d

    def settings(self, vid: str) -> dict:
        return self._json(f"settings:{vid}", {})

    def change_settings(self, vid: str, changed: dict):
        """The administrator changed these settings of a given machine: that is how it is from now on, and a reset keeps it."""
        with self.mu:
            self._set(f"settings:{vid}", json.dumps({**(self.settings(vid) or self.c.vm_settings(vid)), **changed}))

    def hide_points(self, vid: str):
        base = self.reset_point(vid)
        self._set(f"old:{vid}", json.dumps([s["id"] for s in self.c.snapshots(vid) if s["id"] != base]))

    def hidden_points(self, vid: str) -> set[str]:
        """Restore points a visitor may neither see nor go back to: the administrator's own from before, and any kept from before the last reset."""
        return set(self._json(f"old:{vid}", []))

    def held(self, vid: str) -> str:
        """Why visitors cannot use this machine just now ('' when they can): it is being reset, or its last reset did not work, so it may still hold what an earlier visitor left."""
        return self._kv(f"held:{vid}")

    def _hold(self, vid: str, why: str, event: str = ""):
        if self.held(vid) == why:
            return
        self._set(f"held:{vid}", why)
        self.c.index.save()
        if event:
            self.c.audit.log(event, vm=vid, why=why[:160])

    def reset_soon(self):
        """A visitor's time is over: every given machine is due now, whatever the clock says."""
        with self.mu:
            for vid in self.given():
                if self.reset_point(vid):
                    self._set(f"lastreset:{vid}", "0")

    def clear_reset(self, vid: str):
        """Called when a machine is taken back: it is no longer reset on a schedule. The restore point itself is left alone."""
        with self.mu:
            for k in ("resetpoint", "lastreset", "settings", "old", "held"):
                self.c.index.kv_del(f"preview:{k}:{vid}")
            self.c.index.save()

    def due_for_reset(self) -> list[str]:
        now = self.now()
        return [vid for vid in self.given() if self.reset_point(vid) and now - self.last_reset(vid) >= RESET_HOURS * 3600]

    def tick(self):
        """Puts every overdue given machine back to how it was given (core.reset_given), stopping it first if it is awake. One machine's trouble never stops the others and is never raised to
        whoever runs the scheduler: that machine is closed to visitors (held) until a later try works, so nobody is ever handed what an earlier visitor left. A machine whose clean restore point
        is damaged or gone stays closed until the administrator takes it back and gives it again."""
        if not self.c.index or not self.c.vault.unlocked:
            return
        self._drop_phones()                                                  # the phone app is not part of the Public Preview: any phone a visitor paired before it was closed goes
        for vid in self.given():
            if not self.reset_point(vid):
                self._hold(vid, "It has no clean restore point to go back to. Take it back, then give it again.", "preview.auto_reset_failed")
            elif not self.settings(vid):                                     # given before resets covered settings: as it is now is how it stays
                self._remember(vid)
                self.c.index.save()
        for vid in self.due_for_reset():
            was = self.held(vid)
            try:
                if not was:
                    self._hold(vid, "It is being put back to a clean copy.")
                self.c.reset_given(vid, self.reset_point(vid), self.settings(vid))
                self.hide_points(vid)
                self._set(f"lastreset:{vid}", str(self.now()))
                self.c.index.kv_del(f"preview:held:{vid}")
                self.c.index.save()
                self.c.audit.log("preview.auto_reset", vm=vid)
            except Exception as e:
                try:
                    self._hold(vid, "Its last reset did not work: " + (str(e) or e.__class__.__name__)[:200], "preview.auto_reset_failed")
                except Exception:
                    pass

    def own_ids(self, uid: str = "") -> set[str]:
        """The machines this visitor may use: the ones the administrator gave to the Preview (every visitor shares those), and the ones this visitor made. Never another visitor's."""
        return set(self.given()) | self.made_by(uid)

    def owns(self, vid: str, uid: str = "") -> bool:
        """May this visitor use this machine now? Not while it is held (being reset, or not reset properly)."""
        return vid in self.own_ids(uid) and not self.held(vid)

    def view(self, uid: str):
        return Visitor(self, uid)

    def room_for_one_more(self, uid: str):
        coming = self.c.downloads.active_by()                                 # a download that has not ended is a machine that is on its way
        if uid in coming:
            raise PreviewError("Your machine is still being downloaded. You can have one of your own at a time: wait for it, or cancel the download on the Machines page.")
        made = [m.get("by") for m in self._made().values()]
        if made.count(uid) >= MAX_MADE:
            raise PreviewError("In the Public Preview you can have one machine of your own at a time. Delete it first, or wait until its time is over.")
        if len(made) + len(coming) >= MAX_MADE_ALL:
            raise PreviewError(f"Other visitors are using all the room there is for new machines. Each one is deleted after {MADE_MINUTES} minutes, so please try again shortly.")

    def limit_new(self, size_gb, mem_mb, cpus, iso):
        """The size of a machine a visitor makes. Returns (size_gb, mem_mb, cpus)."""
        if iso:
            from . import fetcher
            if not str(iso).lower().endswith(".iso"):
                raise PreviewError("In the Public Preview a new machine starts from an installer disc in the library, or empty.")
            if fetcher.is_windows_disc(iso):
                raise PreviewError("A Windows machine needs 64 GB and 4 GB of memory, which is more than the Public Preview allows. Try a Linux one.")
        return min(float(size_gb), MAX_GB), min(int(mem_mb), OWN_MEM), min(int(cpus), MAX_CPUS)

    def check_rate(self, uid: str):
        if not self.lim.allow(f"make:{uid}", MADE_PER_HOUR, 3600):
            raise PreviewError("You have made several machines in the last hour. Please try again later.")

    @staticmethod
    def why_not(entry: dict) -> str:
        """Why a visitor cannot pick this system at all (it is greyed out), or '' when they can. Windows is NOT barred here -- a visitor may look through it and reach the download step, where preview_block explains it (so visitors can see Yado One is not Linux-only). Kali is a security toolkit and stays off the Public Preview."""
        fam = entry.get("family")
        if fam == "kali":
            return "Kali is a security-testing toolkit and is not offered in the Public Preview."
        if fam == "custom" or (entry.get("guided") and fam != "windows"):
            return "Your own links are not part of the Public Preview."
        if entry.get("size", 0) > VISITOR_MAX_ISO:
            return f"Larger than the {VISITOR_MAX_ISO >> 30} GB the Public Preview allows."
        return ""

    @staticmethod
    def preview_block(entry: dict) -> str:
        """A system a visitor may select and look through, but cannot actually run in the Public Preview: the download step shows this as a warning instead of starting the download. Windows is shown (not greyed) so visitors see Yado One is not Linux-only, but the shared Preview cannot give it the memory and disk it needs."""
        if entry.get("family") == "windows":
            return "Windows is not available in the Public Preview due to server resource constraints. It installs and runs normally on your own Yado One server."
        return ""

    @staticmethod
    def needs_net(entry: dict) -> bool:
        """Does its installer fetch the system over the network? (A visitor's machine has none.)"""
        s = f"{entry.get('edition', '')} {str(entry.get('url', '')).rsplit('/', 1)[-1]}".lower()
        return entry.get("family") == "arch" or bool(re.search(r"net[-_ ]?inst|netboot|network|everything|(^|[-_ ])net([-_ .]|$)|[-_ ]boot[-_ .]|mini\.iso", s))

    def catalog_for(self, snap: dict) -> dict:
        """The list of systems as a visitor sees it: what they cannot have says why, and what will not install without a network says so."""
        return {**snap, "entries": {k: [{**e, "no": self.why_not(e), "net": self.needs_net(e), "block": self.preview_block(e)} for e in v] for k, v in snap.get("entries", {}).items()}}

    def is_windows_template(self, tid: str) -> bool:
        """A Windows template is auto-offered to Preview visitors: a current template whose machine uses the Windows "compat" profile (or carries the Windows drivers-disc flag)."""
        c = self.c
        row = c.index.q("SELECT v.profile FROM templates t JOIN vms v ON v.id=t.vm_id WHERE t.vm_id=?", tid)
        return bool(row) and (row[0]["profile"] == "compat" or bool(c.index.kv_get(f"drivers:{tid}")))

    def make_from_template(self, uid: str, tid: str, name: str) -> dict:
        """A visitor makes their own machine from an auto-offered Windows template (a quick copy, no install). It becomes their one machine and auto-deletes in MADE_MINUTES."""
        if not self.enabled() or uid not in self.members():
            raise PreviewError(NOT_ALLOWED)
        if not self.is_windows_template(tid):
            raise PreviewError("That template is not available in the Public Preview.")
        return self.c.make_machine_for_visitor(uid, tid, name)

    def start_download(self, uid: str, entry: dict, name: str, size_gb, mem_mb, cpus, profile) -> dict:
        """A visitor makes a machine by downloading a system from the list. The clock of MADE_MINUTES starts when the machine is ready, not while it downloads."""
        c = self.c
        if not self.enabled() or uid not in self.members():
            raise PreviewError(NOT_ALLOWED)
        if why := self.why_not(entry):
            raise PreviewError(why)
        if block := self.preview_block(entry):                              # Windows: selectable and browsable, but the Public Preview cannot actually run it
            raise PreviewError(block)
        size_gb, mem_mb, cpus = self.limit_new(size_gb, mem_mb, cpus, None)
        with c.mu:                                                          # the count and the start in one go: two requests at once still make one machine
            self.room_for_one_more(uid)
            c._guard_disk("A new machine", int(size_gb * (1 << 30)))
            self.check_rate(uid)
            job = c.downloads.start(entry, name.strip() or "My machine", size_gb, mem_mb, cpus, profile, internet=False, by=uid)
        c.audit.log("preview.download", actor=uid, title=job["title"])
        return job

    def _sessions(self, uid: str) -> list:
        p = self.c.portal
        return [s for s in list(p.sessions.values()) if s.uid == uid] if p else []

    def end_sessions(self, uid: str) -> int:
        n = 0
        for s in self._sessions(uid):
            if self.c.portal.end_by_sid(s.sid):
                n += 1
        return n

    def status(self) -> dict:
        self._need_open()
        uid = self.uid()
        out = {"on": self.enabled(), "exists": bool(uid), "name": NAME, "roles": self.roles(), "role": "", "sessions": 0, "machines": [], "provision": None,
               "reverted": float(self._kv("reverted", "0") or 0), "comments": self.notes(), "total": self.count(), "visits": self.visit_summary()}
        if uid:
            u = self.c.accounts.get(uid)
            pv = self.c.provisions.get(uid)
            sessions = len(self._sessions(uid)) + sum(len(self._sessions(m)) for m in self.members())    # every visitor signed in now, not just this hidden account itself (nobody signs in as it any more)
            out.update(role=u["role"], sessions=sessions, machines=self._machines(uid),
                       provision={k: pv[k] for k in ("status", "pct", "error")} if pv else None)
        return out

    def _make(self, role: str) -> str:
        """Makes the hidden Preview person. Nobody signs in to it directly (see is_preview and portal_login in api.py): it exists only so machines can be given to it and so visitors who join by
        e-mail share its role, so its password is a throwaway nobody is ever told, chosen here and not accepted from anyone."""
        ac = self.c.accounts
        if ac.by_name(NAME):
            raise PreviewError("There is already a person called Preview. Rename or delete that one first, then turn this on.")
        try:
            u = ac.create(NAME, make_password(), role, hidden=True)
        except PolicyError as e:
            raise PreviewError(str(e)) from None
        self._set("uid", u["id"])
        return u["id"]

    def enable(self, role: str = "") -> dict:
        """Turn the Public Preview on: the hidden Preview person is made the first time. Visitors only get in with their own e-mail address (vmos/signup.py); there is no password to choose here
        any more and no way to sign in to this account directly."""
        self._need_open()
        with self.mu, self.c.mu:
            uid = self.uid()
            if not uid:
                role = self._role_ok(role or "user")
                uid = self._make(role)
            else:
                if role and role != self.c.accounts.get(uid)["role"]:
                    self.c.accounts.set_role(uid, self._role_ok(role))
                self.c.accounts.set_disabled(uid, False)
            self._set("on", "1")
            self._set("role", self.c.accounts.get(uid)["role"])
            self.c.index.save()
            self.c.audit.log("preview.on", user=NAME, role=self._kv("role"))
        return {"note": ""}

    def disable(self) -> dict:
        """Turn it off: everyone is signed out and the account cannot sign in. The account and its machine stay."""
        self._need_open()
        uid = self.uid()
        with self.mu, self.c.mu:
            if uid:
                self.c.accounts.set_disabled(uid, True)
            self._set("on", "0")
            self.c.index.save()
        n = (self.end_sessions(uid) if uid else 0) + self.end_member_sessions()      # the portal's lock is never taken while holding the core's (the portal takes them the other way round)
        self.c.audit.log("preview.off", user=NAME, signed_out=n)
        return {"signed_out": n}

    def _wipe(self, uid: str) -> int:
        """Delete the machines only the Preview person can open (the core's lock is held; everyone is already signed out). Returns how many went."""
        gone = 0
        for m in self._machines(uid):
            if not m["alone"]:
                continue                                              # somebody else can open it too: it is not Preview's to delete
            self.c._not_busy(m["id"])
            self.c._purge_vm(m["id"])
            gone += 1
        self.c.provisions.pop(uid, None)
        self._set("made", "{}")
        return gone

    def _drop_phones(self):
        """The QR codes and phones it paired go too (outside the core's lock: the firewall is told)."""
        ph = self.c.phone
        if ph:
            try:
                if ph.has_owned("preview"):
                    ph.drop_owned("preview")
            except Exception:
                pass

    def revert(self) -> dict:
        """Undo everything visitors did: the Preview person is put back as it was made. Comments are not touched."""
        self._need_open()
        uid = self.uid()
        if not uid:
            raise PreviewError("The Preview person has not been made yet.")
        self.end_sessions(uid)
        self.end_member_sessions()
        self.c.downloads.tidy_visitors(lambda by: True, 0)
        with self.mu, self.c.mu:
            gone = self._wipe(uid)
            ac, on = self.c.accounts, self._kv("on") == "1"
            role = self._kv("role") or ac.get(uid)["role"]
            if role != ac.get(uid)["role"]:
                ac.set_role(uid, self._role_ok(role))
            ac.set_disabled(uid, not on)
            r = ac.role(ac.get(uid)["role"])
            if r["machine"] == "kiosk":
                ac.set_sites(uid, r["sites"])
            self._set("reverted", self.now())
            self.c.index.save()
            self.c.audit.log("preview.reverted", user=NAME, machines_deleted=gone)
        self._drop_phones()
        return {"deleted": gone, "note": ""}

    # ---- comments ------------------------------------------------------------------------------------------------------------------
    def count(self) -> int:
        return self.c.index.q("SELECT COUNT(*) n FROM preview_notes")[0]["n"]

    def notes(self, limit: int = 300) -> list[dict]:
        return self.c.index.q("SELECT id, created, kind, name, who, body, ip, place, page FROM preview_notes ORDER BY created DESC, rowid DESC LIMIT ?", limit)

    def add_note(self, who: str, kind: str, body: str, name: str = "", key: str = "", ip: str = "", place: str = "", page: str = "") -> dict:
        """One comment from a signed-in visitor. who: the sender's sign-in name. key: what the rate limit is counted on (one sign-in session), the name when it is not given.
        ip, place: where the request came from (visitor.who), kept with the comment."""
        self._need_open()
        if not self.enabled():
            raise PreviewError("The Public Preview is not switched on.")
        kind = kind if kind in KINDS else "comment"
        body, name = clean(body, MAX_BODY), clean(name, MAX_NAME, lines=False)
        if not body:
            raise PreviewError("Write something first.")
        with self.mu:
            now = self.now()
            key = key or who
            sent = self._sent[key] = [t for t in self._sent.get(key, []) if now - t < 3600]
            if sent and now - sent[-1] < GAP_S:
                raise PreviewError("One moment, then send it again.")
            if len(sent) >= PER_HOUR:
                raise PreviewError("That is a lot of comments for one hour. Please try again later.")
            if self.count() >= MAX_NOTES:
                raise PreviewError("The comments box is full right now. Please try again later.")
            nid = uuid.uuid4().hex[:12]
            self.c.index.x("INSERT INTO preview_notes(id,created,kind,name,who,body,ip,place,page) VALUES(?,?,?,?,?,?,?,?,?)", nid, now, kind, name, clean(who, 40, lines=False), body,
                           clean(ip, 64, lines=False), clean(place, 120, lines=False), clean(page, 80, lines=False))
            self.c.index.save()
            sent.append(now)
        self.c.audit.log("preview.comment", kind=kind, length=len(body))
        return {"ok": True}

    def delete_note(self, nid: str) -> int:
        self._need_open()
        with self.mu:
            n = self.c.index.x("DELETE FROM preview_notes WHERE id=?", nid).rowcount
            self.c.index.save()
        if n:
            self.c.audit.log("preview.comment_deleted", count=n)
        return n

    def delete_all_notes(self) -> int:
        self._need_open()
        with self.mu:
            n = self.c.index.x("DELETE FROM preview_notes").rowcount
            self.c.index.save()
        if n:
            self.c.audit.log("preview.comment_deleted", count=n)
        return n

    def notes_csv(self) -> tuple[bytes, str]:
        """Every comment as a spreadsheet file (newest first) and the name to give it."""
        self._need_open()
        rows = self.c.index.q("SELECT created, kind, name, who, ip, place, page, body FROM preview_notes ORDER BY created DESC, rowid DESC")
        data = csv_bytes(["Date and time (UTC)", "Type", "Name given", "Signed in as", "IP address", "Location", "Page", "Comment"],
                         [[self._utc(r["created"]), r["kind"], r["name"], r["who"], r["ip"], r["place"], r["page"], r["body"]] for r in rows])
        return data, f"Yado-One-Preview-comments-{self._utc(self.now())[:10]}.csv"

    # ---- the visitor log: one line for each time somebody signed in as Preview -----------------------------------------------------------
    @staticmethod
    def _utc(ts: float) -> str:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(float(ts or 0)))

    def record_visit(self, ip: str, place: str, who: str = NAME, at: float | None = None) -> None:
        """A successful sign-in as Preview: when, from which address, and the place Cloudflare gave for it (visitor.who). The oldest lines go once there are MAX_VISITS."""
        self._need_open()
        with self.mu:
            self.c.index.x("INSERT INTO preview_visits(id,at,ip,place,who) VALUES(?,?,?,?,?)", uuid.uuid4().hex[:12], float(at if at is not None else self.now()),
                           clean(ip, 64, lines=False), clean(place, 120, lines=False), clean(who, 40, lines=False))
            n = self.c.index.q("SELECT COUNT(*) n FROM preview_visits")[0]["n"]
            if n > MAX_VISITS:
                self.c.index.x("DELETE FROM preview_visits WHERE id IN (SELECT id FROM preview_visits ORDER BY at ASC, rowid ASC LIMIT ?)", n - MAX_VISITS)
            self.c.index.save()

    def visit_summary(self, limit: int = SHOWN_VISITS) -> dict:
        """What the Developers page shows: how many different addresses have signed in, how many sign-ins in all, the latest one, and the newest lines."""
        q = self.c.index.q
        a = q("SELECT COUNT(*) n, COUNT(DISTINCT CASE WHEN ip != '' THEN ip END) u, MAX(at) last FROM preview_visits")[0]
        return {"unique": a["u"] or 0, "signins": a["n"] or 0, "last": a["last"] or 0,
                "items": q("SELECT id, at, ip, place, who FROM preview_visits ORDER BY at DESC, rowid DESC LIMIT ?", limit)}

    def visits_csv(self) -> tuple[bytes, str]:
        """The whole visitor log as a spreadsheet file (newest first) and the name to give it."""
        self._need_open()
        rows = self.c.index.q("SELECT at, ip, place, who FROM preview_visits ORDER BY at DESC, rowid DESC")
        data = csv_bytes(["Date and time (UTC)", "IP address", "Location", "Signed in as"], [[self._utc(r["at"]), r["ip"], r["place"], r["who"]] for r in rows])
        return data, f"Yado-One-Preview-visitors-{self._utc(self.now())[:10]}.csv"

    def delete_visit(self, vid: str) -> int:
        self._need_open()
        with self.mu:
            n = self.c.index.x("DELETE FROM preview_visits WHERE id=?", vid).rowcount
            self.c.index.save()
        if n:
            self.c.audit.log("preview.visits_deleted", count=n)
        return n

    def delete_all_visits(self) -> int:
        self._need_open()
        with self.mu:
            n = self.c.index.x("DELETE FROM preview_visits").rowcount
            self.c.index.save()
        if n:
            self.c.audit.log("preview.visits_deleted", count=n)
        return n
