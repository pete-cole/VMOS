"""Domain accounts and domain-bound machines: which VMOS machine is a computer of the domain, and which domain user may reach which machine through the portal.

A machine is BOUND to the domain when it is a computer that has joined it. VMOS binds it by itself when a machine's name is the name of a joined computer, and the
administrator can bind or unbind one by hand. From then on:

  * the only people who can be given that machine are domain users made in the Directory (Users and groups). It cannot be handed to a local account, and it is never
    sealed under one person's key: the people who run VMOS can still reach every machine from the admin console, and use a domain administrator account to sign in to
    the domain on it;
  * a domain user signs in to the portal with their domain name and password. VMOS checks them with the directory (the password is never kept), and then shows them the
    machine they were given, to sign in to the domain on.

Everything here is kept in the vault's index, so it is encrypted at rest and goes with the backups. Changing any of it needs the administrator's password and is written to
the audit log.
"""
from __future__ import annotations

import json
import re
import threading
import time

from .accounts import LoginError, Throttled
from .core import SELFTEST_NAME, VMOSError

KEY = "domain:access"
RE_SAM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$")
HELD_BACK = {"administrator", "krbtgt", "guest"}               # the accounts that run the domain are not for the portal: administrators use the admin console
CHANGE = "The password has to be changed first, on a computer of the domain. Sign in there, choose a new one, then come back."


def norm(computer: str) -> str:
    return str(computer or "").strip().rstrip("$").lower()


def sam_of(name: str, netbios: str = "", realm: str = "") -> str:
    """The plain sign-in name from what a person typed: NETBIOS\\name, name@realm and name all mean the same account."""
    n = str(name or "").strip()
    if "\\" in n:
        dom, _, rest = n.partition("\\")
        if netbios and dom.lower() != netbios.lower():
            return ""
        n = rest
    elif "@" in n:
        rest, _, dom = n.rpartition("@")
        if realm and dom.lower() != realm.lower():
            return ""
        n = rest
    return n if RE_SAM.match(n) else ""


class DomainAccess:
    def __init__(self, core):
        self.c = core
        self.mu = threading.RLock()
        self._asked: list[float] = []            # when the directory was last asked to check a password: one busy portal must not flood it

    def _gone(self, name: str):
        """Their access has ended: the portal signs them out at once and freezes their machine."""
        p = getattr(self.c, "portal", None)
        if p is not None:
            try:
                p.end_domain(name)
            except Exception:  # noqa: BLE001
                pass

    # ---- what is kept ------------------------------------------------------------------------------------------------------
    def _doc(self) -> dict:
        ix = self.c.index
        try:
            d = json.loads(ix.kv_get(KEY) or "{}")
        except ValueError:
            d = {}
        d.setdefault("machines", {})
        d.setdefault("users", {})
        return d

    def _save(self, d: dict):
        self.c.index.kv_set(KEY, json.dumps(d, separators=(",", ":")))
        self.c.index.save()

    def _names(self) -> tuple[str, str]:
        try:
            cf = self.c.directory.conf()
            return cf.get("netbios") or "", cf.get("domain") or ""
        except Exception:  # noqa: BLE001
            return "", ""

    def names(self) -> dict:
        """The two ways to write the domain: the short name (CORP) and the full one (corp.local)."""
        nb, realm = self._names()
        return {"netbios": nb, "realm": realm}

    def joined(self) -> list[dict]:
        try:
            return self.c.directory.joined()
        except Exception:  # noqa: BLE001
            return []

    # ---- machines ---------------------------------------------------------------------------------------------------------------
    def bound(self, vid: str) -> dict | None:
        return self._doc()["machines"].get(vid)

    def is_bound(self, vid: str) -> bool:
        return vid in self._doc()["machines"]

    def machines(self) -> list[dict]:
        """Every machine, with what the domain makes of it: the computer it is bound to, who may sign in to the portal for it, and a suggestion when its name is a joined computer's."""
        d = self._doc()
        joined = {norm(x["name"]): x for x in self.joined()}
        taken = {norm(m["computer"]) for m in d["machines"].values()}
        users: dict[str, list[str]] = {}
        for u in d["users"].values():
            users.setdefault(u["vm"], []).append(u["name"])
        out = []
        for v in self.c.index.vms():
            if v["name"] == SELFTEST_NAME or self.c.is_template_copy(v["id"]):
                continue
            b = d["machines"].get(v["id"])
            guess = joined.get(norm(v["name"]))
            keyed = self.c.accounts.keyed(v["id"]) if self.c.accounts else False
            out.append({"id": v["id"], "name": v["name"], "os": v.get("os", ""), "bound": b["computer"] if b else None, "auto": bool(b and b.get("auto")), "private": keyed,
                        "users": sorted(users.get(v["id"], []), key=str.lower),
                        "suggest": guess["name"] if guess and not b and norm(guess["name"]) not in taken and not keyed else None})
        return out

    def sync(self, computers: list[dict]):
        """The directory's list of joined computers has just been read. A machine named like a joined computer is bound to it; one whose computer has left the domain is let go."""
        d = self._doc()
        names = {norm(x["name"]): x["name"] for x in computers if not x.get("controller")}
        by_name: dict[str, list[dict]] = {}
        for v in self.c.index.vms():
            if not self.c.is_template_copy(v["id"]):
                by_name.setdefault(norm(v["name"]), []).append(v)
        taken = {norm(m["computer"]) for m in d["machines"].values()}
        changed = False
        for vid, b in list(d["machines"].items()):
            if norm(b["computer"]) not in names:
                self._drop(d, vid)
                changed = True
                self.c.audit.log("domain.unbound", vm=vid, computer=b["computer"], why="the computer left the domain")
        for key, real in names.items():
            vs = by_name.get(key, [])
            if key in taken or len(vs) != 1:
                continue
            v = vs[0]
            if v["id"] in d["machines"] or self.c.accounts.keyed(v["id"]) or self.c.index.q("SELECT 1 FROM templates WHERE vm_id=?", v["id"]):
                continue
            d["machines"][v["id"]] = {"computer": real, "auto": True, "at": time.time()}
            taken.add(key)
            changed = True
            self.c.audit.log("domain.bound", vm=v["id"], computer=real, how="by name")
        if changed:
            self._save(d)

    def _drop(self, d: dict, vid: str):
        d["machines"].pop(vid, None)
        for k in [k for k, u in d["users"].items() if u["vm"] == vid]:
            u = d["users"].pop(k)
            self._gone(u["name"])

    def bind(self, vid: str, computer: str, admin_pw: str) -> dict:
        with self.c.mu:
            vm = self.c.index.vm(vid)
            if self.c.accounts.keyed(vid):
                raise VMOSError("This machine is private to one person, so it cannot be a computer of the domain. Only the people who run Yado One and domain users reach domain computers.")
            if self.c.index.q("SELECT 1 FROM templates WHERE vm_id=?", vid):
                raise VMOSError("This machine is a template for new people. Take it off the template list first.")
            real = next((x["name"] for x in self.joined() if norm(x["name"]) == norm(computer)), None)
            if real is None:
                raise VMOSError("No computer with that name has joined the domain yet. Join it first (the steps are on this page), then it appears in the list.")
            d = self._doc()
            for k, m in d["machines"].items():
                if norm(m["computer"]) == norm(real) and k != vid:
                    raise VMOSError(f"{real} is already the computer of another machine.")
            self.c.admin(admin_pw, "domain.bind", vm=vid, computer=real)
            d["machines"][vid] = {"computer": real, "auto": False, "at": time.time()}
            self._save(d)
        return {"id": vid, "name": vm["name"], "bound": real}

    def unbind(self, vid: str, admin_pw: str):
        with self.c.mu:
            d = self._doc()
            if vid not in d["machines"]:
                return
            self.c.admin(admin_pw, "domain.unbind", vm=vid)
            self._drop(d, vid)
            self._save(d)

    def forget_vm(self, vid: str):
        """The machine was deleted."""
        d = self._doc()
        if vid in d["machines"] or any(u["vm"] == vid for u in d["users"].values()):
            self._drop(d, vid)
            self._save(d)

    # ---- who may use which machine -------------------------------------------------------------------------------------------
    def assignments(self) -> list[dict]:
        d = self._doc()
        names = {v["id"]: v["name"] for v in self.c.index.vms()}
        return sorted(({"user": u["name"], "vm": u["vm"], "vm_name": names.get(u["vm"], "?"), "at": u["at"]} for u in d["users"].values()), key=lambda x: x["user"].lower())

    def assigned_vm(self, name: str) -> str | None:
        u = self._doc()["users"].get(norm(name))
        return u["vm"] if u else None

    def assign(self, user: str, vid: str, admin_pw: str) -> dict:
        user = str(user or "").strip()
        if not RE_SAM.match(user):
            raise VMOSError("That is not a domain sign-in name.")
        if user.lower() in HELD_BACK:
            raise VMOSError(f"{user} is an account that runs the domain. Use it to sign in to the domain on the computer itself, from the admin console. It is not given out through the portal.")
        with self.c.mu:
            d = self._doc()
            if vid not in d["machines"]:
                raise VMOSError("That machine is not a computer of the domain. Join it to the domain first, or bind it to the computer it joined as.")
            real = None
            for u in self.c.directory.users():
                if u["name"].lower() == user.lower():
                    real = u
                    break
            if real is None:
                raise VMOSError("There is no domain user with that name. Create them under Users and groups first.")
            if real.get("disabled"):
                raise VMOSError(f"{real['name']} is switched off in the domain. Switch the account on first.")
            self.c.admin(admin_pw, "domain.assign", vm=vid, user=real["name"])
            d["users"][norm(real["name"])] = {"name": real["name"], "vm": vid, "at": time.time()}
            self._save(d)
        return {"user": real["name"], "vm": vid}

    def unassign(self, user: str, admin_pw: str):
        with self.c.mu:
            d = self._doc()
            u = d["users"].get(norm(user))
            if not u:
                return
            self.c.admin(admin_pw, "domain.unassign", user=u["name"], vm=u["vm"])
            d["users"].pop(norm(user))
            self._save(d)
        self._gone(u["name"])

    def user_gone(self, user: str):
        """The domain user was deleted or switched off in the directory: they lose the machine (and their portal session) at once."""
        d = self._doc()
        u = d["users"].pop(norm(user), None)
        if u:
            self._save(d)
            self.c.audit.log("domain.unassigned", user=u["name"], vm=u["vm"], why="account removed or switched off")
        self._gone(user)

    # ---- signing in to the portal -------------------------------------------------------------------------------------------
    def wants(self, name: str) -> bool:
        """Could this name be a domain account at all? (A local account of the same name always wins; NETBIOS\\name and name@realm are always the domain's.)"""
        nb, realm = self._names()
        return bool(nb) and bool(sam_of(name, nb, realm))

    def explicit(self, name: str) -> bool:
        return "\\" in str(name or "") or "@" in str(name or "")

    def verify(self, name: str, password: str) -> dict:
        """The domain account behind a portal sign-in: {name, display, vm}. Raises LoginError (wrong name or password, with the plain reason when it is safe to give one)."""
        nb, realm = self._names()
        sam = sam_of(name, nb, realm)
        if not sam:
            raise LoginError("Wrong user name or password.")
        acc = self.c.accounts
        with acc._mu:
            acc._throttle("dom:" + sam)
            now = time.time()
            self._asked = [t for t in self._asked if now - t < 60]
            if len(self._asked) >= 30:
                raise Throttled("Lots of people are signing in at once. Try again in a minute.")
            self._asked.append(now)
        try:
            r = self.c.directory.verify_user(sam, password)
        except Exception as e:  # noqa: BLE001
            if isinstance(e, VMOSError) or e.__class__.__name__ == "DirError":
                raise LoginError(str(e)) from None
            raise
        if not r.get("ok"):
            why = r.get("reason")
            if why == "change":
                raise LoginError(CHANGE)
            if why == "locked":
                raise LoginError("This account is locked after too many wrong passwords. Try again later, or ask the person who runs the domain.")
            with acc._mu:
                acc._fails.setdefault("dom:" + sam.lower(), []).append(time.time())
            raise LoginError("Wrong user name or password.")
        with acc._mu:
            acc._fails.pop("dom:" + sam.lower(), None)
        real = str(r.get("name") or sam)
        vid = self.assigned_vm(real)
        if not vid or vid not in self._doc()["machines"]:
            raise LoginError("Your account is fine, but no computer has been given to you yet. Ask the person who runs this system.")
        return {"name": real, "display": str(r.get("display") or ""), "vm": vid}
