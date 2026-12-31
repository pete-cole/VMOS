"""Directory Services: Advanced Services, the part of the Directory manager that talks to the directory server (or, in a preview, makes up something to show).
The catalog, the plain-words copy and the small pure functions (checking a record, building a samba-tool command, reading its answer) are in diradvanced.py."""
from __future__ import annotations

from . import diradvanced as A
from .dirmodel import AGENT_ADVANCED, DirError

NEEDS_UPDATE = ("The directory server needs a newer system disc before it can do this. On the Directory page, press “Build a newer system disc”, "
                "then “Switch to the newer system”.")


class AdvancedMixin:
    # ---- the server's answers -------------------------------------------------------------------------------------------------------
    def _adv_old(self) -> bool:
        if self._demo():
            return False
        hl = self.guest.get("hello") or {}
        v = hl.get("agent")
        return hl.get("phase") == "running" and isinstance(v, int) and not isinstance(v, bool) and v < AGENT_ADVANCED

    def _adv(self, cmd: str, args=None, timeout=40):
        self._live()
        try:
            return self.call(cmd, args or {}, timeout=timeout)
        except DirError as e:
            if "Unknown request" in str(e):
                raise DirError(NEEDS_UPDATE) from None
            raise

    def advanced_catalog(self) -> dict:
        return {"catalog": A.public_catalog(multi_dc=False), "needs_update": self._adv_old(), "demo": self._demo()}

    # ---- DNS --------------------------------------------------------------------------------------------------------------------
    DEMO_ZONES = ["corp.local", "_msdcs.corp.local"]
    DEMO_RECORDS = {
        "corp.local": [{"name": "@", "type": "NS", "value": "dc1.corp.local."}, {"name": "dc1", "type": "A", "value": "10.247.0.2"},
                       {"name": "accounts-pc", "type": "A", "value": "10.247.0.21"}, {"name": "intranet", "type": "CNAME", "value": "dc1.corp.local."}],
        "_msdcs.corp.local": [{"name": "dc1", "type": "A", "value": "10.247.0.2"}],
    }

    def dns_zones(self, admin_user: str, admin_password: str) -> dict:
        """The zones your directory server already keeps. Needs the domain Administrator's password: Samba's own DNS management always checks one, there is no
        way around it, and it is used for this one request only."""
        if self._demo():
            return {"zones": list(self.DEMO_ZONES), "demo": True}
        if not admin_password:
            raise DirError("Give the domain Administrator's password to look at DNS.")
        r = self._adv("dns.zones", {"user": admin_user or "administrator", "password": admin_password})
        return {"zones": A.parse_zonelist(r.get("zonelist", "")), "demo": False}

    def dns_records(self, zone: str, admin_user: str, admin_password: str) -> dict:
        zone = A.clean_zone(zone)
        if self._demo():
            return {"zone": zone, "records": list(self.DEMO_RECORDS.get(zone, [])), "demo": True}
        if not admin_password:
            raise DirError("Give the domain Administrator's password to look at DNS.")
        r = self._adv("dns.records", {"zone": zone, "user": admin_user or "administrator", "password": admin_password})
        return {"zone": zone, "records": A.parse_zone_records(r.get("query", "")), "demo": False}

    def dns_test(self, name: str, rtype: str) -> dict:
        name = str(name or "").strip()
        if not name:
            raise DirError("Type a name to look up.")
        rtype = (rtype or "A").upper()
        if self._demo():
            made_up = {"A": ["10.247.0.2"], "CNAME": ["dc1.corp.local."], "PTR": ["dc1.corp.local."], "AAAA": [], "TXT": []}
            return {"name": name, "type": rtype, "answers": made_up.get(rtype, []), "ok": bool(made_up.get(rtype)), "demo": True}
        r = self._adv("dns.test", {"name": name, "type": rtype})
        return {**r, "demo": False}

    def dns_add_record_plan(self, zone: str, rtype: str, label: str, value: str) -> dict:
        """Checks an "add a record" wizard's answers and returns the exact command to run. Nothing is written here: see diradvanced.py."""
        return A.add_record_plan(zone, rtype, label, value)

    def dns_create_zone_plan(self, zone: str, reverse_of: str = "") -> dict:
        return A.create_zone_plan(zone, reverse_of)

    # ---- Auditing & Directory Forensics -------------------------------------------------------------------------------------------
    DEMO_EVENTS = {
        "auth": [
            {"t": "2026-12-22T08:01:03Z", "type": "auth", "ok": True, "status": "NT_STATUS_OK", "user": "alice", "domain": "CORP", "remote": "10.247.0.21",
             "service": "SMB2", "how": "NTLMv2", "event": 4624},
            {"t": "2026-12-22T07:58:41Z", "type": "auth", "ok": False, "status": "NT_STATUS_WRONG_PASSWORD", "user": "bob", "domain": "CORP", "remote": "10.247.0.45",
             "service": "SMB2", "how": "NTLMv2", "event": 4625},
            {"t": "2026-12-22T07:40:02Z", "type": "auth", "ok": True, "status": "NT_STATUS_OK", "user": "DC1$", "domain": "CORP", "remote": "127.0.0.1",
             "service": "LDAP", "how": "Kerberos", "event": 4624},
        ],
        "change": [
            {"t": "2026-12-22T08:00:12Z", "type": "groupChange", "ok": True, "op": "Add", "dn": "", "remote": "10.247.0.2", "sid": "", "attrs": [],
             "group": "Domain Admins", "member": "alice", "action": "Add"},
            {"t": "2026-12-21T16:12:55Z", "type": "passwordChange", "ok": True, "op": "Modify", "dn": "CN=bob,CN=Users,DC=corp,DC=local", "remote": "10.247.0.2",
             "sid": "", "attrs": ["unicodePwd"]},
        ],
    }

    def advanced_auditing(self, kind: str) -> dict:
        if kind not in ("auth", "change"):
            raise DirError("Pick the sign-in log or the change log.")
        if self._demo():
            return {"kind": kind, "events": list(self.DEMO_EVENTS[kind]), "demo": True}
        return {"kind": kind, "events": self.logs(kind), "demo": False}

    # ---- Trust Relationships & Boundaries -----------------------------------------------------------------------------------------
    DEMO_TRUSTS = [{"type": "External", "transitive": "No", "direction": "BOTH", "name": "partner.example"}]

    def trusts_list(self) -> dict:
        """The trusts your domain already has. Read-only, and (like the other read-only commands) needs no domain Administrator password: it is answered from the
        directory's own local record of its trusts, the same way `samba-tool domain trust list` is."""
        if self._demo():
            return {"trusts": list(self.DEMO_TRUSTS), "demo": True}
        r = self._adv("trust.list")
        return {"trusts": A.parse_trust_list(r.get("list", "")), "demo": False}

    def trust_create_plan(self, domain: str, direction: str, remote_account: str) -> dict:
        """Checks a "create a trust" wizard's answers and returns the exact command to run. Nothing is written here, and no password of either domain's ever
        passes through Yado One: see diradvanced.py."""
        return A.trust_create_plan(domain, direction, remote_account)

    # ---- Privileged Access & Tiering ------------------------------------------------------------------------------------------------
    DEMO_PRIV_GROUPS = {"Domain Admins": ["administrator", "j.chen"], "Enterprise Admins": ["administrator"],
                        "Schema Admins": ["administrator"], "Administrators": ["administrator"],
                        "Account Operators": [], "Backup Operators": [], "Server Operators": [], "Print Operators": [],
                        "Group Policy Creator Owners": ["administrator"]}
    DEMO_PRIV_USERS = {"administrator": "userAccountControl: 66048\n", "j.chen": "userAccountControl: 4260352\n"}

    def privileged_audit(self) -> dict:
        """Who is in your domain's most powerful groups, and two risk flags read straight off each account's own record. Read-only, and needs no domain
        Administrator password -- like the other read-only commands, it is answered from the directory's own local record. See diradvanced.py for why this
        reads real group membership rather than the usual "adminCount" shortcut."""
        if self._demo():
            report = A.build_privileged_report(self.DEMO_PRIV_GROUPS, self.DEMO_PRIV_USERS)
            return {**report, "demo": True}
        # Unlike the other advanced commands, this one runs several samba-tool calls in turn on the guest (one per group, then
        # one per account found), so it gets a longer timeout than the default single-call budget.
        r = self._adv("privileged.audit", timeout=120)
        report = A.build_privileged_report(r.get("groups", {}), r.get("users", {}))
        return {**report, "demo": False}

    # ---- Fine-Grained Password Policies (PSOs) --------------------------------------------------------------------------------------
    def pso_create_plan(self, name, precedence, target, complexity="", min_pwd_length="", history_length="", min_pwd_age="", max_pwd_age="") -> dict:
        """Checks a "create a password policy" wizard's answers and returns the commands to run. Nothing is written here -- a pure check,
        with no agent call at all. See diradvanced.py."""
        return A.pso_create_plan(name, precedence, target, complexity=complexity, min_pwd_length=min_pwd_length,
                                  history_length=history_length, min_pwd_age=min_pwd_age, max_pwd_age=max_pwd_age)

    # ---- AD Backup & Disaster Recovery ------------------------------------------------------------------------------------------------
    def backup_online_plan(self, target_dir) -> dict:
        """Checks a "back up the domain" wizard's answer and returns the command to run. A pure check, with no agent call."""
        return A.backup_online_plan(target_dir)

    def backup_restore_plan(self, backup_file, new_server_name, target_dir) -> dict:
        """Checks a "restore from a backup" wizard's answers and returns the command to run. A pure check, with no agent call."""
        return A.backup_restore_plan(backup_file, new_server_name, target_dir)

    # ---- Object Recovery -------------------------------------------------------------------------------------------------------------
    DEMO_DELETED = [
        {"name": "j.okafor", "kind": "user", "deleted": "20261229083000", "from": "OU=Staff,DC=corp,DC=local",
         "dn": "CN=j.okafor\\0ADEL:11111111-1111-1111-1111-111111111111,CN=Deleted Objects,DC=corp,DC=local"},
        {"name": "Interns", "kind": "group", "deleted": "20261228140000", "from": "OU=Groups,DC=corp,DC=local",
         "dn": "CN=Interns\\0ADEL:22222222-2222-2222-2222-222222222222,CN=Deleted Objects,DC=corp,DC=local"},
        {"name": "RECEPTION-PC", "kind": "computer", "deleted": "20261220090000", "from": "OU=Computers,DC=corp,DC=local",
         "dn": "CN=RECEPTION-PC\\0ADEL:33333333-3333-3333-3333-333333333333,CN=Deleted Objects,DC=corp,DC=local"},
    ]

    def recovery_list(self) -> dict:
        """The users, groups and computers in the recycle bin that can still be restored. Read-only; needs no domain Administrator password."""
        if self._demo():
            return {"objects": list(self.DEMO_DELETED), "demo": True}
        r = self._adv("recovery.list")
        return {"objects": r.get("objects", []), "demo": False}

    def recovery_restore(self, admin_pw: str, dn: str, target: str = "") -> dict:
        """Restore one deleted object, in place. The directory server does the reanimation (there is no samba-tool for it, and the appliance
        has no shell); this checks the admin password first, because it brings an object back to life. A restored user/computer comes back
        disabled -- the administrator re-enables it."""
        dn = A.clean_object_dn(dn)
        target = A.clean_container_dn(target)
        self.c.admin(admin_pw, "directory.recovery-restore")
        if self._demo():
            name = next((o["name"] for o in self.DEMO_DELETED if o["dn"] == dn), "the object")
            return {"restored": True, "name": name, "demo": True}
        r = self._adv("recovery.restore", {"dn": dn, "target": target}, timeout=60)
        self.audit("recovery-restore", name=r.get("name", ""))
        return {**r, "demo": False}

    # ---- Schema Management -----------------------------------------------------------------------------------------------------------
    DEMO_SCHEMA = {
        "classes": [{"name": n, "system": True} for n in ("computer", "contact", "group", "organizationalUnit", "printQueue", "user")],
        "attributes": [{"name": n, "single": sv, "syntax": sy, "system": True} for n, sv, sy in (
            ("department", True, "2.5.5.12"), ("employeeID", True, "2.5.5.12"), ("mail", True, "2.5.5.5"),
            ("memberOf", False, "2.5.5.1"), ("sAMAccountName", True, "2.5.5.12"), ("telephoneNumber", False, "2.5.5.12"))],
    }

    def schema_overview(self) -> dict:
        """Every class and attribute in the directory's schema -- the building blocks. Read-only; needs no domain Administrator password."""
        if self._demo():
            return {"classes": list(self.DEMO_SCHEMA["classes"]), "attributes": list(self.DEMO_SCHEMA["attributes"]), "demo": True}
        r = self._adv("schema.list", timeout=120)
        return {"classes": r.get("classes", []), "attributes": r.get("attributes", []), "demo": False}

    def schema_add_attribute_plan(self, name, oid, syntax, single) -> dict:
        """Checks an "add a custom attribute" wizard's answers and returns the exact LDIF and command. Applies nothing -- a pure check, no
        agent call: a schema change cannot be undone, so the administrator runs it on the directory server. See diradvanced.py."""
        base_dn = A.base_dn_of((self.conf() or {}).get("domain", ""))
        return A.schema_add_attribute_plan(name, oid, syntax, bool(single), base_dn)

    # ---- Service Accounts (Linux/Unix gMSA) ----------------------------------------------------------------------------------------
    DEMO_SVCACCTS = [
        {"name": "webapp01", "host": "webapp01.corp.local", "created": "20261220100000", "spns": ["HTTP/webapp01.corp.local"]},
        {"name": "backupsvc", "host": "backup.corp.local", "created": "20261215090000", "spns": []},
    ]

    def _samba_version(self) -> str:
        return ((self.guest.get("status") or {}).get("samba") or {}).get("version", "")

    def service_accounts_list(self) -> dict:
        """The Linux/Unix service accounts (gMSAs) the directory keeps, plus whether this Samba is new enough (4.21+) to make them. The
        card offers only the Linux path -- a gMSA on a Samba-from-scratch domain cannot be used by Windows clients. Read-only; no password."""
        if self._demo():
            return {"accounts": list(self.DEMO_SVCACCTS), "samba": "4.22.0", "supported": True, "demo": True}
        ver = self._samba_version()
        if not A.samba_at_least(ver, *A.MIN_SAMBA_SVCACCT):
            return {"accounts": [], "samba": ver, "supported": False, "demo": False}
        r = self._adv("svcacct.list")
        return {"accounts": r.get("accounts", []), "samba": ver, "supported": True, "demo": False}

    def service_account_create_plan(self, name, dns_host, principals) -> dict:
        """Checks a "create a service account" wizard's answers and returns the exact samba-tool commands. A pure check, no agent call."""
        base_dn = A.base_dn_of((self.conf() or {}).get("domain", ""))
        return A.svcacct_create_plan(name, dns_host, principals, base_dn)
