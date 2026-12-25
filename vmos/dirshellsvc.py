"""Directory Services: the Terminal tab, the part of the Directory manager that runs the translated commands on the directory server (or, in a preview, answers
with made-up text). The translating and the allow-list are in dirshell.py."""
from __future__ import annotations

from . import dirshell as T
from .dirmodel import AGENT_SHELL, DirError
from .diradvancedsvc import NEEDS_UPDATE


class ShellMixin:
    def _shell_old(self) -> bool:
        if self._demo():
            return False
        hl = self.guest.get("hello") or {}
        v = hl.get("agent")
        return hl.get("phase") == "running" and isinstance(v, int) and not isinstance(v, bool) and v < AGENT_SHELL

    def shell_catalog(self) -> dict:
        return {"catalog": T.public_catalog(), "help": T.HELP, "needs_update": self._shell_old(), "demo": self._demo()}

    DEMO_ANSWERS = {
        ("user", "list"): "Administrator\nGuest\nkrbtgt\naccounts.anna\nit.ben\nsales.carla",
        ("group", "list"): "Domain Admins\nDomain Users\nDomain Computers\nAccounting\nSales",
        ("computer", "list"): "DC1$\nACCOUNTS-PC$\nSALES-LAPTOP$",
        ("ou", "list"): "OU=Domain Controllers,DC=corp,DC=local\nOU=Sales,DC=corp,DC=local",
        ("domain", "info"): "Forest           : corp.local\nDomain           : corp.local\nNetbios domain   : CORP\nDC name          : dc1.corp.local\nDC netbios name  : DC1\nServer site      : Default-First-Site-Name\nClient site      : Default-First-Site-Name",
        ("domain", "level"): "Domain and forest function level for domain 'DC=corp,DC=local'\n\nForest function level: (Windows) 2008 R2\nDomain function level: (Windows) 2008 R2\nLowest function level of a DC: (Windows) 2008 R2",
        ("domain", "passwordsettings"): "Password information for domain 'DC=corp,DC=local'\n\nPassword complexity: on\nPassword history length: 24\nMinimum password length: 14\nMinimum password age (days): 0\nMaximum password age (days): 0\nAccount lockout duration (mins): 30\nAccount lockout threshold (attempts): 10",
        ("fsmo", "show"): "SchemaMasterRole owner: CN=NTDS Settings,CN=DC1,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=corp,DC=local\nInfrastructureMasterRole owner: (same)\nRidAllocationMasterRole owner: (same)\nPdcEmulationMasterRole owner: (same)\nDomainNamingMasterRole owner: (same)",
        ("group", "listmembers"): "Administrator\nit.ben",
        ("dbcheck", ""): "Checking 412 objects\nChecked 412 objects (0 errors)",
        ("dns", "zonelist"): "  2 zone(s) found\n\n  pszZoneName : corp.local\n\n  pszZoneName : _msdcs.corp.local",
        ("drs", "showrepl"): "Default-First-Site-Name\\DC1\nDSA Options: 0x00000001\nDSA object GUID: 00000000-0000-0000-0000-000000000000\n\n(no replication partners: this is the only directory server)",
        ("ntacl", "sysvolcheck"): "",
        ("gpo", "listall"): "GPO          : {31B2F340-016D-11D2-945F-00C04FB984F9}\ndisplay name : Default Domain Policy",
        ("time", ""): "Fri Dec 25 12:00:00 2026",
        ("domain", "trust"): "",
    }

    def _demo_answer(self, argv) -> str:
        if argv[0] != "samba-tool":
            return "(made-up answer in the preview)"
        key = (argv[1], argv[2] if len(argv) > 2 else "")
        if key in self.DEMO_ANSWERS:
            return self.DEMO_ANSWERS[key]
        for (a, b), v in self.DEMO_ANSWERS.items():
            if a == argv[1] and b == "" and argv[1] in ("dbcheck", "time"):
                return v
        return "(made-up answer in the preview: nothing real was changed)" if not T.is_read_only(argv) else "(nothing to show in the preview)"

    def shell_run(self, mode: str, line: str, admin_password: str = "", domain_password: str = "") -> dict:
        try:
            plan = T.translate(mode, line)
        except T.ShellError as e:
            raise DirError(str(e)) from None
        base = {"shown": plan["shown"], "notes": plan["notes"], "read_only": plan["read_only"]}
        if not plan["read_only"]:
            if not admin_password:
                return {**base, "need": "admin"}
            self.c.admin(admin_password, "directory.shell", command=plan["shown"][0][:160])
        if plan["needs_dns_password"] and not self._demo() and not domain_password:
            return {**base, "need": "domain"}
        steps = []
        if self._demo():
            for argv, sh in zip(plan["steps"], plan["shown"]):
                steps.append({"shown": sh, "exit": 0, "output": self._demo_answer(argv)})
            return {**base, "steps": steps, "ok": True, "demo": True}
        self._live()
        if self._shell_old():
            raise DirError(NEEDS_UPDATE)
        ok = True
        for argv, sh in zip(plan["steps"], plan["shown"]):
            args = {"argv": argv}
            if plan["needs_dns_password"]:
                args.update({"user": "administrator", "password": domain_password})
            try:
                r = self.call("shell.run", args, timeout=130)
            except DirError as e:
                if "Unknown request" in str(e):
                    raise DirError(NEEDS_UPDATE) from None
                raise
            steps.append({"shown": sh, "exit": r.get("exit", 0), "output": r.get("output", "")})
            if r.get("exit", 0) != 0:
                ok = False
                break
        if not plan["read_only"]:
            self.c.audit.log("directory.shell", command=plan["shown"][0][:160], ok=ok)
        return {**base, "steps": steps, "ok": ok, "demo": False}
