"""Directory Services: Advanced Services. A catalog of the more specialised corners of Active Directory, each shown as its own card with a plain-words explainer,
a guided wizard where Yado One can do the work itself, and a "Manually configure" fallback that gives the exact command for the administrator to run themselves.

Scope is deliberately narrow: only what Samba's own Active Directory actually does, and only what makes sense with Yado One's current design (one domain controller
per domain). Areas that only matter with more than one domain controller are shown, disabled, with a plain reason; areas Samba's AD does not implement at all
(a Windows Certificate Authority, Azure AD-style hybrid identity) are left out entirely rather than shown as something that can never work.

Nothing here talks to the directory server: it is the catalog, the plain-words copy, and the small, pure functions (building a samba-tool command, reading its
answer, computing a reverse-DNS zone name) that are tested without a virtual machine. The part that calls the directory server is diradvancedsvc.py."""
from __future__ import annotations

import ipaddress
import re

from .dirmodel import DirError

# ---- the catalog -----------------------------------------------------------------------------------------------------------------
LIVE, SOON, MULTI_DC = "live", "soon", "multi_dc"

CATALOG: list[dict] = [
    {"id": "dns", "title": "DNS (Active Directory-Integrated Zones)", "status": LIVE,
     "summary": "See the DNS zones and records your domain already keeps, check that names resolve, and get the exact command for a new one.",
     "detail": "Your directory server is also your domain's DNS server. Most of what is in it appears by itself — when a computer joins the domain, it adds its own "
               "name; Yado One never has to be told. This page is for seeing what is already there, checking that look-ups actually work, and the occasional record "
               "nothing else will add for you: an alias for a web address, or a device that does not update its own DNS entry (a printer, a NAS, a smart display).",
     "learn": {"label": "How Active Directory uses DNS", "url": "https://wiki.samba.org/index.php/Active_Directory_DNS"}},
    {"id": "auditing", "title": "Auditing & Directory Forensics", "status": LIVE,
     "summary": "Browse who signed in, from where, and what changed in the directory — the record you would want after something goes wrong.",
     "detail": "Your directory server already keeps two logs: every sign-in attempt (who, from where, and whether it worked), and every change to a user, group or "
               "computer. This page gives both a friendly page with plain-words explanations, so a string of failed sign-ins for one account from an address you "
               "do not recognise, or a change nobody remembers making, stands out rather than scrolling past in a technical log file.",
     "learn": {"label": "What Windows auditing records, and why", "url": "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor"}},
    {"id": "recovery", "title": "Object Recovery", "status": LIVE,
     "summary": "Bring back a user, group or computer that was deleted by mistake, while it is still recoverable.",
     "detail": "Windows Server calls this the “Active Directory Recycle Bin”. This page reads the directory's own Deleted Objects container — the users, groups and "
               "computers still inside their recovery window — and restores one in place, back to where it used to live. It does this by direct reanimation, the "
               "approach that works reliably in Samba, rather than the recycle-bin switch that does not behave as its name suggests. A restored user or computer "
               "comes back disabled, exactly as Active Directory always does it, so you re-enable it when you are ready.",
     "learn": {"label": "How deleted objects can be restored", "url": "https://wiki.samba.org/index.php/Recycle_Bin"}},
    {"id": "backup", "title": "AD Backup & Disaster Recovery", "status": LIVE,
     "summary": "Get the exact command to make a full, restorable backup of your domain's directory database, and know what to do with it if the worst happens.",
     "detail": "This is a copy of the directory's own database — every user, group, computer and policy — not a Restore Point of a machine's disk, nor Yado One's "
               "own weekly backup of your whole vault (both found elsewhere): it is specific to Active Directory, taken by Samba itself while everything keeps "
               "running, and used to rebuild a fresh domain controller if this one is ever lost or badly corrupted. Samba has supported this natively for years. "
               "Making and restoring a backup both matter enough to get exactly right, so this page builds the precise command for each and leaves running it, "
               "at the moment you choose, to you.",
     "learn": {"label": "Backing up and restoring a Samba AD DC", "url": "https://wiki.samba.org/index.php/Backup_and_restore_an_Samba_AD_DC"}},
    {"id": "delegation", "title": "ACLs, Delegation & Attack Surface", "status": SOON,
     "summary": "See who can do what in the directory, and hand out a narrow admin job (like resetting passwords in one department) without making someone a full administrator.",
     "detail": "Active Directory can give a person or a group just one administrative job — resetting passwords for one department, say — instead of full control "
               "of the domain. Done well this shrinks how much damage a single stolen password can do; done carelessly it can quietly open a back door, so it needs "
               "to be right the first time, not fixed after the fact.",
     "learn": {"label": "How delegation works in Active Directory", "url": "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/delegating-administration"},
     "why": "Samba's own tool for this (“samba-tool dsacl”) has long-standing, documented problems correctly writing permissions back — administrators who use it "
            "report permissions coming out reordered or incomplete. Getting this wrong silently grants the wrong access, so it needs a more careful, independently "
            "verified approach than a quick wizard. Coming in a future update, once that is in place."},
    {"id": "trusts", "title": "Trust Relationships & Boundaries", "status": LIVE,
     "summary": "See the trusts your domain already has, and get the exact command to set up a new one with another domain.",
     "detail": "A trust lets people in one Active Directory domain sign in to resources in another, without duplicating every account. Samba supports the common, "
               "simpler kind well — an “external” trust to one other domain — which is the only kind this page offers; the more elaborate kind (a full forest trust, "
               "connecting whole collections of domains at once) is not reliable enough in Samba to offer here. Creating a trust is not something Yado One does for "
               "you: it needs an administrator of the OTHER domain typing a password at the moment it is made, so this page gets the exact command right and leaves "
               "running it to you.",
     "learn": {"label": "Trust relationships in Active Directory", "url": "https://wiki.samba.org/index.php/Setting_up_a_Domain_Trust"}},
    {"id": "tiering", "title": "Privileged Access & Tiering", "status": LIVE,
     "summary": "See exactly who is in your most powerful groups, and flag accounts with a couple of well-known risky settings.",
     "detail": "The single biggest reason a domain gets fully taken over is an administrator's account being used, even once, on an everyday computer that later "
               "gets infected. The first step is simply knowing who your privileged accounts actually are. Windows tools normally use a shortcut for that (a flag "
               "called “adminCount”), but Samba does not keep it reliably up to date, so this page reads real membership of your most powerful built-in groups "
               "directly instead, and checks each account's own settings for two well-known risk signs: a password that never expires, and Kerberos sign-in "
               "that skips a security check (“pre-authentication”). Keeping those accounts off everyday machines entirely — true tiering — is a bigger, "
               "organizational change this page can explain but cannot make for you.",
     "learn": {"label": "Microsoft's privileged access model", "url": "https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model"}},
    {"id": "password_policies", "title": "Fine-Grained Password Policies", "status": LIVE,
     "summary": "Give a stricter (or looser) password rule to one group — administrators, say — without changing the rule for everyone else.",
     "detail": "Active Directory normally has a single password policy for the whole domain. Since version 4.9, Samba can also apply a different rule to a chosen "
               "user or group — requiring a longer password for administrators, for instance, without forcing it on everyone. Creating or changing one of these "
               "touches how every account it covers signs in, so this page checks your answers and builds the exact commands, which you run yourself.",
     "learn": {"label": "Password Settings Objects (fine-grained password policies)", "url": "https://wiki.samba.org/index.php/PSOs"}},
    {"id": "schema", "title": "Schema Management", "status": LIVE,
     "summary": "See the building blocks Active Directory is made from, and add a custom one if an application needs it.",
     "detail": "The schema is the list of every kind of information Active Directory can hold. This page shows the building blocks — every class and attribute, "
               "searchable — so you can see what is there. Adding one is a different matter: a schema change cannot be undone and affects the whole domain for good. "
               "So this page does not make the change for you — it checks your answer and builds the exact command, with the warnings in front of you, and leaves "
               "running it, deliberately and once you are sure, to you.",
     "learn": {"label": "The Active Directory schema", "url": "https://learn.microsoft.com/en-us/windows/win32/ad/the-active-directory-schema"}},
    {"id": "service_accounts", "title": "Service Accounts (Linux/Unix)", "status": LIVE,
     "summary": "Give a Linux or Unix service its own account with a password the directory rotates automatically, instead of a shared password nobody rotates.",
     "detail": "A service account lets a program sign in to the domain on its own, with a password the directory changes by itself — no shared password for anyone to "
               "leak or forget. The modern kind is a “group managed service account” (gMSA). On a domain Yado One sets up from scratch, Windows computers cannot yet "
               "retrieve a gMSA's password — a known Samba limitation (error 1069) — so this page is for Linux and Unix services only: it builds the exact command to "
               "create the account, says precisely which computers or users may fetch its password, and shows a Linux service how to get it with samba-tool. It needs "
               "Samba 4.21 or newer on the directory server; if yours is older, the page says so.",
     "learn": {"label": "Group Managed Service Accounts", "url": "https://wiki.samba.org/index.php/Samba_4.21_Features_added/changed#Group_Managed_Service_Accounts"}},
    {"id": "sites", "title": "Sites, Subnets & Replication Topology", "status": MULTI_DC,
     "summary": "Tell the directory which computers are on which office network, so they always talk to the nearest domain controller.",
     "detail": "Sites matter once a domain has domain controllers in more than one place — a computer in a branch office should sign in against the nearby server, "
               "not one on the other side of a slow link. With a single domain controller, every computer already talks to the only one there is.",
     "learn": {"label": "Active Directory sites and subnets", "url": "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/planning-a-site-topology"},
     "why": "Needs more than one domain controller. Yado One currently runs a single directory server for each domain."},
    {"id": "fsmo", "title": "FSMO Roles & Time Sync", "status": MULTI_DC,
     "summary": "See which domain controller holds each of the five jobs only one DC can do at a time, and move them if you ever need to.",
     "detail": "Five specific jobs (such as issuing new security identifiers, and acting as the master clock) can only be done by one domain controller at a time. "
               "With a single domain controller, this one server already holds every one of them — there is nothing to see or move. Windows computers already "
               "follow this server's clock by themselves; the “Keep the clock in step with the domain” setting on the Policy tab makes that explicit if you want it.",
     "learn": {"label": "FSMO roles explained", "url": "https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/fsmo-roles"},
     "why": "Needs more than one domain controller to mean anything. Yado One currently runs a single directory server for each domain."},
    {"id": "replication", "title": "Replication Health & SYSVOL/DFSR Monitoring", "status": MULTI_DC,
     "summary": "Watch domain controllers compare notes with each other, and catch the policy files on one falling out of step with the others.",
     "detail": "This watches domain controllers stay in agreement with each other, which only matters once there is more than one. It is also worth knowing that "
               "Samba does not implement Windows' usual way of keeping policy files in step between domain controllers (DFS Replication) at all — a future "
               "multi-domain-controller version of Yado One would need its own way to do that.",
     "learn": {"label": "Monitoring Active Directory replication", "url": "https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/monitor-ad-replication-status"},
     "why": "Needs more than one domain controller. Yado One currently runs a single directory server for each domain."},
    {"id": "dcpromo", "title": "DC Deployment, Demotion & Metadata Cleanup", "status": MULTI_DC,
     "summary": "Add a second domain controller for redundancy, retire one gracefully, or clean up after one disappears without warning.",
     "detail": "This is how a domain would gain (or lose) a second domain controller. Yado One does not yet support running more than one domain controller for a "
               "domain, so there is nothing yet to add or retire.",
     "learn": {"label": "Removing a domain controller", "url": "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/deploy/ad-ds-metadata-cleanup"},
     "why": "Yado One does not yet support more than one domain controller per domain. This is how you would manage extra ones once it does."},
]
BY_ID: dict[str, dict] = {c["id"]: c for c in CATALOG}
assert len(BY_ID) == len(CATALOG)


def public_catalog(multi_dc: bool = False) -> list[dict]:
    """The catalog as the page shows it: every entry gets `selectable` and, when it is not, `reason`."""
    out = []
    for c in CATALOG:
        status = c["status"]
        selectable = status == LIVE or (status == MULTI_DC and multi_dc)
        reason = "" if selectable else (c.get("why") or "")
        out.append({"id": c["id"], "title": c["title"], "summary": c["summary"], "detail": c["detail"], "learn": c["learn"], "status": status,
                    "selectable": selectable, "reason": reason})
    return out


# ---- DNS: names and addresses ----------------------------------------------------------------------------------------------------
RE_LABEL = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
RECORD_TYPES = ("A", "CNAME", "PTR", "TXT")
RECORD_HELP = {"A": "Points a name straight at an IPv4 address — the most common record, for a device that is always at the same address.",
               "CNAME": "An alias: this name is really just another name for a different name (for example, intranet is really dc1.corp.local).",
               "PTR": "A reverse record: given an address, this is the name it belongs to. Needs a reverse lookup zone (below) to already exist.",
               "TXT": "A short line of text attached to a name. Mail and verification systems sometimes ask for one."}


def clean_zone(zone: str, what: str = "The zone name") -> str:
    zone = str(zone or "").strip().rstrip(".").lower()
    labels = zone.split(".")
    if len(zone) > 255 or len(labels) < 1 or any(not RE_LABEL.match(x) or len(x) > 63 for x in labels):
        raise DirError(f"{what} does not look like a domain name, for example corp.local.")
    return zone


def clean_label(name: str, what: str = "The name") -> str:
    """A single DNS label (one part of a name, not the whole thing). "@" means the zone itself."""
    name = str(name or "").strip().rstrip(".")
    if name in ("", "@"):
        return "@"
    if "." in name:
        raise DirError(f"{what} is one part of a name, without dots — for example “intranet”, not “intranet.corp.local”.")
    if not RE_LABEL.match(name) or len(name) > 63:
        raise DirError(f"{what} must be 1 to 63 letters, digits or dashes, and start and end with a letter or digit.")
    return name.lower()


def clean_fqdn(name: str, what: str = "The name") -> str:
    name = str(name or "").strip().rstrip(".").lower()
    labels = name.split(".")
    if not name or len(name) > 255 or len(labels) < 2 or any(not RE_LABEL.match(x) or len(x) > 63 for x in labels):
        raise DirError(f"{what} must be a full name, like files.corp.local.")
    return name


def clean_ipv4(addr: str, what: str = "The address") -> str:
    try:
        ip = ipaddress.IPv4Address(str(addr or "").strip())
    except ValueError:
        raise DirError(f"{what} must be an IPv4 address, like 10.0.0.12.") from None
    return str(ip)


def clean_text_value(value: str, what: str = "The text") -> str:
    value = str(value or "")
    if not value.strip() or len(value) > 255 or "\x00" in value:
        raise DirError(f"{what} must be 1 to 255 characters.")
    return value


def reverse_zone_name(cidr: str) -> str:
    """The reverse-lookup zone name for a /8, /16 or /24 IPv4 network, e.g. 10.20.30.0/24 -> 30.20.10.in-addr.arpa."""
    try:
        net = ipaddress.IPv4Network(str(cidr or "").strip(), strict=True)
    except ValueError:
        raise DirError("Give the network as an address and prefix, like 10.20.30.0/24.") from None
    if net.prefixlen not in (8, 16, 24):
        raise DirError("Samba's reverse lookup zones work on whole octets: use a /8, /16 or /24 network.")
    octets = str(net.network_address).split(".")[: net.prefixlen // 8]
    return ".".join(reversed(octets)) + ".in-addr.arpa"


def ptr_label(ip: str) -> tuple[str, str]:
    """(reverse zone name, record label) for an address, assuming a /24 reverse zone — the common case."""
    addr = clean_ipv4(ip)
    octets = addr.split(".")
    return ".".join(reversed(octets[:3])) + ".in-addr.arpa", octets[3]


# ---- DNS: commands the admin can run, and the server's answers ------------------------------------------------------------------
def add_record_plan(zone: str, rtype: str, label: str, value: str) -> dict:
    """Checks an "add a record" wizard's answers and returns {zone, type, label, value, command}. Raises DirError for anything that does not check out."""
    zone = clean_zone(zone)
    rtype = str(rtype or "").upper()
    if rtype not in RECORD_TYPES:
        raise DirError("Choose a record type.")
    if rtype == "A":
        label, value = clean_label(label, "The name"), clean_ipv4(value, "The address")
    elif rtype == "CNAME":
        label, value = clean_label(label, "The alias"), clean_fqdn(value, "The real name it points to")
    elif rtype == "PTR":
        label, value = clean_label(label, "The last part of the address"), clean_fqdn(value, "The name it belongs to")
        if not re.match(r"^\d{1,3}$", label) or not 0 <= int(label) <= 255:
            raise DirError("In a reverse lookup zone, the name is the last number of the address, from 0 to 255.")
    else:
        label, value = clean_label(label, "The name"), clean_text_value(value, "The text")
    command = f"samba-tool dns add 127.0.0.1 {zone} {label} {rtype} {value!r} -U administrator"
    return {"zone": zone, "type": rtype, "label": label, "value": value, "command": command}


def create_zone_plan(zone: str, reverse_of: str = "") -> dict:
    """Checks a "create a zone" wizard's answers. `reverse_of` is a CIDR network when this is a reverse lookup zone."""
    if reverse_of:
        zone = reverse_zone_name(reverse_of)
    else:
        zone = clean_zone(zone)
    command = f"samba-tool dns zonecreate 127.0.0.1 {zone} -U administrator"
    return {"zone": zone, "command": command}


_ZONE_LINE = re.compile(r"(?im)^\s*pszZoneName\s*:\s*(\S+)\s*$")
_RECORD_LINE = re.compile(r"(?im)^\s*(A|AAAA|CNAME|PTR|MX|TXT|SRV|NS|SOA)\s*:\s*(.+?)\s*$")
_NAME_LINE = re.compile(r"(?im)^\s*Name=([^,]*),")


def parse_zonelist(text: str) -> list[str]:
    """The zone names from `samba-tool dns zonelist`'s plain-text answer."""
    return [m.group(1).rstrip(".") for m in _ZONE_LINE.finditer(text or "")]


def parse_zone_records(text: str) -> list[dict]:
    """The records from `samba-tool dns query <zone> @ ALL`'s plain-text answer, one entry per record found. Falls back to nothing
    structured (an empty list) rather than guessing when the text does not look like this tool's usual output — the raw text is
    always kept by the caller alongside this, so nothing is ever hidden, only possibly left unstructured."""
    out, node = [], "@"
    for line in (text or "").splitlines():
        nm = _NAME_LINE.match(line)
        if nm:
            node = nm.group(1).strip() or "@"
            continue
        rm = _RECORD_LINE.match(line)
        if rm and rm.group(1) not in ("SOA", "NS"):
            out.append({"name": node, "type": rm.group(1), "value": rm.group(2).split(" (")[0].strip()})
    return out


# ---- Trusts: only the kind Samba supports well, and only a command for the admin to run --------------------------------------------
TRUST_DIRECTIONS = ("incoming", "outgoing", "both")
RE_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
RE_NETBIOS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,14}$")


def clean_remote_domain(name: str) -> str:
    return clean_zone(name, "The other domain's name")


def clean_remote_account(account: str) -> str:
    """A NETBIOS\\username for the other domain's administrator — the form samba-tool itself expects for -U."""
    account = str(account or "").strip()
    if "\\" not in account:
        raise DirError("Give the other domain's account as NETBIOS\\username, for example OTHERCORP\\administrator.")
    dom, _, user = account.partition("\\")
    if not RE_NETBIOS.match(dom):
        raise DirError("The part before the backslash should be the other domain's short (NETBIOS) name, for example OTHERCORP.")
    if not RE_USER.match(user):
        raise DirError("The part after the backslash should be a plain account name, for example administrator.")
    return f"{dom}\\{user}"


def trust_create_plan(domain: str, direction: str, remote_account: str) -> dict:
    """Checks a "create a trust" wizard's answers and returns the exact, external-trust-only samba-tool command to run. The command never carries a password:
    samba-tool asks for the other domain's password, and then for a new trust password, interactively — both are typed by the administrator, not by Yado One."""
    domain = clean_remote_domain(domain)
    direction = str(direction or "").lower()
    if direction not in TRUST_DIRECTIONS:
        raise DirError("Choose a direction: two-way, one-way incoming, or one-way outgoing.")
    account = clean_remote_account(remote_account)
    command = f"samba-tool domain trust create {domain} --type=external --direction={direction} -U{account}"
    return {"domain": domain, "direction": direction, "account": account, "command": command}


_TRUST_LINE = re.compile(r"(?im)^\s*Type\[(.*?)\]\s*Transitive\[(.*?)\]\s*Direction\[(.*?)\]\s*Name\[(.*?)\]\s*$")


def parse_trust_list(text: str) -> list[dict]:
    """The trusts from `samba-tool domain trust list`'s one-line-per-trust answer, e.g. Type[External] Transitive[No] Direction[BOTH] Name[other.example]."""
    return [{"type": m.group(1), "transitive": m.group(2), "direction": m.group(3), "name": m.group(4)} for m in _TRUST_LINE.finditer(text or "")]


# ---- Privileged Access & Tiering: real group membership, not the "adminCount" shortcut --------------------------------------------
# Samba does not run SDProp, the background job Windows uses to keep "adminCount" stamped on privileged accounts (see
# https://bugzilla.samba.org/show_bug.cgi?id=13954): an account added to one of these groups may never get the flag set, so a
# page that trusted adminCount could quietly miss a real administrator. Reading who is actually in each group avoids that
# gap entirely, at the cost of needing the group names themselves rather than one flag.
PRIV_GROUPS = ("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
               "Account Operators", "Backup Operators", "Server Operators", "Print Operators",
               "Group Policy Creator Owners")

# userAccountControl bits this page looks for (the same bits Windows itself uses; Samba keeps this one attribute reliably,
# since it is read and written directly on the account, not propagated by SDProp).
UF_ACCOUNTDISABLE = 0x0002
UF_DONT_EXPIRE_PASSWD = 0x10000
UF_DONT_REQUIRE_PREAUTH = 0x400000

_UAC_LINE = re.compile(r"(?im)^\s*userAccountControl\s*:\s*(\d+)\s*$")


def parse_user_flags(ldif_text: str) -> dict:
    """The risk flags this page cares about, read from `samba-tool user show`'s LDIF answer."""
    m = _UAC_LINE.search(ldif_text or "")
    if not m:
        return {"disabled": None, "password_never_expires": None, "preauth_not_required": None}
    uac = int(m.group(1))
    return {"disabled": bool(uac & UF_ACCOUNTDISABLE),
            "password_never_expires": bool(uac & UF_DONT_EXPIRE_PASSWD),
            "preauth_not_required": bool(uac & UF_DONT_REQUIRE_PREAUTH)}


def build_privileged_report(groups: dict, users: dict) -> dict:
    """Turns the agent's raw {groups: {name: [members]}, users: {name: ldif}} into the page's shape: one row per privileged
    account, which of the groups above put it on this list, and its risk flags. A group absent from `groups` means the
    group itself does not exist in this domain (not that it has no members -- an existing, empty group still gets a key)."""
    by_user: dict[str, list[str]] = {}
    for group, members in (groups or {}).items():
        for m in members:
            by_user.setdefault(m, []).append(group)
    rows = [{"user": user, "groups": sorted(member_of), **parse_user_flags((users or {}).get(user, ""))}
            for user, member_of in sorted(by_user.items())]
    present = {g for g in (groups or {})}
    return {"users": rows, "groups_present": sorted(g for g in PRIV_GROUPS if g in present),
            "groups_absent": sorted(g for g in PRIV_GROUPS if g not in present)}


# ---- Fine-Grained Password Policies (PSOs): command-generator only, like Trusts above -- creating or changing one touches how every
# account it covers signs in, so this checks the answers and gets the commands right, and leaves running them to the administrator.
# Only the settings with confirmed, documented samba-tool syntax are offered; account-lockout flags are left to "Manually configure"
# (samba-tool domain passwordsettings pso create --help) rather than this page guessing at flag names it has not verified.
RE_PSO_NAME = re.compile(r'^[^\x00-\x1f\x7f,"\\]{1,64}$')


def clean_pso_name(name: str) -> str:
    name = str(name or "").strip()
    if not RE_PSO_NAME.match(name):
        raise DirError("Give the policy a short name (1 to 64 characters), with no commas, quotes or backslashes.")
    return name


def clean_pso_target(name: str) -> str:
    """A user or group this policy applies to. Built-in AD group names (like "Domain Admins") have spaces, so this is looser than a username."""
    name = str(name or "").strip()
    if not RE_PSO_NAME.match(name):
        raise DirError("Give the account or group this policy applies to.")
    return name


def _pso_precedence(value) -> int:
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        raise DirError("Precedence is a whole number; when more than one policy could apply to someone, the lower number wins.") from None
    if n < 1:
        raise DirError("Precedence must be 1 or higher.")
    return n


def _pso_nonneg_int(value, what: str) -> int:
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        raise DirError(f"{what} must be a whole number.") from None
    if n < 0:
        raise DirError(f"{what} cannot be negative.")
    return n


def pso_create_plan(name: str, precedence, target: str, *, complexity: str = "", min_pwd_length: str = "",
                     history_length: str = "", min_pwd_age: str = "", max_pwd_age: str = "") -> dict:
    """Checks a "create a password policy" wizard's answers and returns the two samba-tool commands to run: creating the policy, then
    applying it to the chosen user or group. A setting left blank is simply not passed, so samba-tool's own default applies to it."""
    name = clean_pso_name(name)
    n = _pso_precedence(precedence)
    target = clean_pso_target(target)
    flags = []
    if str(complexity).strip():
        complexity = str(complexity).strip().lower()
        if complexity not in ("on", "off"):
            raise DirError("Complexity is either on or off.")
        flags.append(f"--complexity={complexity}")
    if str(min_pwd_length).strip():
        flags.append(f"--min-pwd-length={_pso_nonneg_int(min_pwd_length, 'Minimum password length')}")
    if str(history_length).strip():
        flags.append(f"--history-length={_pso_nonneg_int(history_length, 'Password history length')}")
    if str(min_pwd_age).strip():
        flags.append(f"--min-pwd-age={_pso_nonneg_int(min_pwd_age, 'Minimum password age')}")
    if str(max_pwd_age).strip():
        flags.append(f"--max-pwd-age={_pso_nonneg_int(max_pwd_age, 'Maximum password age')}")
    create_command = " ".join(["samba-tool domain passwordsettings pso create", f'"{name}"', str(n), *flags])
    apply_command = f'samba-tool domain passwordsettings pso apply "{name}" "{target}"'
    return {"name": name, "precedence": n, "target": target, "create_command": create_command, "apply_command": apply_command}


# ---- AD Backup & Disaster Recovery: command-generator only, same as Trusts and the PSO functions above -------------------------------
RE_ABS_PATH = re.compile(r"""^/[^\x00-\x1f\x7f\s"'$`]*$""")


def clean_path(path: str, what: str = "The path") -> str:
    path = str(path or "").strip()
    if not path or len(path) > 255 or not RE_ABS_PATH.match(path):
        raise DirError(f"{what} must be an absolute path on the directory server, like /var/backups/yado-domain.")
    return path


def backup_online_plan(target_dir: str) -> dict:
    """Checks a "back up the domain" wizard's answer and returns the exact samba-tool command. This backs up the directory's own data (the
    domain database), not the server's disk -- a different thing from Yado One's own machine restore points. Online: no downtime needed."""
    target_dir = clean_path(target_dir, "The backup folder")
    command = f"samba-tool domain backup online --targetdir={target_dir} -U administrator"
    return {"target_dir": target_dir, "command": command}


def clean_server_name(name: str) -> str:
    """A short host name for a new domain controller -- unlike clean_label, an empty value is simply wrong here, never "the zone itself"."""
    name = str(name or "").strip().rstrip(".")
    if not name or "." in name or not RE_LABEL.match(name) or len(name) > 63:
        raise DirError("The new server's name must be 1 to 63 letters, digits or dashes, with no dots, like “dc1”.")
    return name.lower()


def backup_restore_plan(backup_file: str, new_server_name: str, target_dir: str) -> dict:
    """Checks a "restore from a backup" wizard's answers. This is a disaster-recovery command: it builds the files for a brand NEW domain
    controller from the backup file -- it does not patch the one you already have. See diradvanced.py's catalog entry for when this applies."""
    backup_file = clean_path(backup_file, "The backup file")
    target_dir = clean_path(target_dir, "The target folder")
    new_server_name = clean_server_name(new_server_name)
    command = f"samba-tool domain backup restore --backup-file={backup_file} --newservername={new_server_name} --targetdir={target_dir}"
    return {"backup_file": backup_file, "new_server_name": new_server_name, "target_dir": target_dir, "command": command}


# ---- Object Recovery: validators only. Restoring a deleted object (tombstone reanimation) has no samba-tool command and needs
# direct access to the directory database, which the appliance has no shell for, so the directory server does it -- see
# diradvancedsvc.recovery_restore and the agent's cmd_recovery_restore. This just checks what the page sends. -----------------------
RE_DN = re.compile(r"^[A-Za-z][\w-]*=[^,]+(?:,[A-Za-z][\w-]*=[^,]+)+$")


def clean_object_dn(dn: str) -> str:
    dn = str(dn or "").strip()
    if not dn or len(dn) > 2000 or not RE_DN.match(dn):
        raise DirError("That is not an object that can be restored.")
    return dn


def clean_container_dn(dn: str) -> str:
    """Where to restore an object into. Empty means "back where it used to live" (its lastKnownParent)."""
    dn = str(dn or "").strip()
    if not dn:
        return ""
    if len(dn) > 2000 or not RE_DN.match(dn):
        raise DirError("The place to restore it into must be a container, like OU=Staff,DC=corp,DC=local.")
    return dn


def base_dn_of(domain: str) -> str:
    """corp.local -> DC=corp,DC=local. Used to build schema and container names host-side."""
    parts = [p for p in str(domain or "").strip().strip(".").split(".") if p]
    return ",".join(f"DC={p}" for p in parts)


# ---- Schema Management: command-generator only. A schema change is permanent, so this builds the exact LDIF and command and leaves
# applying it, on the directory server and deliberately, to the administrator -- Yado One never makes the change itself. ------------
RE_SCHEMA_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,62}$")
RE_OID = re.compile(r"^\d+(?:\.\d+)+$")
SCHEMA_SYNTAXES = {
    "string": {"label": "Text", "syntax": "2.5.5.12", "om": 64},
    "integer": {"label": "Whole number", "syntax": "2.5.5.9", "om": 2},
    "largeint": {"label": "Large number", "syntax": "2.5.5.16", "om": 65},
    "boolean": {"label": "Yes / No", "syntax": "2.5.5.8", "om": 1},
    "time": {"label": "Date and time", "syntax": "2.5.5.11", "om": 24},
}


def clean_schema_name(name: str) -> str:
    name = str(name or "").strip()
    if not RE_SCHEMA_NAME.match(name):
        raise DirError("The name must start with a letter and use only letters, digits and hyphens (1 to 63 characters), like “acmeBadgeId”.")
    return name


def clean_oid(oid: str) -> str:
    oid = str(oid or "").strip()
    if not RE_OID.match(oid) or len(oid) > 255:
        raise DirError("The OID must be a dotted number from your own registered arc, like 1.3.6.1.4.1.XXXXX.1.1. Every attribute needs a unique one.")
    return oid


def schema_add_attribute_plan(name: str, oid: str, syntax: str, single: bool, base_dn: str) -> dict:
    """Builds the exact LDIF and ldbadd command to add one custom attribute to the schema. Applies nothing: a schema change cannot be
    undone, so it is a reference the administrator runs on the directory server, deliberately. See diradvanced.py's catalog entry."""
    name = clean_schema_name(name)
    oid = clean_oid(oid)
    s = SCHEMA_SYNTAXES.get(str(syntax or "").strip())
    if not s:
        raise DirError("Pick the kind of value: text, a whole number, a large number, yes/no, or a date and time.")
    base_dn = str(base_dn or "").strip()
    if not base_dn:
        raise DirError("The directory's base name is not known yet. Open this page once the directory is running.")
    schema_dn = f"CN=Schema,CN=Configuration,{base_dn}"
    ldif_lines = [
        f"dn: CN={name},{schema_dn}", "changetype: add", "objectClass: attributeSchema", f"cn: {name}",
        f"attributeID: {oid}", f"lDAPDisplayName: {name}", f"attributeSyntax: {s['syntax']}", f"oMSyntax: {s['om']}",
        f"isSingleValued: {'TRUE' if single else 'FALSE'}", "searchFlags: 0", "",
    ]
    ldif = "\n".join(ldif_lines)
    command = "ldbadd -H /var/lib/samba/private/sam.ldb --option='dsdb:schema update allowed'=true <<'EOF'\n" + ldif + "EOF"
    return {"name": name, "oid": oid, "syntax": s["label"], "single": bool(single), "ldif": ldif, "command": command}


# ---- Service Accounts (Linux/Unix gMSA): command-generator only, like Trusts/PSO/Schema. Needs Samba 4.21+ (checked host-side).
# Only the Linux/Unix path is offered: a gMSA created on a Samba-provisioned-from-scratch domain cannot be used by Windows clients
# (error 1069), confirmed as recently as Samba 4.23. The commands follow the documented samba-tool syntax. -------------------------
MIN_SAMBA_SVCACCT = (4, 21)
RE_SVC_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,18}$")
RE_PRINCIPAL = re.compile(r"^[A-Za-z0-9._$-]{1,64}$")


def samba_at_least(version: str, major: int, minor: int) -> bool:
    """True when a Samba version string like '4.22.1-Ubuntu' is at least major.minor. An unparseable/empty string is treated as good
    enough -- we never block on a version we cannot read; the caller decides what 'unknown' means."""
    m = re.match(r"\s*(\d+)\.(\d+)", str(version or ""))
    return (int(m.group(1)), int(m.group(2))) >= (major, minor) if m else True


def clean_svc_name(name: str) -> str:
    name = str(name or "").strip().rstrip("$")
    if not RE_SVC_NAME.match(name):
        raise DirError("The service account's name must start with a letter and be 1 to 19 letters, digits, hyphens or underscores, like “webapp01”.")
    return name


def svcacct_create_plan(name: str, dns_host: str, principals, base_dn: str) -> dict:
    """Checks a "create a service account" wizard's answers and returns the exact samba-tool commands. Nothing is written here -- a pure
    check, no agent call. The retrieval group's members are who may fetch the auto-rotating password. See diradvanced.py's catalog entry."""
    name = clean_svc_name(name)
    dns_host = clean_fqdn(dns_host, "The DNS host name")
    pr = [p.strip() for p in re.split(r"[,\s]+", str(principals or "")) if p.strip()]
    if not pr:
        raise DirError("List at least one computer or user allowed to fetch the password, like LINUXBOX$.")
    if len(pr) > 50:
        raise DirError("That is more than 50 computers or users for one service account.")
    for p in pr:
        if not RE_PRINCIPAL.match(p):
            raise DirError(f"“{p[:40]}” is not a valid computer or user name. A computer ends with a $, like LINUXBOX$.")
    base_dn = str(base_dn or "").strip()
    if not base_dn:
        raise DirError("The directory's base name is not known yet. Open this page once the directory is running.")
    group = f"{name}-readers"
    commands = [
        f'samba-tool group add "{group}" --group-scope=Global',
        f'samba-tool group addmembers "{group}" {",".join(pr)}',
        f"samba-tool service-account create --name={name} --dns-host-name={dns_host}",
        f'samba-tool service-account group-msa-membership add --name={name} --principal="CN={group},CN=Users,{base_dn}"',
    ]
    retrieve = [
        f"samba-tool user get-kerberos-ticket {name}$ --output-krb5-ccache=/tmp/{name}.ccache",
        f"samba-tool user getpassword {name}$ --attributes=msDS-ManagedPassword",
    ]
    return {"name": name, "dns_host": dns_host, "principals": pr, "group": group, "commands": commands, "retrieve": retrieve}
