"""The directory service's rules and wording that need no running server: checking names and passwords, the steps that join a Windows or Linux computer to
the domain, comparing package versions, and judging what the security checks found. Everything here is a plain function, so it is tested without a virtual machine."""
import hashlib
import ipaddress
import re
import secrets

from .crypto import PolicyError

DIR_VID = "d1ec7000ad"                      # the directory server's id inside VMOS: 10 hex digits like every machine's, so the firewall treats it as a machine
DIR_ZONE = "directory"
PUBLIC_SUFFIXES = {"com", "net", "org", "io", "co", "uk", "de", "fr", "nl", "eu", "us", "ca", "au", "info", "biz", "dev", "app", "cloud", "tech", "online", "site", "xyz", "me", "tv", "es", "it", "ru", "cn", "jp", "br", "in", "bg"}
PRIVATE_SUFFIXES = {"local": "local", "internal": "internal", "lan": "other", "home": "other", "corp": "other", "intranet": "other", "private": "other", "test": "other", "example": "other"}
BAD_SUFFIXES = {"localhost", "invalid", "arpa", "onion", "alt"}
RESERVED_NB = {"WORKGROUP", "DOMAIN", "LOCALHOST", "LOCAL", "BUILTIN", "NT", "NTAUTHORITY", "NT-AUTHORITY", "ADMINISTRATOR", "ANONYMOUS", "ANY", "GROUP", "SELF", "USERS"}
LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
NETBIOS = re.compile(r"^[A-Z0-9]([A-Z0-9-]{0,13}[A-Z0-9])?$")
HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?$")
USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$")
GROUP = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}[A-Za-z0-9._-]$|^[A-Za-z0-9]$")

POLICY_DEFAULT = {"min_len": 14, "complexity": True, "history": 24, "min_age": 0, "max_age": 0, "lock_threshold": 10, "lock_minutes": 30}
POLICY_LIMITS = {"min_len": (8, 64), "history": (0, 24), "min_age": (0, 998), "max_age": (0, 999), "lock_threshold": (0, 999), "lock_minutes": (1, 1440)}


class DirError(PolicyError):
    """A problem in plain words, shown to the administrator as it is (the web layer turns it into a 400 reply)."""


# ---- names ----------------------------------------------------------------------------------------------------------------------
def netbios_from(domain: str) -> str:
    first = (domain or "").split(".")[0].upper()
    first = re.sub(r"[^A-Z0-9-]", "", first).strip("-")[:15].strip("-")
    return first if first and first not in RESERVED_NB else (first + "AD")[:15] if first else "CORP"


def check_names(domain, netbios="", host="") -> dict:
    """Checks the three names and explains the choice in words. Raises DirError for a name that cannot work.
    Returns {"domain", "netbios", "host", "fqdn", "kind", "notes": [{"level": "info|warn", "text"}]}."""
    d = str(domain or "").strip().lower().strip(".")
    if not d:
        raise DirError("Type the name of your domain, for example corp.local or ad.example.com.")
    labels = d.split(".")
    if len(labels) < 2:
        raise DirError("The domain name needs at least two parts, such as corp.local. A single word like “corp” does not work with Windows.")
    if len(d) > 63 or any(not LABEL.match(x) for x in labels):
        raise DirError("A domain name may use only letters, digits and dashes, with dots between its parts, and be at most 63 characters.")
    tld = labels[-1]
    if tld in BAD_SUFFIXES:
        raise DirError(f"“.{tld}” is reserved and cannot be used for a domain.")
    if tld.isdigit():
        raise DirError("The last part of a domain name cannot be only digits.")
    nb = str(netbios or "").strip().upper() or netbios_from(d)
    if not NETBIOS.match(nb) or nb in RESERVED_NB:
        raise DirError("The short name (used by older Windows tools, like CORP\\alice) must be 1 to 15 letters, digits or dashes, and not a reserved word like WORKGROUP.")
    h = str(host or "").strip().lower() or "dc1"
    if not HOST.match(h) or h.upper() == nb:
        raise DirError("The server name must be 1 to 15 letters, digits or dashes, and different from the short domain name.")
    notes, kind = [], "other"
    if tld == "local":
        kind = "local"
        notes.append({"level": "info", "text": "“.local” is also used for automatic name finding on home networks (mDNS). It works for testing and for most Windows computers, but some Linux computers "
                                              "need one extra setting (the join steps below include it), and no public certificate can ever be issued for it. For a domain you will keep, a "
                                              "name you own is better, such as ad.yourcompany.com."})
    elif tld in PRIVATE_SUFFIXES and tld != "local":
        kind = PRIVATE_SUFFIXES[tld] if PRIVATE_SUFFIXES[tld] != "other" else "private"
        notes.append({"level": "info", "text": f"“.{tld}” is not a real Internet name, so it stays private to your network. That is fine."})
    elif tld in PUBLIC_SUFFIXES or len(tld) >= 2:
        kind = "public"
        if len(labels) == 2:
            notes.append({"level": "warn", "text": f"{d} looks like a name on the public Internet. Use it only if you own it, and prefer a part of it such as ad.{d}: "
                                                  "otherwise your computers could not reach the real website at that name."})
        else:
            notes.append({"level": "info", "text": f"{d} is under a name on the Internet. That works well if you own the name; computers inside will see this directory's answers for it."})
    return {"domain": d, "netbios": nb, "host": h, "fqdn": f"{h}.{d}", "kind": kind, "notes": notes}


# ---- passwords ------------------------------------------------------------------------------------------------------------------
def clean_policy(p) -> dict:
    p = {**POLICY_DEFAULT, **(p or {})}
    try:
        out = {"min_len": int(p["min_len"]), "complexity": bool(p["complexity"]), "history": int(p["history"]), "min_age": int(p["min_age"]), "max_age": int(p["max_age"]),
               "lock_threshold": int(p["lock_threshold"]), "lock_minutes": int(p["lock_minutes"])}
    except (TypeError, ValueError):
        raise DirError("The password rules must be numbers.") from None
    for k, (lo, hi) in POLICY_LIMITS.items():
        if not lo <= out[k] <= hi:
            raise DirError(f"That password rule must be between {lo} and {hi}.")
    if out["max_age"] and out["min_age"] >= out["max_age"]:
        raise DirError("A password cannot be required to stay longer than it may be kept.")
    return out


def password_problems(pw, policy, account="administrator") -> list[str]:
    """What is wrong with a password, in plain words (empty list: fine). The server enforces the same rules; checking here saves a long wait."""
    pol = clean_policy(policy)
    out = []
    if not isinstance(pw, str) or not pw:
        return ["Type a password."]
    if len(pw) > 127:
        out.append("A password may be at most 127 characters.")
    if re.search(r"[\x00-\x1f\x7f]", pw):
        out.append("A password cannot contain control characters.")
    if len(pw) < pol["min_len"]:
        out.append(f"Use at least {pol['min_len']} characters (you typed {len(pw)}).")
    if pol["complexity"]:
        classes = sum(bool(re.search(p, pw)) for p in (r"[A-Z]", r"[a-z]", r"[0-9]", r"[^A-Za-z0-9]"))
        if classes < 3:
            out.append("Mix at least three kinds of characters: capitals, small letters, digits, symbols.")
        if account and len(account) >= 3 and account.lower() in pw.lower():
            out.append(f"The password may not contain the account name “{account}”.")
    return out


def generate_password(policy=None) -> str:
    """A password that is easy to copy: letters, digits and - _ . + = only (nothing a shell or PowerShell treats specially), in groups of five so it can be read out."""
    pol = clean_policy(policy)
    n = max(20, pol["min_len"] + 4)
    up, lo, di, sy = "ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "-_.+="
    while True:
        chars = [secrets.choice(up), secrets.choice(lo), secrets.choice(di), secrets.choice(sy)] + [secrets.choice(up + lo + di) for _ in range(n - 4)]
        secrets.SystemRandom().shuffle(chars)
        pw = "".join(chars)
        if pw[0] in sy:
            pw = pw[1:] + pw[0]                     # never start with a dash or similar: some tools take that for an option
        if not password_problems(pw, pol, ""):
            return pw


# ---- the steps for joining a computer ---------------------------------------------------------------------------------------------
def join_info(domain, netbios, fqdn, dc_ip, gateway="", kind="other") -> dict:
    """What to tell the person once the domain is ready: the facts, and the exact text to type on a Windows, a Linux or a Mac computer."""
    d, nb = domain, netbios
    local = kind == "local" or d.endswith(".local")
    win_pre = [
        "# Open PowerShell as Administrator on the Windows computer, then run these one at a time.",
        "# 1. The computer must ask Yado One for names. This should show the address of the Yado One network gateway" + (f" ({gateway})" if gateway else "") + ":",
        "Get-DnsClientServerAddress -AddressFamily IPv4 | Format-Table InterfaceAlias, ServerAddresses",
        "# 2. The computer must be able to find the domain. This should list " + fqdn + ":",
        f"Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.{d}",
    ]
    if local:
        win_pre += ["# 3. For a .local domain, tell Windows to search it (only needed once):", f'Set-DnsClientGlobalSetting -SuffixSearchList @("{d}")']
    win_join = [f'Add-Computer -DomainName "{d}" -Credential "{nb}\\Administrator" -Restart',
                "# A box asks for the Administrator password you chose. The computer restarts, and joins the domain."]
    lin = [
        "#!/usr/bin/env bash",
        f"# Joins this Linux computer to {d}. Works on Ubuntu, Debian, Fedora, RHEL and compatible systems. Run it with:  bash join-domain.sh",
        "set -euo pipefail",
        f'DOMAIN="{d}"',
        'ADMIN="Administrator"',
        "if command -v apt-get >/dev/null; then",
        "  sudo apt-get update",
        "  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y realmd sssd sssd-tools adcli samba-common-bin krb5-user libnss-sss libpam-sss oddjob oddjob-mkhomedir packagekit chrony",
        "elif command -v dnf >/dev/null; then",
        "  sudo dnf install -y realmd sssd sssd-tools adcli samba-common-tools krb5-workstation oddjob oddjob-mkhomedir chrony",
        "else",
        '  echo "This script knows apt and dnf. Install realmd, sssd and adcli with your package manager, then run the realm commands below." >&2; exit 1',
        "fi",
    ]
    if local:
        lin += [
            "# .local is also the name of automatic name finding (mDNS). Make sure names ending in .local are asked of DNS, not of mDNS:",
            "if [ -f /etc/nsswitch.conf ]; then sudo sed -i -E 's/^hosts:.*/hosts: files dns myhostname/' /etc/nsswitch.conf; fi",
            "if systemctl is-active --quiet systemd-resolved; then",
            "  sudo mkdir -p /etc/systemd/resolved.conf.d",
            "  printf '[Resolve]\\nMulticastDNS=no\\nLLMNR=no\\n' | sudo tee /etc/systemd/resolved.conf.d/vmos-ad.conf >/dev/null",
            "  sudo systemctl restart systemd-resolved",
            "fi",
        ]
    lin += [
        'echo "Looking for the domain..."',
        'realm discover "$DOMAIN" || { echo "The domain was not found. Check that this computer gets its network settings from Yado One (DNS), and that the Directory page shows the service as running." >&2; exit 1; }',
        'echo "Joining (you will be asked for the Administrator password)..."',
        'sudo realm join --user="$ADMIN" "$DOMAIN"',
        "if command -v pam-auth-update >/dev/null; then sudo pam-auth-update --enable mkhomedir; fi",
        "if command -v authselect >/dev/null; then sudo authselect enable-feature with-mkhomedir 2>/dev/null || true; fi",
        'echo "Checking..."',
        'id "$ADMIN@$DOMAIN" && echo "Done: this computer is part of $DOMAIN."',
    ]
    ns = gateway or dc_ip
    mac_check = [
        "# Open Terminal on the Mac (you need an administrator account on it). Run these one at a time.",
        "# 1. The Mac must ask Yado One for names (it gets this by itself from Yado One's network). This should show the address of the Yado One network gateway" + (f" ({gateway})" if gateway else "") + ":",
        "scutil --dns | grep nameserver | head -3",
    ]
    if local:
        mac_check += ["# 2. A .local name is also used by Bonjour on a Mac. Tell the Mac to ask the directory's DNS for names ending in " + d + " (only needed once):",
                      "sudo mkdir -p /etc/resolver",
                      f"echo 'nameserver {ns}' | sudo tee /etc/resolver/{d}"]
    mac_check += [f"# {3 if local else 2}. The Mac must be able to find the domain. This should list " + fqdn + ":", f"dig +short -t SRV _ldap._tcp.dc._msdcs.{d}"]
    mac_join = [f"sudo dsconfigad -add {d} -username Administrator -localhome enable -useuncpath disable -force",
                "# It asks for the Administrator password you chose. Then check:",
                "dsconfigad -show"]
    return {"domain": d, "netbios": nb, "fqdn": fqdn, "dc_ip": dc_ip, "gateway": gateway, "local": local,
            "windows_check": "\n".join(win_pre), "windows_join": "\n".join(win_join), "linux_script": "\n".join(lin) + "\n",
            "mac_check": "\n".join(mac_check), "mac_join": "\n".join(mac_join),
            "login": f"{nb}\\Administrator   (or  Administrator@{d})"}


# ---- package versions (Debian rules) ------------------------------------------------------------------------------------------------
def _order(c):
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _cmp_part(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        fa = fb = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ca = _order(a[i]) if i < len(a) else 0
            cb = _order(b[j]) if j < len(b) else 0
            if ca != cb:
                return -1 if ca < cb else 1
            i += 1
            j += 1
        while i < len(a) and a[i].isdigit():
            fa = fa * 10 + int(a[i])
            i += 1
        while j < len(b) and b[j].isdigit():
            fb = fb * 10 + int(b[j])
            j += 1
        if fa != fb:
            return -1 if fa < fb else 1
    return 0


def _split_version(v):
    epoch, _, rest = v.partition(":") if ":" in v and v.split(":", 1)[0].isdigit() else ("0", "", v)
    upstream, _, rev = rest.rpartition("-") if "-" in rest else (rest, "", "")
    return int(epoch), upstream, rev


def deb_compare(a: str, b: str) -> int:
    """-1, 0 or 1 like `dpkg --compare-versions`."""
    ea, ua, ra = _split_version(a)
    eb, ub, rb = _split_version(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _cmp_part(ua, ub) or _cmp_part(ra, rb)


def parse_packages_index(text: str) -> dict:
    """{package: newest version} from the text of an Ubuntu "Packages" file."""
    out, name, ver = {}, None, None
    for line in text.splitlines() + [""]:
        if line.startswith("Package: "):
            name = line[9:].strip()
        elif line.startswith("Version: "):
            ver = line[9:].strip()
        elif not line.strip():
            if name and ver and (name not in out or deb_compare(ver, out[name]) > 0):
                out[name] = ver
            name = ver = None
    return out


def outdated(installed: list[dict], newest: dict) -> list[dict]:
    """The installed packages (manifest entries n/v/s) for which the archive holds a newer version."""
    out = []
    for p in installed:
        nv = newest.get(p["n"])
        if nv and deb_compare(nv, p["v"]) > 0:
            out.append({"name": p["n"], "have": p["v"], "new": nv})
    return out


# ---- what the security checks found ----------------------------------------------------------------------------------------------
SEVERITY = {"critical": 3, "high": 2, "warn": 1, "info": 0}
AGENT_POLICY = 3                           # the first version of the directory server's helper that can make and read Group Policy objects (gpo.*)
AGENT_VERIFY = 2                            # the first version of the directory server's own helper that can check a password for the VMOS portal (users.verify)
AGENT_SHELL = 5                             # the first version of the directory server's helper that can run the Terminal tab's commands (shell.run)
AGENT_ADVANCED = 4                          # the first version of the directory server's helper that can browse DNS zones and test DNS (dns.*), for Advanced Services
AGENT_SCRIPTS = 6                           # the first version that accepts a start-up PowerShell script in a GPO (gpo.write with Machine\Scripts files), for the health-check deploy GPO
AGENT_ADVANCED2 = 7                          # the first version with Object Recovery (recovery.list/restore) and the Schema view (schema.list), for the second wave of Advanced Services
AGENT_SVCACCT = 8                            # the first version that can list group managed service accounts (svcacct.list), for the Service Accounts card


def alert(aid, level, title, detail="", fix="", cve=""):
    return {"id": aid, "level": level if level in SEVERITY else "info", "title": title[:140], "detail": detail[:600], "fix": fix[:400], "cve": cve}


def diff_privileged(baseline: dict, now: dict) -> list[dict]:
    """People who appeared in (or left) a powerful group since VMOS last knew: the first sign that someone has taken over, or that an administrator changed it elsewhere."""
    out = []
    for g, members in (now or {}).items():
        old = set((baseline or {}).get(g) or [])
        new = set(members)
        added = sorted(new - old)
        if baseline is not None and added:
            out.append(alert(f"priv:{g}", "critical" if g in ("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators") else "high",
                             f"New member in “{g}”: {', '.join(added[:5])}",
                             "This group controls the whole domain. If you did not add them from the Directory page, or from the Windows administration tools yourself, treat it as an attack.",
                             "Open Users and groups, check the member, and remove them if you do not know them. Then change the Administrator password."))
    return out


def judge_integrity(integ: dict) -> list[dict]:
    """Turns the guest's answer about risky settings into alerts."""
    out = []
    if not isinstance(integ, dict):
        return out
    if integ.get("preauth_off"):
        out.append(alert("preauth", "high", "Accounts that can be attacked offline: " + ", ".join(integ["preauth_off"][:4]),
                         "These accounts do not ask for proof before handing out an encrypted ticket, so anyone on the network can try to guess their passwords at leisure.",
                         "Turn “Do not require Kerberos preauthentication” off for these accounts."))
    if integ.get("unconstrained"):
        out.append(alert("deleg", "high", "Accounts allowed to act as anyone: " + ", ".join(integ["unconstrained"][:4]), "A computer with this right can pretend to be any user that signs in to it.", "Remove “trusted for delegation” unless you are sure you need it."))
    if integ.get("maq", 0) != 0:
        out.append(alert("maq", "high", "Any user may add computers to the domain", "The limit on computers a user may add was changed from zero.", "Open the Security checks and press Fix, or set it to zero again."))
    if integ.get("plaintext"):
        out.append(alert("plaintext", "critical", "Passwords are stored in a reversible form", "The domain was told to keep plain passwords.", "Turn it off in the password rules."))
    if integ.get("guest_enabled"):
        out.append(alert("guest", "high", "The Guest account is switched on", "", "Switch the Guest account off."))
    age = integ.get("krbtgt_age_days")
    if isinstance(age, int) and age > 400:
        out.append(alert("krbtgt", "warn", f"The ticket-signing key is {age} days old", "The key that signs every sign-in ticket should be changed about once a year, so that a stolen copy stops working.", "Use “Renew the ticket-signing key” on the Directory page."))
    spn = [u for u in integ.get("spn_users", []) if u.lower() not in ("krbtgt",)]
    if spn:
        out.append(alert("spn", "warn", "User accounts that run a service: " + ", ".join(spn[:4]), "Their passwords can be guessed offline by any user. Give them very long passwords.", "Use a long random password for each, or a managed service account."))
    return out


def exposure_alert(cve, priority, summary, status, package):
    lvl = {"critical": "critical", "high": "high", "medium": "warn"}.get((priority or "").lower(), "info")
    if lvl == "info":
        return None
    word = "A fix is being prepared by Ubuntu" if status == "pending" else "Ubuntu has not released a fix yet"
    return alert(f"cve:{cve}", lvl, f"{cve} in {package}: {word}", (summary or "")[:500],
                 "Yado One checks every few hours and installs the fix by itself as soon as it exists. Until then: let only the computers that need the domain reach it, and watch the alerts.", cve)


def build_hash(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def pick_subnet(taken: list[str], prefix=28) -> str:
    """A small private network for the directory server's own zone that does not overlap any zone VMOS already has."""
    nets = []
    for t in taken:
        try:
            nets.append(ipaddress.ip_network(t, strict=False))
        except ValueError:
            continue
    for k in range(0, 256):
        cand = ipaddress.ip_network(f"10.247.{k}.0/{prefix}")
        if not any(cand.overlaps(n) for n in nets):
            return str(cand)
    raise DirError("No free private network was found for the directory server's zone. Choose an existing zone instead.")
