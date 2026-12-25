"""Directory Services: the Terminal tab. Pure functions, no I/O (the directory server runs the result, see diradvancedsvc-style `dirshellsvc.py`).

Two languages are accepted:
  * Bash: `samba-tool ...` (and a few read-only helpers: wbinfo, host, dig, testparm, klist). One command per line: no pipes, `;`, `&&`, redirects or `$(...)`.
  * PowerShell: the common ActiveDirectory and DnsServer cmdlets, translated to the `samba-tool` command Samba AD understands. Anything else typed
    in PowerShell that begins with `samba-tool` runs as that program, as it would in a real PowerShell window.

`translate(mode, line)` returns {"steps": [argv, ...], "shown": ["samba-tool ...", ...], "read_only": bool, "needs_dns_password": bool, "notes": [...]}
or raises ShellError with a plain-words message. Nothing here ever runs through a shell: the answer is a list of argument lists.
The directory server's helper checks the same allow-list again (tools/directory/overlay/usr/local/lib/vmos-dir/agent.py, `shell.run`)."""
from __future__ import annotations

import re
import shlex

DOMAIN_DN = "@DOMAIN_DN@"                     # the directory server swaps this for the domain's own distinguished name (DC=corp,DC=local)
MAX_LINE = 600


class ShellError(ValueError):
    """Something the administrator typed that cannot be run (the message says what, in plain words)."""


# ---- what may run -----------------------------------------------------------------------------------------------------------
# samba-tool area -> the sub-commands allowed (None = all of that area). Anything that rebuilds, joins, demotes or restores a domain controller is left out on
# purpose: it is done from the Directory page, with its own safeguards.
READ_SUBS = {"list", "show", "listmembers", "listall", "info", "level", "zonelist", "query", "showrepl", "sysvolcheck", "getlink", "dump", "ls", "check"}
SAMBA_ALLOWED = {
    "user": {"list", "show", "create", "delete", "enable", "disable", "setpassword", "unlock", "move", "rename", "setexpiry"},
    "group": {"list", "listmembers", "show", "add", "delete", "addmembers", "removemembers", "move", "stats"},
    "computer": {"list", "show", "create", "delete", "move"},
    "ou": {"list", "listobjects", "create", "delete", "move", "rename"},
    "contact": {"list", "show", "create", "delete"},
    "dns": {"zonelist", "query", "add", "delete", "update", "zoneinfo", "serverinfo", "roothints", "zonecreate", "zonedelete"},
    "domain": {"info", "level", "passwordsettings", "tombstones", "trust", "schemaupgrade"},
    "fsmo": {"show"},
    "drs": {"showrepl", "bind", "options"},
    "spn": {"list", "add", "delete"},
    "gpo": {"listall", "list", "show", "getlink", "fetch"},
    "ntacl": {"sysvolcheck", "sysvolreset", "get"},
    "sites": {"list", "view"},
    "delegation": {"show", "for-any-service", "for-any-protocol", "add-service", "del-service"},
    "dbcheck": None,
    "time": None,
    "testparm": None,
    "processes": None,
    "visualize": {"ntdsconn"},
    "schema": {"attribute", "objectclass"},
}
HELPERS = {"wbinfo": {"-u", "-g", "-t", "-P", "--ping-dc", "--domain-info", "-D", "--own-domain", "--all-domains", "-p"},
           "host": None, "dig": None, "klist": None}
BLOCKED_WORDS = {"-U", "--username"}          # the account is the directory server's own; the password never travels in a typed command


def allowed(argv) -> str:
    """"" when the argument list may run on the directory server, otherwise the reason it may not."""
    if not argv:
        return "Type a command."
    prog = argv[0]
    if prog == "samba-tool":
        if len(argv) < 2:
            return "samba-tool needs a sub-command, for example: samba-tool user list"
        area = argv[1]
        if area not in SAMBA_ALLOWED:
            return f"“samba-tool {area}” is not available in this terminal. Joining, demoting, provisioning and restoring a domain controller are done from the Directory page."
        subs = SAMBA_ALLOWED[area]
        if subs is not None:
            sub = argv[2] if len(argv) > 2 else ""
            if sub not in subs:
                return f"“samba-tool {area} {sub}”".replace("  ", " ") + " is not available in this terminal. Try: samba-tool " + area + " --help"
        if area == "domain" and len(argv) > 2 and argv[2] == "trust" and not (len(argv) > 3 and argv[3] in ("list", "show", "namespaces")):
            return "Creating or removing a trust needs a conversation with the other domain: see Advanced Services, Trust Relationships, which shows the exact command."
        if any(a in BLOCKED_WORDS or a.startswith("--username") for a in argv[2:]):
            return "The terminal signs in for you where a command needs it. Leave out -U / --username."
        return ""
    if prog in HELPERS:
        opts = HELPERS[prog]
        if opts is not None and not all(a in opts for a in argv[1:] if a.startswith("-")):
            return f"“{prog}” is only allowed with: {' '.join(sorted(opts))}"
        if prog in ("host", "dig") and any(a.startswith("@") and a not in ("@127.0.0.1", "@localhost") for a in argv[1:]):
            return "DNS lookups here ask the directory server itself (@127.0.0.1)."
        return ""
    return f"“{prog}” is not available here. This terminal runs samba-tool (and wbinfo, host, dig, klist)."


def is_read_only(argv) -> bool:
    if argv[0] != "samba-tool":
        return True
    area = argv[1]
    sub = argv[2] if len(argv) > 2 else ""
    if area in ("time", "testparm", "processes", "visualize", "schema"):
        return True
    if area == "dbcheck":
        return "--fix" not in argv
    if area == "domain":
        rest = argv[3:]
        if sub == "info":
            return True
        if sub == "level":
            return rest[:1] == ["show"]
        if sub == "passwordsettings":
            return rest[:1] == ["show"] or rest[:2] in (["pso", "list"], ["pso", "show"])
        return sub == "trust"                    # only list / show / namespaces get this far (see allowed())
    if area == "ntacl":
        return sub in ("sysvolcheck", "get")
    if area == "drs":
        return sub == "showrepl"
    if area == "delegation":
        return sub == "show"
    if area == "dns":
        return sub in ("zonelist", "query", "zoneinfo", "serverinfo", "roothints")
    return sub in READ_SUBS


def needs_dns_password(argv) -> bool:
    return argv[0] == "samba-tool" and len(argv) > 1 and argv[1] == "dns"


# ---- Bash ------------------------------------------------------------------------------------------------------------------
BASH_BAD = re.compile(r"(\|\||&&|[|;&<>`]|\$\(|\$\{|\\\n)")


def parse_bash(line: str) -> list[str]:
    line = line.strip()
    if BASH_BAD.search(re.sub(r"'[^']*'|\"[^\"]*\"", "", line)):
        raise ShellError("One command per line, please: pipes (|), ; && & redirects (< >) and $( ) are not supported in this terminal.")
    try:
        argv = shlex.split(line)
    except ValueError:
        raise ShellError("There is a quote that is never closed.") from None
    if argv and argv[0] == "sudo":
        argv = argv[1:]                         # the terminal already runs with the rights it needs
    return argv


def translate_bash(line: str) -> dict:
    argv = parse_bash(line)
    why = allowed(argv)
    if why:
        raise ShellError(why)
    return _plan([argv], [])


# ---- PowerShell -------------------------------------------------------------------------------------------------------------
def _tokens(line: str) -> list[str]:
    """Splits a PowerShell line into words. Quotes are removed; a word made of quoted and bare pieces and commas ("a","b" or anna,'it.ben') is one word;
    a ( ) group is kept as one token like "(ConvertTo-SecureString 'x' -AsPlainText -Force)"."""
    out, i, n = [], 0, len(line)
    while i < n:
        c = line[i]
        if c.isspace():
            i += 1
            continue
        if c == "(":
            depth, j, q = 1, i + 1, ""
            while j < n and depth:
                ch = line[j]
                if q:
                    if ch == q:
                        q = ""
                elif ch in "'\"":
                    q = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                j += 1
            if depth:
                raise ShellError("A bracket ( is never closed.")
            out.append("(" + line[i + 1:j - 1] + ")")
            i = j
            continue
        buf, quoted = [], False
        while i < n and not line[i].isspace() and line[i] != "(":
            c = line[i]
            if c in "'\"":
                quoted = True
                j = i + 1
                while j < n:
                    if line[j] == c:
                        if j + 1 < n and line[j + 1] == c:
                            buf.append(c)
                            j += 2
                            continue
                        break
                    if c == '"' and line[j] == "`" and j + 1 < n:
                        buf.append(line[j + 1])
                        j += 2
                        continue
                    buf.append(line[j])
                    j += 1
                else:
                    raise ShellError("There is a quote that is never closed.")
                i = j + 1
            else:
                if c == ",":
                    quoted = True
                buf.append(c)
                i += 1
        word = "".join(buf)
        out.append(("\x00" + word) if quoted and not word.startswith("-") else word)
    return out


def _plain(tok: str) -> str:
    return tok[1:] if tok.startswith("\x00") else tok


def _secure(tok: str) -> str:
    """-AccountPassword (ConvertTo-SecureString "x" -AsPlainText -Force) or a plain quoted password."""
    t = _plain(tok)
    if t.startswith("(") and t.endswith(")"):
        inner = _tokens(t[1:-1])
        if inner and inner[0].lower() == "convertto-securestring":
            rest = [_plain(x) for x in inner[1:] if not x.startswith("-")]
            if rest:
                return rest[0]
        raise ShellError("Write the password as (ConvertTo-SecureString \"the password\" -AsPlainText -Force).")
    return t


def _params(tokens: list[str]) -> tuple[dict, list[str]]:
    """{lower-case name without the dash: value}, plus the loose words. A switch has the value True. A name followed by another -name is a switch."""
    p, loose, i = {}, [], 0
    while i < len(tokens):
        t = tokens[i]
        if t.startswith("-") and not t.startswith("\x00") and len(t) > 1 and not re.match(r"^-\d", t):
            name = t[1:].lower()
            if ":" in name:
                name, val = name.split(":", 1)
                p[name] = val
                i += 1
                continue
            if i + 1 < len(tokens) and not (tokens[i + 1].startswith("-") and not tokens[i + 1].startswith("\x00") and len(tokens[i + 1]) > 1 and not re.match(r"^-\d", tokens[i + 1])):
                p[name] = tokens[i + 1]
                i += 2
            else:
                p[name] = True
                i += 1
        else:
            loose.append(t)
            i += 1
    return p, loose


def _val(p, *names, default=None):
    for n in names:
        if n in p and p[n] is not True:
            return _plain(p[n])
    return default


def _ident(p, loose, *names):
    v = _val(p, "identity", *names)
    if v is None and loose:
        v = _plain(loose[0])
    if v is None:
        return None
    v = v.strip()
    if v.lower().startswith("cn="):                 # a distinguished name: the first CN= is the name samba-tool wants
        v = v.split(",", 1)[0][3:]
    return v.replace("\\,", ",")


def _need_ident(p, loose, what, *names):
    v = _ident(p, loose, *names)
    if not v:
        raise ShellError(f"Say which {what}: add -Identity \"name\".")
    return v


def _list(v: str) -> str:
    return ",".join(x.strip() for x in _plain(v).split(",") if x.strip())


def _st(*a):
    return ["samba-tool", *a]


def _filter_all(p) -> bool:
    f = _val(p, "filter")
    return f is not None


def _ps_get_user(p, loose, notes):
    ident = _ident(p, loose)
    if ident:
        return [_st("user", "show", ident)]
    if _val(p, "filter") not in (None, "*"):
        notes.append("Only -Filter * is understood: this lists every user, so look for the one you want in the list.")
    return [_st("user", "list")]


def _ps_new_user(p, loose, notes):
    name = _val(p, "samaccountname") or _val(p, "name")
    if not name:
        raise ShellError("Give the new user a name: -Name \"jsmith\" (and -AccountPassword).")
    sam = _val(p, "samaccountname") or re.sub(r"\s+", ".", _val(p, "name")).lower()
    pw = _secure(p["accountpassword"]) if "accountpassword" in p and p["accountpassword"] is not True else None
    if not pw:
        raise ShellError("A new user needs a password: -AccountPassword (ConvertTo-SecureString \"Password\" -AsPlainText -Force).")
    argv = _st("user", "create", sam, pw)
    gn, sn = _val(p, "givenname"), _val(p, "surname")
    if gn:
        argv += ["--given-name", gn]
    if sn:
        argv += ["--surname", sn]
    if _val(p, "emailaddress"):
        argv += ["--mail-address", _val(p, "emailaddress")]
    if _val(p, "description"):
        argv += ["--description", _val(p, "description")]
    if _val(p, "path"):
        argv += ["--userou", re.sub(r",?\s*DC=.*$", "", _val(p, "path"), flags=re.I)]
    steps = [argv]
    if p.get("enabled") in (False, "$false", "0") or str(p.get("enabled", "")).lower() in ("$false", "false"):
        steps.append(_st("user", "disable", sam))
    return steps


def _ps_set_password(p, loose, notes):
    ident = _need_ident(p, loose, "user")
    pw = p.get("newpassword")
    if pw is None or pw is True:
        raise ShellError("Give the new password: -NewPassword (ConvertTo-SecureString \"Password\" -AsPlainText -Force).")
    return [_st("user", "setpassword", ident, "--newpassword=" + _secure(pw))]


def _simple(area, sub, what):
    def f(p, loose, notes):
        return [_st(area, sub, _need_ident(p, loose, what))]
    return f


def _ps_get_group(p, loose, notes):
    ident = _ident(p, loose)
    if ident:
        return [_st("group", "show", ident)]
    return [_st("group", "list")]


def _ps_new_group(p, loose, notes):
    name = _val(p, "name") or _val(p, "samaccountname")
    if not name:
        raise ShellError("Give the group a name: -Name \"Accounting\".")
    argv = _st("group", "add", name)
    if _val(p, "description"):
        argv += ["--description", _val(p, "description")]
    scope = (_val(p, "groupscope") or "").lower()
    cat = (_val(p, "groupcategory") or "").lower()
    if scope in ("domainlocal", "global", "universal"):
        argv += ["--group-scope", {"domainlocal": "Domain", "global": "Global", "universal": "Universal"}[scope]]
    if cat in ("security", "distribution"):
        argv += ["--group-type", cat.capitalize()]
    return [argv]


def _members(sub):
    def f(p, loose, notes):
        g = _need_ident(p, loose, "group")
        m = _val(p, "members", "member")
        if not m:
            raise ShellError("Say who: -Members \"user1\",\"user2\".")
        return [_st("group", sub, g, _list(m))]
    return f


def _ps_get_computer(p, loose, notes):
    ident = _ident(p, loose)
    if ident:
        return [_st("computer", "show", ident.rstrip("$"))]
    return [_st("computer", "list")]


def _ps_new_computer(p, loose, notes):
    name = _val(p, "name") or _val(p, "samaccountname")
    if not name:
        raise ShellError("Give the computer a name: -Name \"PC-01\".")
    return [_st("computer", "create", name.rstrip("$"))]


def _ps_get_ou(p, loose, notes):
    return [_st("ou", "list")]


def _ps_new_ou(p, loose, notes):
    name = _val(p, "name")
    if not name:
        raise ShellError("Give the unit a name: -Name \"Sales\".")
    path = _val(p, "path")
    dn = f"OU={name}" + (f",{path}" if path else f",{DOMAIN_DN}")
    return [_st("ou", "create", dn)]


def _ps_remove_ou(p, loose, notes):
    ident = _val(p, "identity") or (_plain(loose[0]) if loose else None)
    if not ident:
        raise ShellError("Say which unit: -Identity \"OU=Sales,DC=corp,DC=local\".")
    return [_st("ou", "delete", ident)]


def _ps_dns_records(p, loose, notes):
    z = _val(p, "zonename")
    if not z:
        raise ShellError("Say which zone: -ZoneName \"corp.local\".")
    return [_st("dns", "query", "127.0.0.1", z, _val(p, "name", default="@"), _val(p, "rrtype", default="ALL").upper())]


def _ps_dns_add(rtype, key):
    def f(p, loose, notes):
        z, n, v = _val(p, "zonename"), _val(p, "name"), _val(p, *key)
        if not (z and n and v):
            raise ShellError(f"Needs -ZoneName, -Name and -{key[0] if key[0] != 'ipv4address' else 'IPv4Address'} (and the record is a {rtype} record).")
        return [_st("dns", "add", "127.0.0.1", z, n, rtype, v)]
    return f


def _ps_dns_remove(p, loose, notes):
    z, n, t, v = _val(p, "zonename"), _val(p, "name"), (_val(p, "rrtype") or "").upper(), _val(p, "recorddata")
    if not (z and n and t and v):
        raise ShellError("Needs -ZoneName, -Name, -RRType and -RecordData (the value of the record to remove).")
    return [_st("dns", "delete", "127.0.0.1", z, n, t, v)]


CMDLETS = {
    "get-aduser": (_ps_get_user, True),
    "new-aduser": (_ps_new_user, False),
    "remove-aduser": (_simple("user", "delete", "user"), False),
    "enable-adaccount": (_simple("user", "enable", "account"), False),
    "disable-adaccount": (_simple("user", "disable", "account"), False),
    "unlock-adaccount": (_simple("user", "unlock", "account"), False),
    "set-adaccountpassword": (_ps_set_password, False),
    "get-adgroup": (_ps_get_group, True),
    "new-adgroup": (_ps_new_group, False),
    "remove-adgroup": (_simple("group", "delete", "group"), False),
    "add-adgroupmember": (_members("addmembers"), False),
    "remove-adgroupmember": (_members("removemembers"), False),
    "get-adgroupmember": (_simple("group", "listmembers", "group"), True),
    "get-adcomputer": (_ps_get_computer, True),
    "new-adcomputer": (_ps_new_computer, False),
    "remove-adcomputer": (lambda p, l, n: [_st("computer", "delete", _need_ident(p, l, "computer").rstrip("$"))], False),
    "get-adorganizationalunit": (_ps_get_ou, True),
    "new-adorganizationalunit": (_ps_new_ou, False),
    "remove-adorganizationalunit": (_ps_remove_ou, False),
    "get-addomain": (lambda p, l, n: [_st("domain", "info", "127.0.0.1")], True),
    "get-addomaincontroller": (lambda p, l, n: [_st("domain", "info", "127.0.0.1")], True),
    "get-adforest": (lambda p, l, n: [_st("domain", "level", "show")], True),
    "get-addefaultdomainpasswordpolicy": (lambda p, l, n: [_st("domain", "passwordsettings", "show")], True),
    "get-adfinegrainedpasswordpolicy": (lambda p, l, n: [_st("domain", "passwordsettings", "pso", "list")], True),
    "get-adreplicationfailure": (lambda p, l, n: [_st("drs", "showrepl")], True),
    "get-adreplicationpartnermetadata": (lambda p, l, n: [_st("drs", "showrepl")], True),
    "get-adtrust": (lambda p, l, n: [_st("domain", "trust", "list")], True),
    "get-dnsserverzone": (lambda p, l, n: [_st("dns", "zonelist", "127.0.0.1")], True),
    "get-dnsserverresourcerecord": (_ps_dns_records, True),
    "add-dnsserverresourcerecorda": (_ps_dns_add("A", ("ipv4address",)), False),
    "add-dnsserverresourcerecordaaaa": (_ps_dns_add("AAAA", ("ipv6address",)), False),
    "add-dnsserverresourcerecordcname": (_ps_dns_add("CNAME", ("hostnamealias",)), False),
    "remove-dnsserverresourcerecord": (_ps_dns_remove, False),
}
ALIASES = {"gu": "get-aduser", "gg": "get-adgroup", "ipconfig": None}


def _pipeline(line: str) -> tuple[str, list[str]]:
    """Splits off a trailing `| Select-Object ... / Format-Table / Format-List / Out-String / Sort-Object` : Samba's answer is shown as it is, and a note says so."""
    notes = []
    depth, q, cut = 0, "", None
    for i, ch in enumerate(line):
        if q:
            if ch == q:
                q = ""
        elif ch in "'\"":
            q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            cut = i
            break
    if cut is None:
        return line, notes
    tail = line[cut + 1:]
    if all(re.match(r"^\s*(select-object|format-table|format-list|out-string|sort-object|ft|fl|select)\b", seg, re.I) for seg in tail.split("|")):
        notes.append("Selecting and formatting columns is not needed: the whole answer from Samba is shown.")
        return line[:cut], notes
    raise ShellError("Only one command per line. A pipe is accepted at the end only for Select-Object, Format-Table, Format-List, Sort-Object and Out-String.")


def translate_ps(line: str) -> dict:
    line = line.strip()
    if re.match(r"^(samba-tool|wbinfo|host|dig|klist)\b", line, re.I):
        return translate_bash(line)                      # an external program typed in a PowerShell window runs as that program
    line, notes = _pipeline(line)
    toks = _tokens(line)
    if not toks:
        raise ShellError("Type a command.")
    cmd = _plain(toks[0]).lower()
    cmd = ALIASES.get(cmd) or cmd
    if cmd == "repadmin" or cmd == "repadmin.exe":
        if len(toks) > 1 and _plain(toks[1]).lower().lstrip("/") in ("showrepl", "replsummary"):
            return _plan([_st("drs", "showrepl")], notes)
        raise ShellError("Only “repadmin /showrepl” is translated.")
    if cmd == "dcdiag":
        return _plan([_st("dbcheck", "--cross-ncs")], notes + ["dcdiag is shown as Samba's own database check."])
    if cmd == "netdom":
        raise ShellError("netdom is a Windows tool. The directory's domain information is: Get-ADDomain.")
    if cmd not in CMDLETS:
        raise ShellError(f"“{_plain(toks[0])}” is not one of the commands this terminal translates yet. Type  help  to see them, or use samba-tool directly "
                         "(it runs here as it would in a PowerShell window).")
    fn, _ro = CMDLETS[cmd]
    p, loose = _params(toks[1:])
    for harmless in ("confirm", "erroraction", "verbose", "whatif", "passthru", "server", "credential", "properties", "searchbase", "searchscope", "resultsetsize", "force", "reset"):
        p.pop(harmless, None)
    steps = fn(p, loose, notes)
    return _plan(steps, notes)


def _plan(steps, notes) -> dict:
    for s in steps:
        why = allowed(s)
        if why:
            raise ShellError(why)
    return {"steps": steps, "shown": [shown(s) for s in steps], "read_only": all(is_read_only(s) for s in steps),
            "needs_dns_password": any(needs_dns_password(s) for s in steps), "notes": notes}


def shown(argv) -> str:
    """The command as it would be typed, with a password hidden."""
    out, hide = [], False
    for i, a in enumerate(argv):
        if hide:
            out.append("********")
            hide = False
            continue
        if argv[:3] == ["samba-tool", "user", "create"] and i == 4:
            out.append("********")
            continue
        if a.startswith("--newpassword="):
            out.append("--newpassword=********")
            continue
        out.append(shlex.quote(a) if re.search(r"[^\w@%+=:,./-]", a) else a)
    return " ".join(out)


def translate(mode: str, line: str) -> dict:
    line = (line or "").strip()
    if not line:
        raise ShellError("Type a command.")
    if len(line) > MAX_LINE:
        raise ShellError("That line is too long.")
    if "\n" in line or "\r" in line or "\x00" in line:
        raise ShellError("One command per line, please.")
    if mode == "bash":
        return translate_bash(line)
    if mode == "powershell":
        return translate_ps(line)
    raise ShellError("Choose Bash or PowerShell.")


# ---- the drop-down of best-practice maintenance and clean-up commands ------------------------------------------------------------
# Each has the Bash form and the PowerShell form; "changes" says whether it alters the directory.
CATALOG = [
    {"id": "overview", "group": "Look", "title": "Domain overview", "changes": False,
     "about": "Shows the domain's name, its directory server and the site it is in. The first thing to check when something looks wrong.",
     "bash": "samba-tool domain info 127.0.0.1", "powershell": "Get-ADDomain"},
    {"id": "level", "group": "Look", "title": "Functional level of the domain", "changes": False,
     "about": "The oldest kind of Windows server the domain still supports. Raising it turns on newer security features, but only once no older servers remain.",
     "bash": "samba-tool domain level show", "powershell": "Get-ADForest"},
    {"id": "fsmo", "group": "Look", "title": "Who holds the special roles (FSMO)", "changes": False,
     "about": "Lists the five special roles of an Active Directory domain and which directory server holds each. With one directory server it holds all of them.",
     "bash": "samba-tool fsmo show", "powershell": "samba-tool fsmo show"},
    {"id": "passwords", "group": "Look", "title": "Password and lock-out rules", "changes": False,
     "about": "Shows the minimum length, complexity, history, age and lock-out rules every domain account follows. Best practice is at least 14 characters and a lock-out after a few wrong tries.",
     "bash": "samba-tool domain passwordsettings show", "powershell": "Get-ADDefaultDomainPasswordPolicy"},
    {"id": "domadmins", "group": "Security review", "title": "Who is a Domain Admin", "changes": False,
     "about": "Lists everyone in Domain Admins, the group that can do anything in the domain. Review it often: it should be a very short list of named people, with no shared or forgotten accounts.",
     "bash": "samba-tool group listmembers \"Domain Admins\"", "powershell": "Get-ADGroupMember -Identity \"Domain Admins\""},
    {"id": "entadmins", "group": "Security review", "title": "Who is an Enterprise or Schema Admin", "changes": False,
     "about": "These two groups are only needed for rare forest-wide changes. Best practice is to keep them empty and add someone only for the moment it is needed.",
     "bash": "samba-tool group listmembers \"Enterprise Admins\"", "powershell": "Get-ADGroupMember -Identity \"Schema Admins\""},
    {"id": "users", "group": "Security review", "title": "List every user", "changes": False,
     "about": "All the domain's user accounts. Look for people who have left, test accounts and names nobody recognises, then disable or delete them.",
     "bash": "samba-tool user list", "powershell": "Get-ADUser -Filter *"},
    {"id": "computers", "group": "Security review", "title": "List every computer", "changes": False,
     "about": "All computers joined to the domain. A computer that was reinstalled or thrown away should be removed, or its old account stays a way in.",
     "bash": "samba-tool computer list", "powershell": "Get-ADComputer -Filter *"},
    {"id": "trusts", "group": "Security review", "title": "Trusts to other domains", "changes": False,
     "about": "Lists the other domains this one trusts. Remove any trust nobody can explain: it lets that domain's people reach yours.",
     "bash": "samba-tool domain trust list", "powershell": "Get-ADTrust -Filter *"},
    {"id": "dbcheck", "group": "Health", "title": "Check the directory database (read only)", "changes": False,
     "about": "Reads the whole directory database and reports anything inconsistent, such as broken links between objects. It changes nothing. Run it monthly and before and after big changes.",
     "bash": "samba-tool dbcheck --cross-ncs", "powershell": "dcdiag"},
    {"id": "dbfix", "group": "Clean-up", "title": "Repair what the database check found", "changes": True,
     "about": "Fixes the problems the check above reports, saying yes to each repair. Take a restore point first (Directory page, Restore points). Only needed when the check lists problems.",
     "bash": "samba-tool dbcheck --cross-ncs --fix --yes", "powershell": "samba-tool dbcheck --cross-ncs --fix --yes"},
    {"id": "tombstones", "group": "Clean-up", "title": "Remove deleted objects that are past their time", "changes": True,
     "about": "When something is deleted from the directory a marker (a tombstone) stays for a while. This permanently removes the markers that are past their keep-time, which keeps the database small.",
     "bash": "samba-tool domain tombstones expunge", "powershell": "samba-tool domain tombstones expunge"},
    {"id": "sysvol", "group": "Health", "title": "Check the file permissions of SYSVOL (read only)", "changes": False,
     "about": "SYSVOL is the shared folder that hands out Group Policy. Wrong permissions stop policies from applying. This only checks.",
     "bash": "samba-tool ntacl sysvolcheck", "powershell": "samba-tool ntacl sysvolcheck"},
    {"id": "sysvolfix", "group": "Clean-up", "title": "Reset the file permissions of SYSVOL", "changes": True,
     "about": "Puts SYSVOL's permissions back to what Active Directory expects. Use it when the check above reports problems, or after restoring files by hand.",
     "bash": "samba-tool ntacl sysvolreset", "powershell": "samba-tool ntacl sysvolreset"},
    {"id": "repl", "group": "Health", "title": "Replication status", "changes": False,
     "about": "Shows how this directory server shares changes with the others. With a single directory server it shows only itself, which is normal.",
     "bash": "samba-tool drs showrepl", "powershell": "repadmin /showrepl"},
    {"id": "dnszones", "group": "Health", "title": "List the DNS zones", "changes": False,
     "about": "The DNS zones the directory keeps. Needs the domain Administrator's password, which is asked for once and is not kept.",
     "bash": "samba-tool dns zonelist 127.0.0.1", "powershell": "Get-DnsServerZone"},
    {"id": "gpos", "group": "Look", "title": "List the Group Policy objects", "changes": False,
     "about": "Every Group Policy object in the domain, with its id and where it is stored. Delete policies nobody needs: each one slows sign-in a little.",
     "bash": "samba-tool gpo listall", "powershell": "samba-tool gpo listall"},
    {"id": "time", "group": "Health", "title": "Check the directory server's clock", "changes": False,
     "about": "Kerberos sign-in stops working when a computer's clock is more than five minutes out from the directory server's. This shows the server's time.",
     "bash": "samba-tool time 127.0.0.1", "powershell": "samba-tool time 127.0.0.1"},
]


def public_catalog() -> list[dict]:
    return [dict(c) for c in CATALOG]


HELP = {
    "bash": ["Bash: type samba-tool commands, one per line, for example:", "  samba-tool user list", "  samba-tool group listmembers \"Domain Admins\"",
             "  samba-tool user create jsmith 'Passw0rd!long' --given-name John", "Also allowed: wbinfo -u, host, dig, klist.", "Use the list above for ready-made maintenance commands.",
             "clear empties the screen. Up and Down arrows bring back earlier lines."],
    "powershell": ["PowerShell: the common ActiveDirectory and DnsServer commands are translated for Samba AD:", "  Get-ADUser -Filter *   Get-ADUser -Identity jsmith",
                   "  New-ADUser -Name jsmith -AccountPassword (ConvertTo-SecureString \"Passw0rd!long\" -AsPlainText -Force)",
                   "  Remove-ADUser, Enable-ADAccount, Disable-ADAccount, Unlock-ADAccount, Set-ADAccountPassword",
                   "  Get-ADGroup, New-ADGroup, Add-ADGroupMember, Remove-ADGroupMember, Get-ADGroupMember",
                   "  Get-ADComputer, New-ADComputer, Remove-ADComputer, Get-ADOrganizationalUnit, New-ADOrganizationalUnit",
                   "  Get-ADDomain, Get-ADForest, Get-ADDefaultDomainPasswordPolicy, Get-DnsServerZone, Get-DnsServerResourceRecord, Add-DnsServerResourceRecordA",
                   "  repadmin /showrepl", "Every command shows the samba-tool line it was turned into. samba-tool itself also runs here."],
}
