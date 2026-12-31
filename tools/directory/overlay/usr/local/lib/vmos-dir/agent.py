#!/usr/bin/python3 -I
"""VMOS directory appliance agent: runs as root inside the directory server (the small always-on virtual machine that holds Samba).

The only way in is one virtio-serial port that VMOS opens from the host (no network service, no shell, no SSH). Messages are one JSON
object per line, at most 1 MiB:

    host -> guest   {"id": 7, "cmd": "status", "args": {}}
    guest -> host   {"id": 7, "ok": true, "result": {...}}            or  {"id": 7, "ok": false, "error": "plain words", "code": "bad|busy|failed"}
    guest -> host   {"id": 7, "event": "progress", "step": "provision", "msg": "plain words"}     (while a long command runs)

Rules this program keeps:
  * Only the commands in COMMANDS exist. Every argument is checked against a strict pattern before it is used. No shell is ever involved.
  * The Samba configuration is NEVER read back from the disk: it is rendered again from a fixed template and the stored settings at every start,
    so nothing that reaches the data disk can switch on a Samba option that the template does not contain.
  * Passwords arrive in a message and go straight into Samba's own Python interface. They are not written to a log, a file or a command line
    (the one throw-away password used while the domain is first created is random and replaced at once).
  * Everything printed here goes to the serial log of the virtual machine, so nothing secret is ever printed.

Environment (tests only): VMOS_DIR_ROOT (prefix for every path), VMOS_DIR_PORT, VMOS_DIR_NOSYSTEMD=1 (start Samba directly, no systemctl).
"""
import base64
import json
import os
import re
import secrets
import shutil
import signal
import string
import subprocess
import sys
import threading
import time

VERSION = 8                                  # 8: Service Accounts view (svcacct.list, gMSA); 7: Object Recovery (recovery.list/restore) and Schema view (schema.list); 6: a start-up GPO can carry a PowerShell script (gpo.write accepts Machine\Scripts\Startup files + psscripts.ini); 5: the Terminal tab runs samba-tool and a few read-only tools (shell.run); 4: browsing DNS zones and records, and testing a DNS name (dns.*); 3: group policy objects (gpo.*) and the security id of each group
ROOT = os.environ.get("VMOS_DIR_ROOT", "")
NOSYSTEMD = os.environ.get("VMOS_DIR_NOSYSTEMD") == "1"
MAX_LINE = 1 << 20
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "HOME": "/root", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}


def P(path):
    return ROOT + path


PORT = os.environ.get("VMOS_DIR_PORT") or P("/dev/virtio-ports/org.vmos.directory")
STATE_DIR = P("/persist/state")
DC_JSON = STATE_DIR + "/dc.json"
SMB_CONF = os.environ.get("VMOS_DIR_SMB_CONF") or P("/etc/samba/smb.conf")
SAM = os.environ.get("VMOS_DIR_SAM") or P("/var/lib/samba/private/sam.ldb")                     # the two environment names are for tests only
LOGS = [P("/var/log/samba/log.samba"), P("/var/log/samba/log.samba.old")]
RELEASE = P("/etc/vmos-dir-release")
PRIV_GROUPS = ["Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators", "Server Operators",
               "Print Operators", "DnsAdmins", "Group Policy Creator Owners", "Cert Publishers", "Domain Controllers", "Read-only Domain Controllers"]
TEMP_USER = "zz-vmos-selftest"


def log(*a):
    print("[vmos-dir]", *a, file=sys.stderr, flush=True)


class Bad(Exception):
    """A request that is wrong (the message is shown to the administrator in plain words)."""
    code = "bad"


class Failed(Exception):
    code = "failed"


# ---- checking what arrives ------------------------------------------------------------------------------------------------
RE_DNS = re.compile(r"^(?=.{3,63}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
RE_NB = re.compile(r"^[A-Z0-9]([A-Z0-9-]{0,13}[A-Z0-9])?$")
RE_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?$")
RE_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$")
RE_GROUP = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}[A-Za-z0-9._-]$|^[A-Za-z0-9]$")
RE_COMP = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,14}\$?$")
RE_NAME = re.compile(r"^[^\x00-\x1f\x7f\\\"<>;=,+#]{0,60}$")
RESERVED_NB = {"WORKGROUP", "DOMAIN", "LOCALHOST", "LOCAL", "BUILTIN", "NT", "NTAUTHORITY", "NT-AUTHORITY", "ADMINISTRATOR", "ANONYMOUS", "ANY", "GROUP", "SELF", "USERS"}
POLICY_DEFAULT = {"min_len": 14, "complexity": True, "history": 24, "min_age": 0, "max_age": 0, "lock_threshold": 10, "lock_minutes": 30}


def need(args, key, pattern=None, kind=str, what=None):
    v = args.get(key)
    what = what or key
    if kind is str:
        if not isinstance(v, str) or not v:
            raise Bad(f"{what} is missing.")
        if pattern is not None and not pattern.match(v):
            raise Bad(f"{what} is not valid.")
    elif kind is bool:
        if not isinstance(v, bool):
            raise Bad(f"{what} must be yes or no.")
    elif kind is int:
        if isinstance(v, bool) or not isinstance(v, int):
            raise Bad(f"{what} must be a number.")
    return v


def clean_password(pw, what="The password"):
    if not isinstance(pw, str) or not 1 <= len(pw) <= 127 or re.search(r"[\x00-\x1f\x7f]", pw):
        raise Bad(f"{what} must be 1 to 127 characters without control characters.")
    return pw


def clean_policy(p):
    p = {**POLICY_DEFAULT, **(p or {})}
    try:
        out = {"min_len": int(p["min_len"]), "complexity": bool(p["complexity"]), "history": int(p["history"]), "min_age": int(p["min_age"]),
               "max_age": int(p["max_age"]), "lock_threshold": int(p["lock_threshold"]), "lock_minutes": int(p["lock_minutes"])}
    except (TypeError, ValueError):
        raise Bad("The password rules must be numbers.") from None
    for k, lo, hi in (("min_len", 8, 64), ("history", 0, 24), ("min_age", 0, 998), ("max_age", 0, 999), ("lock_threshold", 0, 999), ("lock_minutes", 1, 1440)):
        if not lo <= out[k] <= hi:
            raise Bad(f"The password rule “{k}” must be between {lo} and {hi}.")
    if out["max_age"] and out["min_age"] >= out["max_age"]:
        raise Bad("A password cannot be required to stay longer than it may be kept.")
    return out


def clean_dc(a):
    realm = str(a.get("realm") or "").lower()
    if not RE_DNS.match(realm):
        raise Bad("The domain name must have at least two parts, such as corp.local or ad.example.com.")
    dom = str(a.get("domain") or "").upper()
    if not RE_NB.match(dom) or dom in RESERVED_NB:
        raise Bad("The short domain name must be 1 to 15 letters, digits or dashes, and not a reserved word.")
    host = str(a.get("host") or "").lower()
    if not RE_HOST.match(host) or host.upper() == dom:
        raise Bad("The server name must be 1 to 15 letters, digits or dashes, and different from the short domain name.")
    return {"realm": realm, "domain": dom, "host": host, "legacy": bool(a.get("legacy", False)), "policy": clean_policy(a.get("policy"))}


# ---- running things ---------------------------------------------------------------------------------------------------------
def run(argv, timeout=60, inp=None, env=None):
    e = dict(ENV)
    e.update(env or {})
    try:
        r = subprocess.run(argv, input=inp, capture_output=True, text=True, timeout=timeout, env=e, check=False, stdin=None if inp else subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return 124, "", f"{argv[0]} timed out"
    except OSError as ex:
        return 127, "", str(ex)
    return r.returncode, r.stdout, r.stderr


def clean_err(text, n=300):
    """The last useful line of a tool's complaint, without the noise Samba prints about its own configuration."""
    lines = [x.strip() for x in (text or "").splitlines() if x.strip() and "Unknown parameter" not in x and "Ignoring unknown" not in x]
    return (lines[-1] if lines else "no details")[:n]


class Svc:
    """Starts and stops Samba and the time service: with systemd in the appliance, directly in tests."""
    PID = {"samba": P("/run/samba/samba.pid")}

    @staticmethod
    def unit(n):
        return {"samba": "samba-ad-dc.service", "chrony": "chrony.service"}[n]

    def active(self, n):
        if NOSYSTEMD:
            if n != "samba":
                return False
            try:
                os.kill(int(open(self.PID["samba"]).read().strip()), 0)
                return True
            except (OSError, ValueError):
                return False
        return run(["systemctl", "is-active", "--quiet", self.unit(n)], 15)[0] == 0

    def start(self, n):
        if NOSYSTEMD:
            if n == "samba" and not self.active("samba"):
                rc, _, err = run(["samba", "-D"], 60)
                if rc:
                    raise Failed("Samba did not start: " + clean_err(err))
            return
        rc, _, err = run(["systemctl", "start", self.unit(n)], 120)
        if rc:
            raise Failed(f"{n} did not start: " + clean_err(err))

    def stop(self, n):
        if NOSYSTEMD:
            try:
                pid = int(open(self.PID["samba"]).read().strip())
                os.kill(pid, signal.SIGTERM)
                for _ in range(100):
                    time.sleep(0.2)
                    os.kill(pid, 0)
            except (OSError, ValueError):
                pass
            return
        run(["systemctl", "stop", self.unit(n)], 120)


SVC = Svc()


# ---- the appliance's own settings ----------------------------------------------------------------------------------------------
def load_dc():
    try:
        with open(DC_JSON) as f:
            d = json.load(f)
        d.update(clean_dc(d))
        d["provisioned"] = bool(d.get("provisioned"))
        return d
    except (OSError, ValueError, Bad):
        return None


def save_dc(d):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    tmp = DC_JSON + ".part"
    with open(tmp, "w") as f:
        json.dump(d, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, DC_JSON)


def my_ip(wait=0):
    end = time.time() + wait
    while True:
        rc, out, _ = run(["ip", "-4", "-o", "addr", "show", "dev", "eth0", "scope", "global"], 10)
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", out or "")
        if m:
            return m.group(1)
        if time.time() >= end:
            return ""
        time.sleep(1)


TEMPLATE = """# Written by the VMOS directory appliance at every start. Do not edit: it is replaced from a fixed template on each boot.
[global]
	netbios name = {NB}
	realm = {REALM}
	workgroup = {DOM}
	server role = active directory domain controller
	ad dc functional level = 2016
	idmap_ldb:use rfc2307 = yes
	interfaces = lo eth0
	bind interfaces only = yes
	smb ports = 445
	rpc server dynamic port range = 49152-49251
	allow dns updates = secure only
	server min protocol = {MINPROTO}
	server signing = mandatory
	client signing = mandatory
	server smb encrypt = desired
	ldap server require strong auth = yes
	ntlm auth = {NTLM}
	kerberos encryption types = {KRB}
	tls priority = NORMAL:-VERS-ALL:+VERS-TLS1.2:+VERS-TLS1.3
	log level = 1 auth_json_audit:3 dsdb_json_audit:3 dsdb_group_json_audit:3 dsdb_password_json_audit:3
	max log size = 8000

[sysvol]
	path = /var/lib/samba/sysvol
	read only = No

[netlogon]
	path = /var/lib/samba/sysvol/{REALM_L}/scripts
	read only = No
"""


def render_smb(dc):
    legacy = dc.get("legacy")
    txt = TEMPLATE.format(NB=dc["host"].upper(), REALM=dc["realm"].upper(), REALM_L=dc["realm"], DOM=dc["domain"],
                          MINPROTO="SMB2_10" if legacy else "SMB3_00", NTLM="mschapv2-and-ntlmv2-only" if legacy else "ntlmv2-only", KRB="all" if legacy else "strong")
    os.makedirs(os.path.dirname(SMB_CONF), exist_ok=True)
    tmp = SMB_CONF + ".part"
    with open(tmp, "w") as f:
        f.write(txt)
    os.replace(tmp, SMB_CONF)
    return txt


def write_system_files(dc, ip):
    """Host name, name lookup and Kerberos settings: all of them are rebuilt at every start (the system disc is read-only)."""
    fqdn = f"{dc['host']}.{dc['realm']}"
    try:
        with open(P("/proc/sys/kernel/hostname"), "w") as f:
            f.write(dc["host"])
    except OSError:
        pass
    os.makedirs(P("/etc"), exist_ok=True)
    with open(P("/etc/hostname"), "w") as f:
        f.write(dc["host"] + "\n")
    with open(P("/etc/hosts"), "w") as f:
        f.write(f"127.0.0.1 localhost\n{ip} {fqdn} {dc['host']}\n")
    with open(P("/etc/resolv.conf"), "w") as f:
        f.write(f"nameserver {ip}\nsearch {dc['realm']}\noptions timeout:2 attempts:2\n")
    kr = P("/var/lib/samba/private/krb5.conf")
    if os.path.exists(kr):
        shutil.copyfile(kr, P("/etc/krb5.conf"))


def fix_signd():
    """The time service (chrony) signs the time it gives Windows computers through a socket that Samba makes: chrony must be allowed to reach it."""
    d = P("/var/lib/samba/ntp_signd")
    try:
        os.makedirs(d, exist_ok=True)
        import grp
        gid = grp.getgrnam("_chrony").gr_gid
        os.chown(d, 0, gid)
        os.chmod(d, 0o750)
    except (OSError, KeyError):
        pass


def samdb():
    from samba.auth import system_session
    from samba.param import LoadParm
    from samba.samdb import SamDB
    lp = LoadParm()
    lp.load(SMB_CONF)
    lp.set("log level", "0")                       # this program's own changes are recorded by VMOS; the audit lines belong to the Samba service (changes made over the network)
    return SamDB(url=SAM, session_info=system_session(), lp=lp)


def wait_ready(timeout=120):
    """Samba answers once its LDAP and DNS parts are up."""
    end = time.time() + timeout
    while time.time() < end:
        rc, out, _ = run(["ldapsearch", "-x", "-LLL", "-H", "ldap://127.0.0.1", "-b", "", "-s", "base", "namingContexts"], 8)
        rc2, out2, _ = run(["dig", "+short", "+time=2", "+tries=1", "@127.0.0.1", f"_ldap._tcp.{(load_dc() or {}).get('realm', 'x.invalid')}", "SRV"], 8)
        if rc == 0 and "namingContexts" in out and out2.strip():
            return True
        time.sleep(2)
    raise Failed("Samba started but did not become ready in time.")


def start_services(dc):
    fix_signd()
    if not NOSYSTEMD:
        SVC.start("chrony")
    SVC.start("samba")
    wait_ready()


# ---- boot ------------------------------------------------------------------------------------------------------------------------
STATE = {"phase": "starting", "detail": "", "booted": time.time()}
BUSY = threading.Lock()


def boot():
    """Runs once at start: if the domain exists, bring it up. If not, wait for the host to ask for it (provision)."""
    try:
        dc = load_dc()
        if not dc or not dc.get("provisioned"):
            STATE.update(phase="empty", detail="No domain yet: waiting for VMOS to create it.")
            return
        STATE.update(phase="starting", detail="Starting the domain.")
        ip = my_ip(wait=90)
        if not ip:
            raise Failed("This server has no network address yet (is its network cable plugged in, and is its address reserved?).")
        render_smb(dc)
        write_system_files(dc, ip)
        start_services(dc)
        STATE.update(phase="running", detail="")
    except Exception as e:  # noqa: BLE001
        log("boot failed:", e)
        STATE.update(phase="error", detail=str(e)[:300])


# ---- commands ----------------------------------------------------------------------------------------------------------------------
def pw_random(n=32):
    cls = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "-_.!+="]
    out = [secrets.choice(c) for c in cls] + [secrets.choice("".join(cls)) for _ in range(n - 4)]
    secrets.SystemRandom().shuffle(out)
    return "".join(out)


def apply_policy(pol):
    cmd = ["samba-tool", "domain", "passwordsettings", "set", f"--min-pwd-length={pol['min_len']}", f"--complexity={'on' if pol['complexity'] else 'off'}",
           f"--history-length={pol['history']}", f"--min-pwd-age={pol['min_age']}", f"--max-pwd-age={pol['max_age']}",
           f"--account-lockout-threshold={pol['lock_threshold']}", f"--account-lockout-duration={pol['lock_minutes']}", f"--reset-account-lockout-after={pol['lock_minutes']}"]
    rc, out, err = run(cmd + ["--option=log level = 0"], 60)
    if rc:
        raise Failed("The password rules could not be applied: " + clean_err(err or out))


def set_maq_zero(db):
    dn = db.get_default_basedn()
    db.modify_ldif(f"dn: {dn}\nchangetype: modify\nreplace: ms-DS-MachineAccountQuota\nms-DS-MachineAccountQuota: 0\n")


def cmd_hello(a, ev):
    return {"agent": VERSION, "phase": STATE["phase"], "detail": STATE["detail"], "ip": my_ip(), "uptime": int(time.time() - STATE["booted"]), "release": read_release()}


def read_release():
    try:
        with open(RELEASE) as f:
            return f.read(500).strip()
    except OSError:
        return ""


def cmd_time_set(a, ev):
    ep = a.get("epoch")
    if isinstance(ep, bool) or not isinstance(ep, (int, float)) or not 1.6e9 < ep < 4.1e9:
        raise Bad("That is not a sensible time.")
    delta = ep - time.time()
    if abs(delta) < 2:
        return {"stepped": False, "delta": round(delta, 2)}
    if abs(delta) > 86400 * 3650:
        raise Bad("The difference is too large to be right.")
    try:
        time.clock_settime(time.CLOCK_REALTIME, float(ep))
    except OSError as e:
        raise Failed("The clock could not be set: " + str(e)) from e
    return {"stepped": True, "delta": round(delta, 2)}


def cmd_provision(a, ev):
    dc = clean_dc(a)
    pw = clean_password(a.get("admin_password"), "The Administrator password")
    cur = load_dc()
    if cur and cur.get("provisioned"):
        raise Bad("A domain already exists on this server. Remove it first if you want to start again.")
    ev("check", "Checking this server")
    ip = my_ip(wait=60)
    if not ip:
        raise Failed("This server has no network address yet.")
    if STATE["phase"] not in ("empty", "error", "ready"):
        raise Failed("The server is still starting. Try again in a moment.")
    STATE.update(phase="provisioning", detail="Creating the domain.")
    try:
        ev("clean", "Clearing any earlier attempt")
        SVC.stop("samba")
        for d in ("/var/lib/samba", ):
            for n in os.listdir(P(d)):
                p = P(d) + "/" + n
                shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)
        os.makedirs(P("/var/lib/samba/private"), exist_ok=True)
        save_dc({**dc, "provisioned": False})
        write_system_files(dc, ip)
        if os.path.exists(SMB_CONF):
            os.unlink(SMB_CONF)
        ev("domain", "Creating the domain (this takes a minute)")
        tmp_pw = pw_random()
        cmd = ["samba-tool", "domain", "provision", "--use-rfc2307", f"--realm={dc['realm'].upper()}", f"--domain={dc['domain']}", "--server-role=dc",
               "--dns-backend=SAMBA_INTERNAL", "--function-level=2016", f"--host-name={dc['host']}", f"--host-ip={ip}", f"--adminpass={tmp_pw}",
               "--option=ad dc functional level = 2016", "--option=interfaces = lo eth0", "--option=bind interfaces only = yes"]
        rc, out, err = run(cmd, 600)
        if rc:
            raise Failed("Samba could not create the domain: " + clean_err(err or out))
        ev("settings", "Applying the security settings")
        render_smb(dc)
        write_system_files(dc, ip)
        start_services(dc)
        db = samdb()
        ev("admin", "Setting the Administrator password")
        try:
            db.setpassword("(&(objectClass=user)(sAMAccountName=Administrator))", pw, False)
        except Exception as e:  # noqa: BLE001
            raise Bad("Samba did not accept that Administrator password: " + clean_err(str(e)) + ". Pick a longer one with capitals, small letters and digits.") from None
        set_maq_zero(db)
        apply_policy(dc["policy"])
        ev("finish", "Checking the result")
        save_dc({**dc, "provisioned": True, "created": int(time.time())})
        STATE.update(phase="running", detail="")
        return {"realm": dc["realm"], "domain": dc["domain"], "host": dc["host"], "ip": ip, "sid": domain_sid(db)}
    except BaseException:
        STATE.update(phase="empty", detail="")
        try:
            SVC.stop("samba")
            for n in os.listdir(P("/var/lib/samba")):
                p = P("/var/lib/samba") + "/" + n
                shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)
            if os.path.exists(DC_JSON):
                os.unlink(DC_JSON)
        except OSError:
            pass
        raise


def domain_sid(db):
    try:
        return str(db.get_domain_sid())
    except Exception:  # noqa: BLE001
        return ""


def need_running():
    dc = load_dc()
    if not dc or not dc.get("provisioned") or STATE["phase"] != "running":
        raise Failed("The domain is not running.")
    return dc


def cmd_status(a, ev):
    dc = load_dc()
    out = {"agent": VERSION, "phase": STATE["phase"], "detail": STATE["detail"], "ip": my_ip(), "uptime": int(time.time() - STATE["booted"]), "release": read_release(),
           "samba": {"active": SVC.active("samba") if dc else False, "version": ""}, "time": int(time.time())}
    rc, o, _ = run(["samba", "--version"], 10)
    out["samba"]["version"] = o.strip().replace("Version ", "")
    if dc:
        out.update(realm=dc["realm"], domain=dc["domain"], host=dc["host"], provisioned=dc["provisioned"], legacy=bool(dc.get("legacy")), policy=dc["policy"])
    if dc and dc.get("provisioned") and STATE["phase"] == "running":
        try:
            db = samdb()
            import ldb
            dn = db.get_default_basedn()
            out["counts"] = {"users": len(db.search(base=dn, scope=ldb.SCOPE_SUBTREE, expression="(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))", attrs=["cn"])),
                             "computers": max(0, len(db.search(base=dn, scope=ldb.SCOPE_SUBTREE, expression="(objectClass=computer)", attrs=["cn"])) - 1),
                             "groups": len(db.search(base=dn, scope=ldb.SCOPE_SUBTREE, expression="(objectClass=group)", attrs=["cn"]))}
        except Exception as e:  # noqa: BLE001
            out["counts_error"] = clean_err(str(e), 120)
    return out


def _search(expr, attrs, base=None, scope=None, limit=2000):
    import ldb
    db = samdb()
    return db, list(db.search(base=base or db.get_default_basedn(), scope=scope if scope is not None else ldb.SCOPE_SUBTREE, expression=expr, attrs=attrs))[:limit]


def _s(m, k):
    v = m.get(k)
    return str(v[0]) if v else ""


def ldap_escape(s):
    return re.sub(r"[\\*()\x00]", lambda m: "\\%02x" % ord(m.group(0)), s)


UAC_DISABLED, UAC_DONT_REQ_PREAUTH, UAC_TRUSTED_FOR_DELEGATION, UAC_DONT_EXPIRE = 0x2, 0x400000, 0x80000, 0x10000


def cmd_users_list(a, ev):
    need_running()
    _, res = _search("(&(objectCategory=person)(objectClass=user))", ["sAMAccountName", "displayName", "userAccountControl", "whenCreated", "pwdLastSet", "description", "lockoutTime"])
    out = []
    for m in res:
        uac = int(_s(m, "userAccountControl") or 0)
        out.append({"name": _s(m, "sAMAccountName"), "display": _s(m, "displayName"), "disabled": bool(uac & UAC_DISABLED), "created": _s(m, "whenCreated")[:14],
                    "locked": _s(m, "lockoutTime") not in ("", "0"), "description": _s(m, "description")[:100]})
    out = [u for u in out if u["name"] != TEMP_USER]
    return {"users": sorted(out, key=lambda u: u["name"].lower())}


def cmd_users_create(a, ev):
    need_running()
    name = need(a, "name", RE_USER, what="The sign-in name")
    pw = clean_password(a.get("password"))
    given, sur = str(a.get("given") or "")[:40], str(a.get("surname") or "")[:40]
    if not RE_NAME.match(given) or not RE_NAME.match(sur):
        raise Bad("A name cannot contain control characters or any of  \\ \" < > ; = , + #")
    db = samdb()
    try:
        db.newuser(name, pw, force_password_change_at_next_login_req=bool(a.get("must_change")), useusernameascn=True, givenname=given or None, surname=sur or None)
    except Exception as e:  # noqa: BLE001
        raise Bad(_pw_or_exists(e)) from None
    return {"created": name}


def _pw_or_exists(e):
    t = str(e)
    if "already exists" in t or "ENTRY_ALREADY" in t or "Entry already exists" in t or "ERR_ENTRY_ALREADY_EXISTS" in t:
        return "That name is already used."
    if "password" in t.lower() or "constraint" in t.lower() or "0000052D" in t:
        return "The password does not meet the password rules (length, capitals, small letters, digits or symbols, or one used before)."
    return clean_err(t, 160)


def _user_filter(name):
    return f"(&(objectClass=user)(objectCategory=person)(sAMAccountName={ldap_escape(name)}))"


def cmd_users_verify(a, ev):
    """Does this name and password open a domain account? Used when a person signs in to the VMOS portal with their domain account.

    The answer is a plain yes or no (plus a reason when it helps the person). The password is handed to Samba's own sign-in once and kept nowhere. A wrong
    password counts towards the domain's own lock-out rule, exactly like a wrong password typed at a Windows sign-in screen."""
    dc = need_running()
    name = need(a, "name", RE_USER, what="The sign-in name")
    pw = a.get("password")
    if not isinstance(pw, str) or not 1 <= len(pw) <= 127 or any(ord(ch) < 32 for ch in pw):
        return {"ok": False, "reason": "wrong"}
    import ldb
    from samba.credentials import DONT_USE_KERBEROS, Credentials
    from samba.param import LoadParm
    from samba.samdb import SamDB
    lp = LoadParm()
    lp.load(SMB_CONF)
    lp.set("log level", "0")
    creds = Credentials()
    creds.guess(lp)
    creds.set_username(name)
    creds.set_password(pw)
    creds.set_domain(dc.get("domain") or "")
    creds.set_kerberos_state(DONT_USE_KERBEROS)
    try:
        db = SamDB(url="ldap://127.0.0.1", credentials=creds, lp=lp)
    except ldb.LdbError as e:
        return {"ok": False, "reason": verify_reason(str(e))}
    display, sam = "", name
    try:
        rs = db.search(base=db.get_default_basedn(), scope=ldb.SCOPE_SUBTREE, expression=f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={ldap_escape(name)}))", attrs=["sAMAccountName", "displayName"])
        if rs:
            sam, display = _s(rs[0], "sAMAccountName") or name, _s(rs[0], "displayName")
    except Exception:  # noqa: BLE001
        pass                                                                        # the password was right: the display name is only a courtesy
    return {"ok": True, "name": sam, "display": display}


def verify_reason(text):
    """Why a sign-in was refused, in the few words that are safe to tell a person who may not be who they say."""
    t = (text or "").upper()
    if "PASSWORD_MUST_CHANGE" in t or "PASSWORD_EXPIRED" in t:
        return "change"                                                              # only ever said when the password itself was right
    if "ACCOUNT_LOCKED_OUT" in t:
        return "locked"
    return "wrong"


def cmd_users_setpassword(a, ev):
    need_running()
    name = need(a, "name", RE_USER, what="The sign-in name")
    pw = clean_password(a.get("password"))
    db = samdb()
    try:
        db.setpassword(_user_filter(name), pw, bool(a.get("must_change")))
    except Exception as e:  # noqa: BLE001
        raise Bad(_pw_or_exists(e)) from None
    return {"ok": name}


def cmd_users_state(a, ev):
    need_running()
    name = need(a, "name", RE_USER, what="The sign-in name")
    enable = need(a, "enable", kind=bool)
    if name.lower() == "administrator" and not enable:
        raise Bad("The Administrator account cannot be switched off from here.")
    db = samdb()
    try:
        (db.enable_account if enable else db.disable_account)(_user_filter(name))
    except Exception as e:  # noqa: BLE001
        raise Bad(clean_err(str(e), 160)) from None
    return {"ok": name, "enabled": enable}


def cmd_users_delete(a, ev):
    need_running()
    name = need(a, "name", RE_USER, what="The sign-in name")
    if name.lower() in ("administrator", "krbtgt", "guest"):
        raise Bad("That built-in account cannot be removed.")
    db = samdb()
    try:
        db.deleteuser(name)
    except Exception as e:  # noqa: BLE001
        raise Bad(clean_err(str(e), 160)) from None
    return {"deleted": name}


def cmd_groups_list(a, ev):
    need_running()
    db, res = _search("(objectClass=group)", ["sAMAccountName", "description", "member", "groupType", "objectSid"])
    out = []
    for m in res:
        out.append({"name": _s(m, "sAMAccountName"), "description": _s(m, "description")[:100], "members": len(m.get("member") or []), "builtin": int(_s(m, "groupType") or 0) & 1 == 1, "sid": _sid_text(m)})
    return {"groups": sorted(out, key=lambda g: g["name"].lower()), "domain_sid": domain_sid(db)}


def _sid_text(m):
    try:
        from samba.dcerpc import security
        from samba.ndr import ndr_unpack
        return str(ndr_unpack(security.dom_sid, m["objectSid"][0]))
    except Exception:  # noqa: BLE001
        return ""


def _group_members(db, name, effective=False):
    import ldb
    rs = db.search(base=db.get_default_basedn(), scope=ldb.SCOPE_SUBTREE, expression=f"(&(objectClass=group)(sAMAccountName={ldap_escape(name)}))", attrs=["distinguishedName", "member"])
    if not rs:
        return None
    gdn = str(rs[0].dn)
    if effective:
        expr = f"(&(|(objectClass=user)(objectClass=group)(objectClass=computer))(memberOf:1.2.840.113556.1.4.1941:={gdn}))"
        found = db.search(base=db.get_default_basedn(), scope=ldb.SCOPE_SUBTREE, expression=expr, attrs=["sAMAccountName"])
        return sorted({_s(m, "sAMAccountName") for m in found}, key=str.lower)
    names = []
    for dn in rs[0].get("member") or []:
        try:
            m = db.search(base=str(dn), scope=ldb.SCOPE_BASE, attrs=["sAMAccountName"])
            names.append(_s(m[0], "sAMAccountName"))
        except Exception:  # noqa: BLE001
            continue
    return sorted(names, key=str.lower)


def cmd_groups_members(a, ev):
    need_running()
    name = need(a, "group", RE_GROUP, what="The group name")
    members = _group_members(samdb(), name)
    if members is None:
        raise Bad("There is no group with that name.")
    return {"group": name, "members": members[:500]}


def cmd_groups_change(a, ev):
    need_running()
    group = need(a, "group", RE_GROUP, what="The group name")
    member = need(a, "member", RE_USER, what="The member")
    add = need(a, "add", kind=bool)
    db = samdb()
    if _group_members(db, group) is None:
        raise Bad("There is no group with that name.")
    try:
        db.add_remove_group_members(group, [member], add_members_operation=add)
    except Exception as e:  # noqa: BLE001
        t = str(e)
        raise Bad("Already a member." if "already" in t.lower() or "ENTRY_ALREADY" in t else "That member could not be found." if "NO_SUCH" in t or "not found" in t.lower() else clean_err(t, 160)) from None
    return {"group": group, "member": member, "added": add}


def cmd_groups_create(a, ev):
    need_running()
    name = need(a, "group", RE_GROUP, what="The group name")
    db = samdb()
    try:
        db.newgroup(name, description=str(a.get("description") or "")[:100] or None)
    except Exception as e:  # noqa: BLE001
        raise Bad(_pw_or_exists(e)) from None
    return {"created": name}


def cmd_computers_list(a, ev):
    need_running()
    _, res = _search("(objectClass=computer)", ["sAMAccountName", "dNSHostName", "operatingSystem", "operatingSystemVersion", "whenCreated", "lastLogonTimestamp", "userAccountControl", "primaryGroupID"])
    out = []
    for m in res:
        out.append({"name": _s(m, "sAMAccountName").rstrip("$"), "dns": _s(m, "dNSHostName"), "os": (_s(m, "operatingSystem") + " " + _s(m, "operatingSystemVersion")).strip()[:80],
                    "created": _s(m, "whenCreated")[:14], "last": _s(m, "lastLogonTimestamp"), "controller": _s(m, "primaryGroupID") == "516",
                    "disabled": bool(int(_s(m, "userAccountControl") or 0) & UAC_DISABLED)})
    return {"computers": sorted(out, key=lambda c: c["name"].lower())}


def cmd_computers_delete(a, ev):
    need_running()
    name = need(a, "name", RE_COMP, what="The computer name").rstrip("$")
    import ldb
    db = samdb()
    rs = db.search(base=db.get_default_basedn(), scope=ldb.SCOPE_SUBTREE, expression=f"(&(objectClass=computer)(sAMAccountName={ldap_escape(name)}$))", attrs=["primaryGroupID"])
    if not rs:
        raise Bad("There is no computer with that name.")
    if _s(rs[0], "primaryGroupID") == "516":
        raise Bad("That is the domain controller itself.")
    try:
        db.delete(rs[0].dn)
    except Exception as e:  # noqa: BLE001
        raise Failed(clean_err(str(e), 160)) from None
    return {"deleted": name}


def cmd_policy_set(a, ev):
    dc = need_running()
    pol = clean_policy(a.get("policy"))
    apply_policy(pol)
    save_dc({**dc, "policy": pol})
    return {"policy": pol}


def cmd_krbtgt_renew(a, ev):
    """Changes the key that signs every sign-in ticket. It is done twice (as Microsoft advises), because the domain keeps the one before: after the second change every older ticket, including a stolen one, stops working.
    People may be asked to sign in again within ten hours."""
    need_running()
    db = samdb()
    flt = "(&(objectClass=user)(sAMAccountName=krbtgt))"
    for i in range(2):
        ev("renew", f"Changing the key ({i + 1} of 2)")
        pw = secrets.token_urlsafe(48) + "aA1!"
        try:
            db.setpassword(flt, pw, False)
        except Exception as e:  # noqa: BLE001
            raise Failed("The key could not be changed: " + clean_err(str(e), 120)) from None
        pw = None
        if i == 0:
            time.sleep(2)
    return {"renewed": True}


def cmd_integrity(a, ev):
    """What an attacker would change first. VMOS keeps a record of the answer it expects and raises the alarm when this differs."""
    dc = need_running()
    import ldb
    db = samdb()
    base = db.get_default_basedn()
    out = {"groups": {}, "preauth_off": [], "spn_users": [], "unconstrained": [], "constrained": [], "plaintext": False}
    for g in PRIV_GROUPS:
        m = _group_members(db, g, effective=True)
        if m is not None:
            out["groups"][g] = [x for x in m if x != TEMP_USER][:300]
    def names(expr):
        return sorted(_s(m, "sAMAccountName") for m in db.search(base=base, scope=ldb.SCOPE_SUBTREE, expression=expr, attrs=["sAMAccountName"]) if _s(m, "sAMAccountName") != TEMP_USER)[:200]
    out["preauth_off"] = names("(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))")
    out["spn_users"] = names("(&(objectClass=user)(objectCategory=person)(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))")
    out["unconstrained"] = [n for n in names("(&(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(primaryGroupID=516)))")]
    out["constrained"] = names("(msDS-AllowedToDelegateTo=*)")
    ms = db.search(base=base, scope=ldb.SCOPE_BASE, attrs=["ms-DS-MachineAccountQuota"])
    out["maq"] = int(_s(ms[0], "ms-DS-MachineAccountQuota") or 10) if ms else 10
    kr = db.search(base=base, scope=ldb.SCOPE_SUBTREE, expression="(sAMAccountName=krbtgt)", attrs=["pwdLastSet"])
    if kr and _s(kr[0], "pwdLastSet").isdigit():
        out["krbtgt_age_days"] = max(0, int((time.time() - (int(_s(kr[0], "pwdLastSet")) / 1e7 - 11644473600)) / 86400))
    gu = db.search(base=base, scope=ldb.SCOPE_SUBTREE, expression="(&(objectClass=user)(sAMAccountName=Guest))", attrs=["userAccountControl"])
    out["guest_enabled"] = bool(gu) and not int(_s(gu[0], "userAccountControl") or 2) & UAC_DISABLED
    rc, o, _ = run(["samba-tool", "domain", "passwordsettings", "show"], 30)
    pol = {}
    for line in o.splitlines():
        k, _, v = line.partition(":")
        pol[k.strip().lower()] = v.strip()
    out["policy_live"] = {"min_len": int(pol.get("minimum password length", "0") or 0), "complexity": pol.get("password complexity") == "on", "history": int(pol.get("password history length", "0") or 0),
                          "max_age": int(pol.get("maximum password age (days)", "0") or 0), "min_age": int(pol.get("minimum password age (days)", "0") or 0),
                          "lock_threshold": int(pol.get("account lockout threshold (attempts)", "0") or 0), "lock_minutes": int(pol.get("account lockout duration (mins)", "0") or 0)}
    out["plaintext"] = pol.get("store plaintext passwords") == "on"
    out["policy_wanted"] = dc["policy"]
    return out


def _test_user_cleanup(db):
    try:
        db.deleteuser(TEMP_USER)
    except Exception:  # noqa: BLE001
        pass


def check(cid, title, ok, detail="", fix="", level="critical"):
    return {"id": cid, "title": title, "ok": bool(ok), "detail": str(detail)[:300], "fix": fix, "level": level}


DBC = {"running": False, "rc": None, "text": "", "done": 0.0}
DBC_LOCK = threading.Lock()


def _dbcheck_worker():
    rc, o, e = run(["samba-tool", "dbcheck", "--cross-ncs"], 7200)                 # read only; seconds on real hardware, many minutes under software emulation
    with DBC_LOCK:
        DBC.update(running=False, rc=rc, text=(o or "") + (e or ""), done=time.time())


def dbcheck_state(wait):
    """The database check runs on its own, so a slow machine never makes the self-test fail: the self-test reports the latest finished answer (never much older than 6 hours)
    and starts a new run when that is older than an hour. With no answer yet it waits up to `wait` seconds, which is plenty on real hardware."""
    with DBC_LOCK:
        if not DBC["running"] and (not DBC["done"] or time.time() - DBC["done"] > 3600):
            DBC["running"] = True
            threading.Thread(target=_dbcheck_worker, daemon=True).start()
    t0 = time.time()
    while time.time() - t0 < wait:
        with DBC_LOCK:
            if DBC["done"]:
                break
        time.sleep(1)
    with DBC_LOCK:
        return dict(DBC)


EXPECT_PORTS_TCP = {"53", "88", "135", "389", "445", "464", "636", "3268", "3269"}
EXPECT_PORTS_UDP = {"53", "68", "88", "123", "137", "138", "389", "464"}   # 68 is only the server asking VMOS for its address


def listeners():
    rc, out, _ = run(["ss", "-H", "-lntu"], 15)
    res = {"tcp": set(), "udp": set()}
    for line in out.splitlines():
        p = line.split()
        if len(p) < 5:
            continue
        port = p[4].rsplit(":", 1)[-1]
        addr = p[4].rsplit(":", 1)[0]
        if addr in ("127.0.0.1", "[::1]", "127.0.0.53", "127.0.0.54") and p[0] in ("tcp", "udp"):
            continue                                                          # only loopback: not reachable from the network
        res[p[0]].add(port)
    return res


def tripwire():
    """The system disc cannot be changed, but a running system can still be given new programs in memory. Anything new in these places is a warning."""
    upper = None
    for c in ("/run/live/overlay/rw", "/run/live/overlay", "/overlay/rw"):
        d = P(c)
        if os.path.isdir(d) and (os.path.isdir(d + "/etc") or os.path.isdir(d + "/usr")):
            upper = d
            break
    if not upper:
        return None
    hits = []
    for rel in ("usr", "bin", "sbin", "lib", "lib64", "opt", "root", "etc/systemd/system", "etc/cron.d", "etc/cron.daily", "etc/ld.so.preload", "etc/profile.d", "etc/sudoers.d", "etc/pam.d", "etc/ssh"):
        base = upper + "/" + rel
        if os.path.isfile(base):
            hits.append(rel)
        elif os.path.isdir(base):
            for dp, dn, fn in os.walk(base):
                for f in fn:
                    if "__pycache__" in dp:
                        continue
                    hits.append(os.path.relpath(os.path.join(dp, f), upper))
                    if len(hits) > 20:
                        return hits
    return [h for h in hits if not h.startswith(("etc/systemd/system/chrony", "etc/systemd/system/samba-ad-dc"))]


def cmd_selftest(a, ev):
    dc = need_running()
    realm, host = dc["realm"], dc["host"]
    fqdn, R = f"{host}.{realm}", dc["realm"].upper()
    ip = my_ip()
    res = []
    add = lambda *x, **k: res.append(check(*x, **k))   # noqa: E731
    add("samba", "The directory service is running", SVC.active("samba"), "", "Restart the directory server from the Directory page.")
    rc, o, _ = run(["dig", "+short", "+time=3", "+tries=1", f"@{ip}", "SRV", f"_ldap._tcp.{realm}"], 12)
    add("dns_srv", "Computers can find the domain controller (DNS)", fqdn in o, o.strip()[:120], "DNS did not answer: check that the Directory server's network is up.")
    rc, o, _ = run(["dig", "+short", "+time=3", "+tries=1", f"@{ip}", "A", fqdn], 12)
    add("dns_a", "The server's own name points at the right address", ip in o.split(), o.strip()[:120], "Restart the directory server so it registers its name again.")
    rc, o, _ = run(["dig", "+time=3", "+tries=1", f"@{ip}", "A", "example.com"], 12)
    add("no_recursion", "The server does not answer for outside names (no open resolver)", "ANSWER: 0" in o or "REFUSED" in o or "NXDOMAIN" in o or "SERVFAIL" in o, "", "Remove any DNS forwarder from the server.")
    db = samdb()
    pw = pw_random()
    _test_user_cleanup(db)
    cc = P("/run/vmos-dir-selftest.cc")
    env = {"KRB5CCNAME": "FILE:" + cc, "KRB5_CONFIG": P("/etc/krb5.conf")}
    try:
        db.newuser(TEMP_USER, pw, useusernameascn=True, description="VMOS self-test account (temporary, removed straight away)")
        rc, o, e = run(["kinit", f"{TEMP_USER}@{R}"], 30, inp=pw + "\n", env=env)
        add("kerberos", "Signing in with Kerberos works", rc == 0, clean_err(e) if rc else "", "Time or DNS is probably wrong: see the other checks.")
        rc2, o2, _ = run(["klist", "-e"], 15, env=env)
        add("aes", "Tickets use strong encryption (AES)", "aes256" in o2.lower() or "aes128" in o2.lower() or (dc.get("legacy") and rc == 0), "", "The server is issuing weak tickets: check the 'Allow older computers' setting.")
        rc, o, e = run(["ldapwhoami", "-H", f"ldap://{fqdn}", "-Y", "GSSAPI"], 20, env=env)
        add("ldap_gssapi", "The directory (LDAP) answers signed-in users", rc == 0, clean_err(e) if rc else o.strip()[:80], "")
        rc, o, e = run(["smbclient", f"//{fqdn}/sysvol", "--use-kerberos=required", "-c", "ls"], 30, env=env)
        add("smb", "File sharing (SYSVOL) works with signing", rc == 0, clean_err(e) if rc else "", "Windows computers need this to apply policies and sign in.")
        # (A \\domain\sysvol check was removed: smbclient on the DC cannot build a Kerberos token for cifs/<realm> even when the DFS path is fine for real Windows clients, so it
        #  false-failed and rolled back directory updates. The time/kerberos/dns/smb checks already cover the server-side prerequisites; the Windows-side DFS path is a client matter.)
    finally:
        run(["kdestroy"], 10, env=env)
        _test_user_cleanup(db)
        try:
            os.unlink(cc)
        except OSError:
            pass
    rc, o, e = run(["ldapsearch", "-x", "-LLL", "-H", f"ldap://{ip}", "-b", str(db.get_default_basedn()), "-s", "base"], 15)
    add("ldap_anon", "Strangers cannot read the directory", rc != 0 and "dn:" not in o, "", "Anonymous access is switched on: the settings were changed.")
    rc, o, e = run(["ldapwhoami", "-x", "-H", f"ldap://{ip}", "-D", f"{TEMP_USER}@{realm}", "-w", "x"], 15)
    add("ldap_simple", "Passwords are never accepted over an unprotected connection", rc != 0 and "Strong" in (o + e), clean_err(e), "")
    rc, o, e = run(["rpcclient", "-U", "", "-N", ip, "-c", "enumdomusers"], 20)
    add("rpc_anon", "Strangers cannot list the users (RPC)", rc != 0, "", "")
    rc, o, _ = run(["chronyc", "-n", "tracking"], 10)
    add("time", "The time service answers Windows computers", rc == 0 or NOSYSTEMD, "" if rc == 0 else "chrony is not running", "Windows needs the time from here to stay in step.", level="warn")
    sg = P("/var/lib/samba/ntp_signd")
    add("signd", "The signed-time socket exists", os.path.isdir(sg), "", "", level="warn")
    integ = cmd_integrity({}, ev)
    lv, want = integ["policy_live"], dc["policy"]
    same = all(lv.get(k) == want.get(k) for k in ("min_len", "complexity", "history", "max_age", "min_age", "lock_threshold", "lock_minutes"))
    add("policy", "The password rules are the ones you chose", same, f"live: {lv}" if not same else "", "Open the password rules and save them again.")
    add("maq", "Only administrators can add computers to the domain", integ["maq"] == 0, f"quota {integ['maq']}", "Computers could be added by any user.")
    add("guest", "The Guest account is off", not integ["guest_enabled"], "", "")
    rc, o, _ = run(["samba-tool", "domain", "level", "show"], 30)
    add("level", "The domain is at the 2016 level", "2016" in o, "", "", level="warn")
    for key, want_v in (("server signing", "mandatory"), ("ldap server require strong auth", "yes"), ("smb ports", "445"), ("server role", "active directory domain controller")):
        rc, o, _ = run(["testparm", "-s", f"--parameter-name={key}"], 15)
        got = o.strip().splitlines()[-1].strip().lower() if o.strip() else ""
        add("conf_" + key.replace(" ", "_"), f"Setting “{key}” is {want_v}", got == want_v or (want_v == "mandatory" and got == "required"), got, "The settings were changed: restart the directory server.")
    ls = listeners()
    extra = sorted((ls["tcp"] - EXPECT_PORTS_TCP - {str(p) for p in range(49152, 49252)} - {"139"}))[:8], sorted((ls["udp"] - EXPECT_PORTS_UDP))[:8]
    add("ports", "Nothing unexpected is listening", not extra[0] and not extra[1], f"tcp {extra[0]} udp {extra[1]}" if extra[0] or extra[1] else "", "Something that should not be here opened a port: rebuild the directory server.")
    tw = tripwire()
    add("tripwire", "The system has not been altered since it started", tw == [] or tw is None, ", ".join(tw[:5]) if tw else "", "Programs appeared in the running system: rebuild the directory server.", level="critical" if tw else "warn")
    db = dbcheck_state(120)
    if db["done"]:
        add("dbcheck", "The directory database is healthy", db["rc"] == 0 and "0 errors" in db["text"], clean_err(db["text"], 120) if db["rc"] else "", "Restore the data disk from a restore point.", level="warn")
    else:                                                                         # slow, not broken: say so, and do not send the person to a restore point for it
        add("dbcheck", "The directory database check is still running", True, "This machine is slow without hardware acceleration (KVM), so the check takes many minutes. Its answer shows at the next self-test.", "", level="warn")
    return {"checks": res, "ok": all(c["ok"] for c in res if c["level"] == "critical"), "at": int(time.time())}


def _ip(s):
    s = (s or "").replace("ipv4:", "").replace("ipv6:", "")
    return s.rsplit(":", 1)[0] if s.count(":") == 1 else s


def read_events(kind, n):
    """The last audit events Samba wrote (sign-ins and directory changes), in a short form."""
    out = []
    for path in LOGS:
        try:
            with open(path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 3_000_000))
                data = f.read().decode("utf-8", "replace")
        except OSError:
            continue
        for line in data.splitlines():
            s = line.strip()
            if not s.startswith("{") or '"timestamp"' not in s[:40]:
                continue
            try:
                j = json.loads(s)
            except ValueError:
                continue
            t = j.get("type")
            body = j.get(t) or {}
            if kind == "auth" and t == "Authentication":
                out.append({"t": j.get("timestamp"), "type": "auth", "ok": body.get("status") == "NT_STATUS_OK", "status": body.get("status"), "user": body.get("clientAccount") or body.get("becameAccount"),
                            "domain": body.get("clientDomain"), "remote": _ip(body.get("remoteAddress")), "service": body.get("serviceDescription"), "how": body.get("authDescription"), "event": body.get("eventId")})
            elif kind == "change" and t in ("dsdbChange", "groupChange", "passwordChange"):
                item = {"t": j.get("timestamp"), "type": t, "ok": body.get("status") == "Success", "op": body.get("operation") or body.get("action"), "dn": body.get("dn") or body.get("group"),
                        "remote": _ip(body.get("remoteAddress")), "sid": body.get("userSid"), "attrs": sorted((body.get("attributes") or {}).keys())[:12]}
                if t == "groupChange":
                    item.update(group=body.get("group"), member=body.get("member") or body.get("memberDn") or "", action=body.get("action"))
                out.append(item)
    return out[-n:]


def cmd_logs(a, ev):
    need_running()
    kind = a.get("kind")
    if kind not in ("auth", "change"):
        raise Bad("Pick the sign-in log or the change log.")
    n = a.get("n", 200)
    if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= 1000:
        raise Bad("n must be between 1 and 1000.")
    return {"events": read_events(kind, n)}


# ---- Advanced Services: DNS ------------------------------------------------------------------------------------------------------
# Samba manages its own DNS through "samba-tool dns", which always checks a real domain administrator's password (there is no local,
# password-free shortcut, the way there is for the LDAP-based commands above). The password is read from the PASSWD environment
# variable, which samba-tool itself supports, rather than put on the command line (where it would be visible to anything that can
# list processes) or written to a log. It is never kept after this one request.
def _dns_user(a):
    user = str(a.get("user") or "administrator")
    if not RE_USER.match(user):
        raise Bad("The administrator name is not valid.")
    return user


def cmd_dns_zones(a, ev):
    need_running()
    user = _dns_user(a)
    pw = clean_password(a.get("password"), "The domain Administrator password")
    rc, o, e = run(["samba-tool", "dns", "zonelist", "127.0.0.1", "-U", user], 30, env={"PASSWD": pw})
    if rc != 0:
        raise Failed("Samba refused the request: " + clean_err(e or o, 200))
    return {"zonelist": o}


def cmd_dns_records(a, ev):
    need_running()
    zone = need(a, "zone", RE_DNS, what="The zone name")
    user = _dns_user(a)
    pw = clean_password(a.get("password"), "The domain Administrator password")
    rc, o, e = run(["samba-tool", "dns", "query", "127.0.0.1", zone, "@", "ALL", "-U", user], 30, env={"PASSWD": pw})
    if rc != 0:
        raise Failed("Samba refused the request: " + clean_err(e or o, 200))
    return {"zone": zone, "query": o}


def cmd_dns_test(a, ev):
    need_running()
    name = str(need(a, "name", what="The name to look up")).strip().rstrip(".")
    rtype = str(a.get("type") or "A").upper()
    if rtype not in ("A", "AAAA", "CNAME", "PTR", "TXT"):
        raise Bad("Choose a record type to test.")
    if not name or len(name) > 255 or not re.match(r"^[A-Za-z0-9.-]+$", name):
        raise Bad("That does not look like a name to look up.")
    rc, o, _ = run(["dig", "+short", "+time=3", "+tries=1", "@127.0.0.1", name, rtype], 15)
    answers = [x.strip() for x in o.splitlines() if x.strip()]
    return {"name": name, "type": rtype, "answers": answers, "ok": rc == 0 and bool(answers)}


# ---- Advanced Services: Trust Relationships -------------------------------------------------------------------------------------
# Only reading the trusts this domain already has: "samba-tool domain trust list" answers from the directory's own local record, the same way the LDAP-based
# commands above do, with no administrator password to check. Creating a trust needs a real, interactive exchange with the OTHER domain (its own administrator's
# password, then a new trust password to set) that does not fit this one-shot, no-prompts request/answer channel, so it is not done here at all: the host only
# ever hands the administrator the exact command to run themselves (see diradvanced.py's trust_create_plan).
def cmd_trust_list(a, ev):
    need_running()
    rc, o, e = run(["samba-tool", "domain", "trust", "list"], 20)
    if rc != 0:
        raise Failed("Samba refused the request: " + clean_err(e or o, 200))
    return {"list": o}


# ---- Advanced Services: Privileged Access & Tiering -----------------------------------------------------------------------------
# Who is in the domain's most powerful built-in groups, read by asking each group directly rather than trusting the "adminCount"
# flag (Samba does not run SDProp, the background job that keeps that flag stamped on privileged accounts, so it can be stale
# or unset). A missing group (rc != 0) is left out of the answer entirely -- it means the group does not exist in this domain,
# not that this request failed -- so every other group can still be reported. Each member found is then looked up once with
# `samba-tool user show` for its own userAccountControl value (read-only; diradvanced.py pulls the risk flags out of it).
PRIV_GROUPS = ("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
               "Account Operators", "Backup Operators", "Server Operators", "Print Operators",
               "Group Policy Creator Owners")


def cmd_privileged_audit(a, ev):
    need_running()
    groups = {}
    for g in PRIV_GROUPS:
        rc, o, _e = run(["samba-tool", "group", "listmembers", g], 20)
        if rc == 0:
            groups[g] = [ln.strip() for ln in o.splitlines() if ln.strip()]
    members = sorted({m for ms in groups.values() for m in ms})[:25]
    users = {}
    for u in members:
        rc, o, _e = run(["samba-tool", "user", "show", u], 15)
        if rc == 0:
            users[u] = o
    return {"groups": groups, "users": users}


# ---- Advanced Services: Object Recovery (restore a deleted user/group/computer while it is still in the recycle bin) ---------------
# Read: the objects in the domain's Deleted Objects container (the AD recycle bin), with the show_deleted control. Restore: bring one
# back with the reanimate_tombstones control -- the documented way, and the only one that works inside the appliance (there is no
# samba-tool one-liner, and no shell in the VM). A restored user or computer comes back DISABLED, as Active Directory always does it;
# the administrator re-enables it afterwards. Read-only listing needs no password; the restore is gated by the admin password host-side.
def _del_name(m):
    raw = _s(m, "sAMAccountName") or _s(m, "cn") or _s(m, "name")
    return re.split(r"\\0ADEL:|\nDEL:|\x0aDEL:", raw)[0]


def cmd_recovery_list(a, ev):
    need_running()
    import ldb
    db = samdb()
    base = db.get_default_basedn()
    try:
        delc = ldb.Dn(db, "CN=Deleted Objects")
        delc.add_base(base)
        res = db.search(base=delc, scope=ldb.SCOPE_ONELEVEL, expression="(isDeleted=TRUE)",
                        attrs=["name", "cn", "objectClass", "whenChanged", "lastKnownParent", "sAMAccountName"], controls=["show_deleted:1"])
    except ldb.LdbError:
        return {"objects": []}                                            # no recycle bin / nothing deleted yet
    out = []
    for m in res:
        cls = [str(x).lower() for x in (m.get("objectClass") or [])]
        kind = "computer" if "computer" in cls else "group" if "group" in cls else "user" if "user" in cls else "ou" if "organizationalunit" in cls else "other"
        out.append({"name": _del_name(m), "kind": kind, "deleted": _s(m, "whenChanged")[:14], "from": _s(m, "lastKnownParent"), "dn": str(m.dn)})
    out.sort(key=lambda o: o["deleted"], reverse=True)
    return {"objects": out[:300]}


def cmd_recovery_restore(a, ev):
    need_running()
    import ldb
    db = samdb()
    try:
        src = ldb.Dn(db, str(a.get("dn") or ""))
    except (ldb.LdbError, ValueError):
        raise Bad("That is not an object that can be restored.") from None
    rs = db.search(base=src, scope=ldb.SCOPE_BASE, attrs=["isDeleted", "lastKnownParent", "cn", "sAMAccountName", "name"], controls=["show_deleted:1"])
    if not rs or _s(rs[0], "isDeleted").upper() != "TRUE":
        raise Bad("That object is not in the recycle bin — it may already be restored, or its recovery window has passed.")
    parent = str(a.get("target") or "").strip() or _s(rs[0], "lastKnownParent")
    if not parent:
        raise Bad("Where it used to live is not recorded, so say which container to restore it into.")
    cn = _del_name(rs[0])
    newdn = f"CN={cn},{parent}"
    m = ldb.Message()
    m.dn = src
    m["a"] = ldb.MessageElement([], ldb.FLAG_MOD_DELETE, "isDeleted")
    m["b"] = ldb.MessageElement(newdn, ldb.FLAG_MOD_REPLACE, "distinguishedName")
    try:
        db.modify(m, controls=["reanimate_tombstones:1"])
    except ldb.LdbError as e:
        raise Failed("The object could not be restored: " + clean_err(str(e), 180)) from None
    return {"restored": True, "name": cn, "dn": newdn}


# ---- Advanced Services: Schema Management (see the directory's building blocks; adding one is an irreversible expert step) ----------
def cmd_schema_list(a, ev):
    need_running()
    import ldb
    db = samdb()
    sdn = db.get_schema_basedn()
    res = db.search(base=sdn, scope=ldb.SCOPE_ONELEVEL, expression="(|(objectClass=classSchema)(objectClass=attributeSchema))",
                    attrs=["lDAPDisplayName", "objectClass", "systemOnly", "isSingleValued", "attributeSyntax"])
    classes, attrs = [], []
    for m in res:
        cls = [str(x) for x in (m.get("objectClass") or [])]
        name = _s(m, "lDAPDisplayName")
        if not name:
            continue
        system = _s(m, "systemOnly").upper() == "TRUE"
        if "attributeSchema" in cls:
            attrs.append({"name": name, "single": _s(m, "isSingleValued").upper() == "TRUE", "syntax": _s(m, "attributeSyntax"), "system": system})
        elif "classSchema" in cls:
            classes.append({"name": name, "system": system})
    classes.sort(key=lambda x: x["name"].lower())
    attrs.sort(key=lambda x: x["name"].lower())
    return {"classes": classes, "attributes": attrs}


# ---- Advanced Services: Service Accounts (gMSA) -- READ ONLY here. Creating one is a command the administrator runs (host-side
# command-builder), and only for Linux/Unix services: a gMSA created on a Samba-provisioned-from-scratch domain cannot be used by
# Windows clients (error 1069), which is why the page offers only the Linux path. Needs Samba 4.21+, checked host-side. -------------
def cmd_svcacct_list(a, ev):
    need_running()
    import ldb
    db = samdb()
    base = db.get_default_basedn()
    try:
        c = ldb.Dn(db, "CN=Managed Service Accounts")
        c.add_base(base)
        res = db.search(base=c, scope=ldb.SCOPE_ONELEVEL, expression="(objectClass=msDS-GroupManagedServiceAccount)",
                        attrs=["sAMAccountName", "dNSHostName", "whenCreated", "servicePrincipalName"])
    except ldb.LdbError:
        return {"accounts": []}                                          # no Managed Service Accounts container / none yet
    out = []
    for m in res:
        out.append({"name": _s(m, "sAMAccountName").rstrip("$"), "host": _s(m, "dNSHostName"), "created": _s(m, "whenCreated")[:14],
                    "spns": [str(x) for x in (m.get("servicePrincipalName") or [])]})
    out.sort(key=lambda o: o["name"].lower())
    return {"accounts": out}


# ---- group policy objects -------------------------------------------------------------------------------------------------------
# A policy is an object in the directory (its name, version, links and who it applies to) plus a folder in SYSVOL (the files Windows reads). The host sends the finished files;
# this program only writes the fixed file names it knows, into the policy's own folder, and keeps the object, the version numbers and the file permissions in step.
RE_GUID = re.compile(r"^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$")
RE_EXT = re.compile(r"^(\[\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}(\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\})+\])*$")
RE_GPONAME = re.compile(r"^[^\x00-\x1f\x7f\s](?:[^\x00-\x1f\x7f]{0,62}[^\x00-\x1f\x7f\s])?$")
APPLY_RIGHT = "edacfd8f-ffb3-11d1-b41d-00a0c968f939"                      # "Apply group policy": who holds it on a policy is who the policy applies to
BUILTIN_GPOS = {"{31B2F340-016D-11D2-945F-00C04FB984F9}": "Default Domain Policy", "{6AC1786C-016F-11D2-945F-00C04FB984F9}": "Default Domain Controllers Policy"}
GPO_FILES = {"machine_pol": ("Machine", "Registry.pol"), "user_pol": ("User", "Registry.pol"), "inf": ("Machine", "Microsoft", "Windows NT", "SecEdit", "GptTmpl.inf"),
             "audit": ("Machine", "Microsoft", "Windows NT", "Audit", "audit.csv"),
             "ps_startup": ("Machine", "Scripts", "Startup", "Yado-One-health-deploy.ps1"),   # a computer start-up PowerShell script (the health-check deploy GPO); filename must match dirpolicy.DEPLOY_SCRIPT_NAME
             "psscripts_ini": ("Machine", "Scripts", "psscripts.ini"),   # the index Windows reads to run the start-up PowerShell script above
             "meta": ("yado.json",)}                                     # Yado One's own note about the policy (what it was made from); Windows ignores it and it does not count as a change
GPO_MAX_FILE = 600 * 1024
SECINFO_ALL = 0x1 | 0x2 | 0x4                                             # owner, group, DACL
GPLINK_DISABLED, GPLINK_ENFORCED = 1, 2


def _ci(folder, name):
    """The path of `name` inside `folder`, whatever capital letters the folder already uses for it (the built-in policies say MACHINE, a policy made by Windows says Machine)."""
    try:
        for n in os.listdir(folder):
            if n.lower() == name.lower():
                return os.path.join(folder, n)
    except OSError:
        pass
    return os.path.join(folder, name)


def _gpo_path(root, parts, make=False):
    path = root
    for i, part in enumerate(parts):
        path = _ci(path, part)
        if make and i < len(parts) - 1:
            os.makedirs(path, exist_ok=True)
    return path


def _policies_dir(db):
    from samba.param import LoadParm
    lp = LoadParm()
    lp.load(SMB_CONF)
    sysvol = lp.get("path", "sysvol") or P("/var/lib/samba/sysvol")
    return os.path.join(sysvol, db.domain_dns_name().lower(), "Policies")


def _gpo_dn(db, guid):
    import ldb
    return ldb.Dn(db, f"CN={guid},CN=Policies,CN=System,{db.get_default_basedn()}")


def _need_guid(a, key="guid"):
    g = str(a.get(key) or "").upper()
    if not RE_GUID.match(g):
        raise Bad("That policy is not valid.")
    return g


def _parse_gplink(text):
    out = []
    for part in (text or "").split("]"):
        if not part:
            continue
        d = part.split(";")
        if len(d) != 2 or not d[0].startswith("[LDAP://"):
            continue                                                         # a link this program cannot read is dropped from the view, never rewritten from it (see _set_links)
        try:
            out.append({"dn": d[0][8:], "options": int(d[1])})
        except ValueError:
            continue
    return out


def _encode_gplink(items):
    return "".join("[LDAP://%s;%d]" % (i["dn"], i["options"]) for i in items)


def _get_links(db, dn):
    import ldb
    rs = db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=["gPLink"])
    return _parse_gplink(_s(rs[0], "gPLink")) if rs else []


def _set_links(db, dn, items):
    """Writes the whole link list of one container (the domain). Links to other policies keep their place and options exactly as they were."""
    import ldb
    m = ldb.Message()
    m.dn = ldb.Dn(db, str(dn)) if not isinstance(dn, ldb.Dn) else dn
    rs = db.search(base=m.dn, scope=ldb.SCOPE_BASE, attrs=["gPLink"])
    had = bool(rs and rs[0].get("gPLink"))
    if items:
        m["gPLink"] = ldb.MessageElement(_encode_gplink(items), ldb.FLAG_MOD_REPLACE if had else ldb.FLAG_MOD_ADD, "gPLink")
    elif had:
        m["gPLink"] = ldb.MessageElement([], ldb.FLAG_MOD_DELETE, "gPLink")
    else:
        return
    db.modify(m)


def _computer_sid(db, name):
    import ldb
    rs = db.search(base=db.get_default_basedn(), scope=ldb.SCOPE_SUBTREE, expression=f"(&(objectClass=computer)(sAMAccountName={ldap_escape(name)}$))", attrs=["objectSid"])
    if not rs:
        raise Bad(f"The computer {name} is not in the domain.")
    return _sid_text(rs[0])


def _sd_of(db, dn):
    import ldb
    from samba.dcerpc import security
    from samba.ndr import ndr_unpack
    rs = db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=["nTSecurityDescriptor"], controls=[f"sd_flags:1:{SECINFO_ALL}"])
    sd = ndr_unpack(security.descriptor, rs[0]["nTSecurityDescriptor"][0])
    return sd, security.dom_sid(db.get_domain_sid())


APPLY_ACE = re.compile(r"\(OA;[A-Z]*;CR;" + APPLY_RIGHT + r";;([^)]*)\)", re.I)


def _name_of_sid(db, sid):
    import ldb
    alias = {"AU": "Authenticated Users", "WD": "Everyone", "DC": "Domain Computers", "DA": "Domain Admins", "SY": "System", "ED": "Enterprise Domain Controllers", "DU": "Domain Users"}
    if sid in alias:
        return alias[sid]
    try:
        rs = db.search(base=f"<SID={sid}>", scope=ldb.SCOPE_BASE, attrs=["sAMAccountName"])
        return _s(rs[0], "sAMAccountName").rstrip("$") if rs else sid
    except Exception:  # noqa: BLE001
        return sid


def _who_applies(db, dn):
    """Who holds the right to apply this policy: everybody (Authenticated Users, Everyone, Domain Computers) or named computers and groups."""
    sd, dom = _sd_of(db, dn)
    sddl = sd.as_sddl(dom)
    names, everyone = [], False
    for m in APPLY_ACE.finditer(sddl):
        t = m.group(1)
        if t in ("AU", "WD", "DC"):
            everyone = True
        else:
            names.append(_name_of_sid(db, t))
    return {"all": everyone, "names": sorted(set(names), key=str.lower)}


def _set_filter(db, dn, sids):
    """None: everybody (the Authenticated Users). A list of security ids: only those hold the right to apply. Reading stays with Authenticated Users either way."""
    from samba.dcerpc import security
    from samba.ndr import ndr_pack
    import ldb
    sd, dom = _sd_of(db, dn)
    sddl = APPLY_ACE.sub("", sd.as_sddl(dom))
    ace = "".join(f"(OA;CI;CR;{APPLY_RIGHT};;{t})" for t in (["AU"] if sids is None else sids))
    at = sddl.find("S:")
    sddl = (sddl + ace) if at < 0 else (sddl[:at] + ace + sddl[at:])
    new = security.descriptor.from_sddl(sddl, dom)
    m = ldb.Message()
    m.dn = dn
    m["nTSecurityDescriptor"] = ldb.MessageElement(ndr_pack(new), ldb.FLAG_MOD_REPLACE, "nTSecurityDescriptor")
    db.modify(m, controls=[f"sd_flags:1:{security.SECINFO_DACL}"])


def _read_file(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def _gpt_ini(version):
    return f"[General]\r\nVersion={version}\r\n".encode()


def _sysvol_reset():
    rc, _, e = run(["samba-tool", "ntacl", "sysvolreset", f"--configfile={SMB_CONF}"], 600)
    if rc != 0:
        raise Failed("The policy was saved, but its file permissions could not be set: " + clean_err(e, 160))


def _link_view(db, domain_dn, guid):
    """Every place a policy is linked: container name, whether the link is off, enforced, and its place among the others."""
    import ldb
    gdn = str(_gpo_dn(db, guid)).lower()
    out = []
    for m in db.search(base=db.get_default_basedn(), scope=ldb.SCOPE_SUBTREE, expression="(gPLink=*)", attrs=["gPLink", "name"]):
        items = _parse_gplink(_s(m, "gPLink"))
        for i, it in enumerate(items):
            if it["dn"].lower() == gdn:
                out.append({"container": str(m.dn), "name": "the whole domain" if str(m.dn).lower() == str(domain_dn).lower() else _s(m, "name"), "domain": str(m.dn).lower() == str(domain_dn).lower(),
                            "off": bool(it["options"] & GPLINK_DISABLED), "enforced": bool(it["options"] & GPLINK_ENFORCED), "place": i + 1, "of": len(items)})
    return out


def _gpo_summary(db, m, domain_dn):
    guid = _s(m, "cn").upper()
    flags = int(_s(m, "flags") or 0)
    ver = int(_s(m, "versionNumber") or 0)
    return {"guid": guid, "name": _s(m, "displayName"), "builtin": guid in BUILTIN_GPOS, "version": ver, "machine_version": ver & 0xFFFF, "user_version": ver >> 16,
            "flags": flags, "created": _s(m, "whenCreated")[:14], "changed": _s(m, "whenChanged")[:14], "machine_ext": _s(m, "gPCMachineExtensionNames"), "user_ext": _s(m, "gPCUserExtensionNames"),
            "links": _link_view(db, domain_dn, guid), "applies": _who_applies(db, m.dn)}


def cmd_gpo_list(a, ev):
    need_running()
    import ldb
    db = samdb()
    base = db.get_default_basedn()
    pol = ldb.Dn(db, f"CN=Policies,CN=System,{base}")
    res = db.search(base=pol, scope=ldb.SCOPE_ONELEVEL, expression="(objectClass=groupPolicyContainer)",
                    attrs=["cn", "displayName", "flags", "versionNumber", "whenCreated", "whenChanged", "gPCMachineExtensionNames", "gPCUserExtensionNames"])
    out = [_gpo_summary(db, m, base) for m in res]
    order = [i["dn"].split(",")[0][3:].upper() for i in _get_links(db, base)]
    return {"policies": sorted(out, key=lambda g: g["name"].lower()), "domain_order": order}


def cmd_gpo_read(a, ev):
    need_running()
    guid = _need_guid(a)
    import ldb
    db = samdb()
    dn = _gpo_dn(db, guid)
    rs = db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=["cn", "displayName", "flags", "versionNumber", "whenCreated", "whenChanged", "gPCMachineExtensionNames", "gPCUserExtensionNames"])
    if not rs:
        raise Bad("That policy does not exist.")
    folder = os.path.join(_policies_dir(db), guid)
    files = {}
    for key, parts in GPO_FILES.items():
        raw = _read_file(_gpo_path(folder, parts))
        files[key] = base64.b64encode(raw).decode() if raw is not None and len(raw) <= GPO_MAX_FILE else None
    return {**_gpo_summary(db, rs[0], db.get_default_basedn()), "files": files}


def cmd_gpo_write(a, ev):
    """Make a policy, or change one: its files, its name, who it applies to and whether it is linked to the domain. The version goes up only for the part (computer or user) that really changed."""
    need_running()
    import ldb
    import uuid
    db = samdb()
    base = db.get_default_basedn()
    guid = a.get("guid")
    creating = not guid
    if creating:
        name = str(a.get("name") or "")
        if not RE_GPONAME.match(name):
            raise Bad("The policy needs a name of 1 to 64 characters.")
        if db.search(base=base, scope=ldb.SCOPE_SUBTREE, expression=f"(&(objectClass=groupPolicyContainer)(displayName={ldap_escape(name)}))", attrs=["cn"]):
            raise Bad("A policy with that name already exists. Pick another name.")
        guid = "{%s}" % str(uuid.uuid4()).upper()
    else:
        guid = _need_guid(a)
        name = a.get("name")
        if name is not None and not RE_GPONAME.match(str(name)):
            raise Bad("The policy needs a name of 1 to 64 characters.")
    if guid in BUILTIN_GPOS:
        raise Bad("The built-in policies are not changed from here.")
    files = a.get("files") or {}
    if not isinstance(files, dict) or set(files) - set(GPO_FILES):
        raise Bad("Unknown policy file.")
    data = {}
    for k, v in files.items():
        if v is None:
            data[k] = None
            continue
        try:
            raw = base64.b64decode(str(v), validate=True)
        except ValueError:
            raise Bad("A policy file is not valid.") from None
        if len(raw) > GPO_MAX_FILE:
            raise Bad("A policy file is too large.")
        data[k] = raw
    ext = {}
    for k in ("machine", "user"):
        if a.get(k + "_ext") is not None:
            e = str(a.get(k + "_ext"))
            if not RE_EXT.match(e) or len(e) > 2000:
                raise Bad("The policy's list of settings types is not valid.")
            ext[k] = e
    filt = a.get("filter", "keep")
    if filt not in ("keep", "all") and not (isinstance(filt, list) and all(isinstance(x, str) and RE_COMP.match(x) for x in filt) and 1 <= len(filt) <= 200):
        raise Bad("The list of computers is not valid.")
    link, off = a.get("link"), a.get("off")
    if (link is not None and not isinstance(link, bool)) or (off is not None and not isinstance(off, bool)):
        raise Bad("The link setting must be yes or no.")

    dn = _gpo_dn(db, guid)
    pdir = _policies_dir(db)
    folder = os.path.join(pdir, guid)
    cur_ver, cur_machine_ext, cur_user_ext = 0, "", ""
    if not creating:
        rs = db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=["versionNumber", "gPCMachineExtensionNames", "gPCUserExtensionNames", "displayName"])
        if not rs:
            raise Bad("That policy does not exist.")
        cur_ver, cur_machine_ext, cur_user_ext = int(_s(rs[0], "versionNumber") or 0), _s(rs[0], "gPCMachineExtensionNames"), _s(rs[0], "gPCUserExtensionNames")
        if name is not None and name != _s(rs[0], "displayName") and db.search(base=base, scope=ldb.SCOPE_SUBTREE, expression=f"(&(objectClass=groupPolicyContainer)(displayName={ldap_escape(str(name))}))", attrs=["cn"]):
            raise Bad("A policy with that name already exists. Pick another name.")
    sids = None
    if isinstance(filt, list):
        sids = [_computer_sid(db, n.rstrip("$")) for n in filt]

    # the files
    machine_changed = user_changed = False
    try:
        os.makedirs(os.path.join(folder), exist_ok=True)
        for sub in ("Machine", "User"):
            os.makedirs(_ci(folder, sub), exist_ok=True)
        for k, raw in data.items():
            path = _gpo_path(folder, GPO_FILES[k], make=raw is not None)
            old = _read_file(path)
            if old == raw:
                continue
            if raw is None:
                try:
                    os.remove(path)
                except OSError:
                    pass
            else:
                tmp = path + ".vmos-new"
                with open(tmp, "wb") as f:
                    f.write(raw)
                os.replace(tmp, path)
            if k == "user_pol":
                user_changed = True
            elif k != "meta":
                machine_changed = True
        if "machine" in ext and ext["machine"] != cur_machine_ext:
            machine_changed = True
        if "user" in ext and ext["user"] != cur_user_ext:
            user_changed = True
        ver = cur_ver
        if creating or machine_changed:
            ver = (ver & ~0xFFFF) | (((ver & 0xFFFF) + 1) & 0xFFFF)
        if user_changed:
            ver = (ver & 0xFFFF) | ((((ver >> 16) + 1) & 0xFFFF) << 16)
        with open(_ci(folder, "GPT.INI"), "wb") as f:
            f.write(_gpt_ini(ver))

        db.transaction_start()
        try:
            if creating:
                for obj, cls in ((dn, "groupPolicyContainer"), (ldb.Dn(db, f"CN=User,{dn}"), "container"), (ldb.Dn(db, f"CN=Machine,{dn}"), "container")):
                    m = ldb.Message()
                    m.dn = obj
                    m["objectClass"] = ldb.MessageElement(cls, ldb.FLAG_MOD_ADD, "objectClass")
                    db.add(m)
            m = ldb.Message()
            m.dn = dn
            n = 0

            def put(attr, val):
                nonlocal n
                n += 1
                m[f"a{n:02d}"] = ldb.MessageElement(str(val), ldb.FLAG_MOD_REPLACE, attr)

            if name is not None:
                put("displayName", name)
            if creating:
                realm = db.domain_dns_name().lower()
                put("gPCFileSysPath", f"\\\\{realm}\\sysvol\\{realm}\\Policies\\{guid}")
                put("gpcFunctionalityVersion", 2)
                put("flags", 0)
            put("versionNumber", ver)
            if "machine" in ext:
                put("gPCMachineExtensionNames", ext["machine"]) if ext["machine"] else None
            if "user" in ext:
                put("gPCUserExtensionNames", ext["user"]) if ext["user"] else None
            db.modify(m, controls=["permissive_modify:0"])
            if not creating:
                for attr, key in (("gPCMachineExtensionNames", "machine"), ("gPCUserExtensionNames", "user")):
                    if key in ext and not ext[key]:
                        r = ldb.Message()
                        r.dn = dn
                        r["x"] = ldb.MessageElement([], ldb.FLAG_MOD_DELETE, attr)
                        try:
                            db.modify(r)
                        except ldb.LdbError:
                            pass                                          # it was not there
            if filt != "keep":
                _set_filter(db, dn, None if filt == "all" else sids)
            if link is not None or off is not None:
                items = _get_links(db, base)
                mine = next((i for i in items if i["dn"].lower() == str(dn).lower()), None)
                if link is False and mine:
                    items.remove(mine)
                elif link or (link is None and mine):
                    if not mine:
                        mine = {"dn": str(dn), "options": 0}
                        items.append(mine)                                # the newest link is the last one: the last policy that is applied wins
                    if off is not None:
                        mine["options"] = (mine["options"] | GPLINK_DISABLED) if off else (mine["options"] & ~GPLINK_DISABLED)
                _set_links(db, base, items)
        except Exception:
            db.transaction_cancel()
            raise
        db.transaction_commit()
    except Bad:
        if creating:
            shutil.rmtree(folder, ignore_errors=True)
        raise
    except Exception as e:  # noqa: BLE001
        if creating:
            shutil.rmtree(folder, ignore_errors=True)
        raise Failed("The policy could not be saved: " + clean_err(str(e), 160)) from None
    _sysvol_reset()
    return {"guid": guid, "version": ver, "created": creating}


def cmd_gpo_link(a, ev):
    """Switch a policy's link to the domain on or off, or move policies in the order they are applied (the last one wins)."""
    need_running()
    db = samdb()
    base = db.get_default_basedn()
    items = _get_links(db, base)
    order = a.get("order")
    if order is not None:
        if not isinstance(order, list) or not all(isinstance(g, str) and RE_GUID.match(g.upper()) for g in order) or len(order) > 500:
            raise Bad("The order is not valid.")
        want = [str(_gpo_dn(db, g.upper())).lower() for g in order]
        keep = [i for i in items if i["dn"].lower() not in want]
        rank = {d: n for n, d in enumerate(want)}
        listed = sorted([i for i in items if i["dn"].lower() in want], key=lambda i: rank[i["dn"].lower()])
        items = keep + listed
    guid = a.get("guid")
    if guid:
        guid = _need_guid(a)
        if guid in BUILTIN_GPOS:
            raise Bad("The built-in policies are not changed from here.")
        dn = str(_gpo_dn(db, guid))
        mine = next((i for i in items if i["dn"].lower() == dn.lower()), None)
        if mine is None:
            raise Bad("That policy is not linked to the domain.")
        if a.get("off") is not None:
            if not isinstance(a["off"], bool):
                raise Bad("The setting must be yes or no.")
            mine["options"] = (mine["options"] | GPLINK_DISABLED) if a["off"] else (mine["options"] & ~GPLINK_DISABLED)
    try:
        _set_links(db, base, items)
    except Exception as e:  # noqa: BLE001
        raise Failed("The links could not be changed: " + clean_err(str(e), 160)) from None
    return {"order": [i["dn"].split(",")[0][3:].upper() for i in items]}


def cmd_gpo_delete(a, ev):
    need_running()
    import ldb
    guid = _need_guid(a)
    if guid in BUILTIN_GPOS:
        raise Bad("The built-in policies cannot be deleted.")
    db = samdb()
    dn = _gpo_dn(db, guid)
    if not db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=["cn"]):
        raise Bad("That policy does not exist.")
    base = db.get_default_basedn()
    try:
        db.transaction_start()
        try:
            for m in db.search(base=base, scope=ldb.SCOPE_SUBTREE, expression="(gPLink=*)", attrs=["gPLink"]):          # a link left behind would point at nothing
                items = _parse_gplink(_s(m, "gPLink"))
                keep = [i for i in items if i["dn"].lower() != str(dn).lower()]
                if len(keep) != len(items):
                    _set_links(db, m.dn, keep)
            db.delete(dn, ["tree_delete:1"])
        except Exception:
            db.transaction_cancel()
            raise
        db.transaction_commit()
    except Exception as e:  # noqa: BLE001
        raise Failed("The policy could not be deleted: " + clean_err(str(e), 160)) from None
    shutil.rmtree(os.path.join(_policies_dir(db), guid), ignore_errors=True)
    return {"deleted": guid}


def cmd_shutdown(a, ev):
    reboot = bool(a.get("reboot"))
    STATE.update(phase="stopping", detail="Shutting down.")
    SVC.stop("samba")
    run(["sync"], 60)
    if not NOSYSTEMD:
        threading.Thread(target=lambda: (time.sleep(1), run(["systemctl", "reboot" if reboot else "poweroff"], 60)), daemon=True).start()
    return {"stopping": True}



# ---- the Terminal tab: samba-tool and a few read-only helpers, run exactly as given (no shell), nothing else ------------------------------------
# This allow-list is a copy of vmos/dirshell.py (SAMBA_ALLOWED, HELPERS): the host checks first, this checks again, and tests/test_dir_shell.py fails if the two differ.
SHELL_SAMBA = {"user": {"create", "delete", "disable", "enable", "list", "move", "rename", "setexpiry", "setpassword", "show", "unlock"}, "group": {"add", "addmembers", "delete", "list", "listmembers", "move", "removemembers", "show", "stats"}, "computer": {"create", "delete", "list", "move", "show"}, "ou": {"create", "delete", "list", "listobjects", "move", "rename"}, "contact": {"create", "delete", "list", "show"}, "dns": {"add", "delete", "query", "roothints", "serverinfo", "update", "zonecreate", "zonedelete", "zoneinfo", "zonelist"}, "domain": {"info", "level", "passwordsettings", "schemaupgrade", "tombstones", "trust"}, "fsmo": {"show"}, "drs": {"bind", "options", "showrepl"}, "spn": {"add", "delete", "list"}, "gpo": {"fetch", "getlink", "list", "listall", "show"}, "ntacl": {"get", "sysvolcheck", "sysvolreset"}, "sites": {"list", "view"}, "delegation": {"add-service", "del-service", "for-any-protocol", "for-any-service", "show"}, "dbcheck": None, "time": None, "testparm": None, "processes": None, "visualize": {"ntdsconn"}, "schema": {"attribute", "objectclass"}}
SHELL_HELPERS = {"wbinfo": {"--all-domains", "--domain-info", "--own-domain", "--ping-dc", "-D", "-P", "-g", "-p", "-t", "-u"}, "host": None, "dig": None, "klist": None}
SHELL_OUT_MAX = 60000


def shell_allowed(argv):
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and "\x00" not in x and len(x) <= 400 for x in argv) or len(argv) > 40:
        return False
    if argv[0] == "samba-tool":
        if len(argv) < 2 or argv[1] not in SHELL_SAMBA:
            return False
        subs = SHELL_SAMBA[argv[1]]
        if subs is not None and (len(argv) < 3 or argv[2] not in subs):
            return False
        if argv[1] == "domain" and argv[2] == "trust" and not (len(argv) > 3 and argv[3] in ("list", "show", "namespaces")):
            return False
        return not any(x in ("-U", "--username") or x.startswith("--username") or x.startswith("--password") for x in argv[2:])
    if argv[0] in SHELL_HELPERS:
        opts = SHELL_HELPERS[argv[0]]
        return opts is None or all(x in opts for x in argv[1:] if x.startswith("-"))
    return False


def cmd_shell_run(a, ev):
    need_running()
    argv = a.get("argv")
    if not shell_allowed(argv):
        raise Bad("That command is not allowed in the terminal.")
    argv = list(argv)
    if "@DOMAIN_DN@" in " ".join(argv):
        dn = str(samdb().get_default_basedn())
        argv = [x.replace("@DOMAIN_DN@", dn) for x in argv]
    env = {}
    if argv[0] == "samba-tool" and argv[1] == "dns":
        user = _dns_user(a)
        pw = clean_password(a.get("password"), "The domain Administrator password")
        argv += ["-U", user]
        env["PASSWD"] = pw
    rc, o, e = run(argv, 120, env=env)
    text = (o or "") + (("\n" if o and e else "") + "\n".join(x for x in (e or "").splitlines() if "Unknown parameter" not in x and "Ignoring unknown" not in x) if e else "")
    return {"exit": rc, "output": text[-SHELL_OUT_MAX:], "truncated": len(text) > SHELL_OUT_MAX}


FAST = {"hello": cmd_hello, "time.set": cmd_time_set}
COMMANDS = {"status": cmd_status, "provision": cmd_provision, "selftest": cmd_selftest, "integrity": cmd_integrity, "logs": cmd_logs, "policy.set": cmd_policy_set,
            "users.list": cmd_users_list, "users.verify": cmd_users_verify, "users.create": cmd_users_create, "users.setpassword": cmd_users_setpassword, "users.state": cmd_users_state, "users.delete": cmd_users_delete,
            "groups.list": cmd_groups_list, "groups.members": cmd_groups_members, "groups.change": cmd_groups_change, "groups.create": cmd_groups_create,
            "computers.list": cmd_computers_list, "computers.delete": cmd_computers_delete, "krbtgt.renew": cmd_krbtgt_renew, "shutdown": cmd_shutdown,
            "gpo.list": cmd_gpo_list, "gpo.read": cmd_gpo_read, "gpo.write": cmd_gpo_write, "gpo.link": cmd_gpo_link, "gpo.delete": cmd_gpo_delete,
            "dns.zones": cmd_dns_zones, "dns.records": cmd_dns_records, "dns.test": cmd_dns_test, "trust.list": cmd_trust_list,
            "privileged.audit": cmd_privileged_audit, "shell.run": cmd_shell_run,
            "recovery.list": cmd_recovery_list, "recovery.restore": cmd_recovery_restore, "schema.list": cmd_schema_list,
            "svcacct.list": cmd_svcacct_list}


# ---- the conversation with the host ----------------------------------------------------------------------------------------------
class Link:
    def __init__(self, rfd, wfd):
        self.r, self.w, self.mu, self.buf = rfd, wfd, threading.Lock(), b""

    def send(self, obj):
        data = (json.dumps(obj, separators=(",", ":")) + "\n").encode()
        if len(data) > MAX_LINE:
            data = (json.dumps({"id": obj.get("id"), "ok": False, "error": "The answer was too large.", "code": "failed"}) + "\n").encode()
        with self.mu:
            view = memoryview(data)
            while view:
                try:
                    n = os.write(self.w, view)
                    view = view[n:]
                except BlockingIOError:
                    time.sleep(0.05)
                except OSError:
                    return                                                            # nobody is listening right now; the host will ask again

    def lines(self):
        import select
        while True:
            while b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                yield line
            if len(self.buf) > MAX_LINE:
                self.buf = b""                                                       # a line this long is not ours: drop it
            try:
                rl, _, _ = select.select([self.r], [], [], 1.0)
                if not rl:
                    continue
                chunk = os.read(self.r, 65536)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                time.sleep(0.5)
                continue
            if not chunk:                                                            # the host side is not connected: wait and look again
                time.sleep(0.3)
                continue
            self.buf += chunk


def handle(link, req):
    rid = req.get("id")
    cmd = req.get("cmd")
    args = req.get("args") if isinstance(req.get("args"), dict) else {}
    if not isinstance(rid, int) or isinstance(rid, bool) or not isinstance(cmd, str):
        return
    fn = FAST.get(cmd) or COMMANDS.get(cmd)
    if fn is None:
        link.send({"id": rid, "ok": False, "error": "Unknown request.", "code": "bad"})
        return
    ev = lambda step, msg: link.send({"id": rid, "event": "progress", "step": step, "msg": msg})   # noqa: E731
    try:
        if cmd in FAST:
            link.send({"id": rid, "ok": True, "result": fn(args, ev)})
            return
        if not BUSY.acquire(blocking=False):
            link.send({"id": rid, "ok": False, "error": "The server is busy with another request. Try again in a moment.", "code": "busy"})
            return
        try:
            link.send({"id": rid, "ok": True, "result": fn(args, ev)})
        finally:
            BUSY.release()
    except (Bad, Failed) as e:
        link.send({"id": rid, "ok": False, "error": str(e)[:400], "code": e.code})
    except Exception as e:  # noqa: BLE001
        log("request failed:", cmd, repr(e)[:300])
        link.send({"id": rid, "ok": False, "error": "The request failed: " + clean_err(str(e), 160), "code": "failed"})


def serve(link):
    for line in link.lines():
        try:
            req = json.loads(line)
        except ValueError:
            continue
        if isinstance(req, dict):
            threading.Thread(target=handle, args=(link, req), daemon=True).start()


def main():
    if "--stdio" in sys.argv:                                                         # tests: talk over standard input and output
        link = Link(0, 1)
    else:
        deadline = time.time() + 120
        while not os.path.exists(PORT):
            if time.time() > deadline:
                log("the control port never appeared:", PORT)
                sys.exit(1)
            time.sleep(0.5)
        fd = os.open(PORT, os.O_RDWR | os.O_NONBLOCK)
        link = Link(fd, fd)
    os.umask(0o077)
    threading.Thread(target=boot, daemon=True).start()
    log("directory agent", VERSION, "ready")
    serve(link)


if __name__ == "__main__":
    main()
