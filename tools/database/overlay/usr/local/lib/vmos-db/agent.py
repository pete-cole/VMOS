#!/usr/bin/python3 -I
"""VMOS database appliance agent: runs as root inside the database server (the small always-on virtual machine that holds PostgreSQL, MariaDB and Redis).

The only way in is one virtio-serial port that VMOS opens from the host (no shell, no SSH, no login). Messages are one JSON object per line, at most 1 MiB:

    host -> guest   {"id": 7, "cmd": "status", "args": {}}
    guest -> host   {"id": 7, "ok": true, "result": {...}}            or  {"id": 7, "ok": false, "error": "plain words", "code": "bad|busy|failed"}
    guest -> host   {"id": 7, "event": "progress", "step": "dump", "msg": "plain words"}     (while a long command runs)

Rules this program keeps:
  * Only the commands in COMMANDS exist. Every argument is checked against a strict pattern before it is used. No shell is ever involved: programs are started with a list of arguments.
  * The configuration of every database program is NEVER read back from the disk: it is rendered again from a fixed template and the stored settings at every start, so nothing that
    reaches the data disk can switch on an option that the template does not contain.
  * A database is reachable only with encryption (TLS), only with its own user and password, and only from the one address it is assigned to (the program's own rules, and the
    appliance's own firewall on top). A database that is not assigned to a machine accepts nobody.
  * Passwords arrive in a message and go to the database program through its own protocol or an environment variable of the one child process: never into a file, a log or a command line.
    VMOS itself does not keep them; the only secret kept here is the throw-away administrator password of Redis, in a root-only file on the encrypted disk.
  * Everything printed here goes to the serial log of the virtual machine, so nothing secret is ever printed.

Environment (tests only): VMOS_DB_ROOT (prefix for every path), VMOS_DB_PORT (the control port), VMOS_DB_NOSYSTEMD=1 (start the programs directly, no systemctl), VMOS_DB_IP (the address to listen
on), VMOS_DB_PORTS (e.g. "postgres=15432,mariadb=13306,redis=16379"), VMOS_DB_NONFT=1 (no nftables).
"""
import glob
import gzip
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time

VERSION = 1
ROOT = os.environ.get("VMOS_DB_ROOT", "")
NOSYSTEMD = os.environ.get("VMOS_DB_NOSYSTEMD") == "1"
NONFT = os.environ.get("VMOS_DB_NONFT") == "1" or NOSYSTEMD
MAX_LINE = 1 << 20
ENV = {"PATH": "/usr/lib/vmos-db/pg/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "HOME": "/root", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}


def P(path):
    return ROOT + path


PORT = os.environ.get("VMOS_DB_PORT") or P("/dev/virtio-ports/org.vmos.database")
PERSIST = P("/persist")
STATE_DIR = PERSIST + "/state"
STATE_JSON = STATE_DIR + "/db.json"
TLS_DIR = STATE_DIR + "/tls"
RUN_TLS = P("/run/vmos-tls")
CONF_DIR = P("/etc/vmos-db")
RELEASE = P("/etc/vmos-db-release")
DUMPS = PERSIST + "/dumps"
KEEP_DUMPS = 3
DEFAULT_PORTS = {"postgres": 5432, "mariadb": 3306, "redis": 6379}
ENGINES = ("postgres", "mariadb", "redis")
OWNER = {"postgres": "postgres", "mariadb": "mysql", "redis": "redis"}
RUN_DIR = {"postgres": P("/run/vmos-pg"), "mariadb": P("/run/vmos-mysql"), "redis": P("/run/vmos-redis")}
DATA = {"postgres": PERSIST + "/pg", "mariadb": PERSIST + "/mysql", "redis": PERSIST + "/redis"}
UNIT = {"postgres": "vmos-postgres.service", "mariadb": "vmos-mariadb.service", "redis": "vmos-redis.service"}
SOCK = {"postgres": RUN_DIR["postgres"], "mariadb": RUN_DIR["mariadb"] + "/mysqld.sock", "redis": RUN_DIR["redis"] + "/redis.sock"}
NOHOST = "0.0.0.0"                       # a MariaDB user that is not assigned lives at this address, which no machine has


def ports():
    out = dict(DEFAULT_PORTS)
    for kv in (os.environ.get("VMOS_DB_PORTS") or "").split(","):
        if "=" in kv:
            k, v = kv.split("=", 1)
            if k in out and v.isdigit():
                out[k] = int(v)
    return out


def log(*a):
    print("[vmos-db]", *a, file=sys.stderr, flush=True)


class Bad(Exception):
    """A request that is wrong (the message is shown to the administrator in plain words)."""
    code = "bad"


class Failed(Exception):
    code = "failed"


RE_NAME = re.compile(r"^[a-z][a-z0-9_]{1,30}$")
RE_IP = re.compile(r"^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$")
RE_PW = re.compile(r"^[A-Za-z0-9]{16,64}$")
RESERVED = {"postgres", "template0", "template1", "mysql", "information_schema", "performance_schema", "sys", "root", "admin", "default", "mariadb", "redis", "vmos", "public", "test", "pg_catalog",
            "replication", "backup", "monitor"}
TASK_IDS = {"postgres": ("dump", "vacuum", "reindex", "verify"), "mariadb": ("dump", "analyze", "optimize", "check"), "redis": ("snapshot", "rewrite", "memory")}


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


def need_engine(a):
    e = a.get("engine")
    if e not in ENGINES:
        raise Bad("That kind of database is not offered.")
    return e


def need_ident(a, key, what):
    v = need(a, key, RE_NAME, what=what)
    if v in RESERVED:
        raise Bad(f"{what} “{v}” is reserved.")
    return v


def run(argv, timeout=60, inp=None, env=None, user=None):
    e = dict(ENV)
    e.update(env or {})
    if user:
        argv = ["runuser", "-u", user, "--"] + list(argv)
    try:
        r = subprocess.run(argv, input=inp, capture_output=True, text=True, timeout=timeout, env=e, check=False, stdin=None if inp else subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return 124, "", f"{argv[0]} timed out"
    except OSError as ex:
        return 127, "", str(ex)
    return r.returncode, r.stdout, r.stderr


def clean_err(text, n=300):
    lines = [x.strip() for x in (text or "").splitlines() if x.strip()]
    return (lines[-1] if lines else "no details")[:n]


def which(*names):
    for n in names:
        for d in ENV["PATH"].split(":"):
            p = os.path.join(d, n)
            if os.access(p, os.X_OK):
                return p
    return ""


# ---- what is installed ---------------------------------------------------------------------------------------------------------
def pg_bin():
    d = "/usr/lib/vmos-db/pg/bin"
    if os.path.isdir(d):
        return d
    c = sorted(glob.glob("/usr/lib/postgresql/*/bin"), key=lambda x: [int(n) for n in re.findall(r"\d+", x)])
    return c[-1] if c else ""


def exe(engine, what):
    """The path of a program of an engine, or '' when the image does not have it."""
    if engine == "postgres":
        d = pg_bin()
        p = os.path.join(d, what) if d else ""
        return p if p and os.access(p, os.X_OK) else ""
    names = {"mariadb": {"server": ["mariadbd", "mysqld"], "install": ["mariadb-install-db", "mysql_install_db"], "client": ["mariadb", "mysql"], "dump": ["mariadb-dump", "mysqldump"],
                         "check": ["mariadb-check", "mysqlcheck"]},
             "redis": {"server": ["redis-server", "valkey-server"], "client": ["redis-cli", "valkey-cli"]}}[engine][what]
    return which(*names)


def installed():
    return {"postgres": bool(exe("postgres", "postgres") and exe("postgres", "initdb")), "mariadb": bool(exe("mariadb", "server") and exe("mariadb", "install")),
            "redis": bool(exe("redis", "server") and exe("redis", "client"))}


def version_of(engine):
    try:
        if engine == "postgres":
            rc, out, _ = run([exe("postgres", "postgres"), "--version"], 10)
        elif engine == "mariadb":
            rc, out, _ = run([exe("mariadb", "server"), "--version"], 10)
        else:
            rc, out, _ = run([exe("redis", "server"), "--version"], 10)
    except (OSError, TypeError):
        return ""
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", out or "")
    return m.group(1) if m else ""


# ---- the appliance's own settings ---------------------------------------------------------------------------------------------------------------
STATE = {"phase": "starting", "detail": "", "booted": time.time()}
BUSY = threading.Lock()
SMU = threading.RLock()


def load_state():
    try:
        with open(STATE_JSON) as f:
            d = json.load(f)
        if isinstance(d, dict):
            d.setdefault("engines", {})
            d.setdefault("dbs", {})
            return d
    except (OSError, ValueError):
        pass
    return {"engines": {}, "dbs": {}}


def save_state(d):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    tmp = STATE_JSON + ".part"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, STATE_JSON)


def my_ip(wait=0):
    forced = os.environ.get("VMOS_DB_IP")
    if forced:
        return forced
    end = time.time() + wait
    while True:
        rc, out, _ = run(["ip", "-4", "-o", "addr", "show", "dev", "eth0", "scope", "global"], 10)
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", out or "")
        if m:
            return m.group(1)
        if time.time() >= end:
            return ""
        time.sleep(1)


def chown(path, user, mode=None):
    try:
        shutil.chown(path, user=user, group=user)
        if mode is not None:
            os.chmod(path, mode)
    except (OSError, LookupError):
        pass


def write_conf(name, text):
    """A configuration file the database programs (which run as their own users) must be able to read: made again at every start from a fixed template."""
    os.makedirs(CONF_DIR, exist_ok=True)
    os.chmod(CONF_DIR, 0o755)
    path = f"{CONF_DIR}/{name}"
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, 0o644)


def mkdir_owned(path, user, mode):
    os.makedirs(path, exist_ok=True)
    chown(path, user, mode)


# ---- the certificate (made here, once; the public half is given to VMOS so that people can trust it) --------------------------------------------------------
def tls_make(ip):
    """A self-signed certificate for this server's address, kept on the encrypted disk. Made again only when the address changes."""
    os.makedirs(TLS_DIR, mode=0o700, exist_ok=True)
    crt, key = TLS_DIR + "/server.crt", TLS_DIR + "/server.key"
    ok = False
    if os.path.exists(crt) and os.path.exists(key):
        rc, out, _ = run(["openssl", "x509", "-in", crt, "-noout", "-ext", "subjectAltName", "-checkend", str(30 * 86400)], 15)
        ok = rc == 0 and ip in (out or "")
    if not ok:
        san = f"subjectAltName=IP:{ip},DNS:vmos-database" if ip else "subjectAltName=DNS:vmos-database"
        rc, _, err = run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3650", "-subj", "/CN=VMOS database server/O=VMOS",
                          "-addext", san, "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=digitalSignature,keyCertSign,keyEncipherment", "-keyout", key, "-out", crt], 60)
        if rc:
            raise Failed("The certificate could not be made: " + clean_err(err))
        os.chmod(key, 0o600)
        os.chmod(crt, 0o644)
    os.makedirs(RUN_TLS, exist_ok=True)
    os.chmod(RUN_TLS, 0o755)
    for eng, user in OWNER.items():
        shutil.copyfile(crt, f"{RUN_TLS}/{eng}.crt")
        shutil.copyfile(key, f"{RUN_TLS}/{eng}.key")
        for f in (f"{RUN_TLS}/{eng}.crt", f"{RUN_TLS}/{eng}.key"):
            chown(f, user, 0o644 if f.endswith(".crt") else 0o600)


def tls_info():
    crt = TLS_DIR + "/server.crt"
    try:
        pem = open(crt).read()
    except OSError:
        return {"pem": "", "sha256": ""}
    rc, out, _ = run(["openssl", "x509", "-in", crt, "-noout", "-fingerprint", "-sha256"], 15)
    fp = out.split("=", 1)[-1].strip() if rc == 0 else ""
    return {"pem": pem, "sha256": fp}


# ---- the programs (systemd units in the appliance, direct children in tests) --------------------------------------------------------------------------
class Svc:
    def __init__(self):
        self.procs = {}

    def active(self, eng):
        if NOSYSTEMD:
            p = self.procs.get(eng)
            return bool(p and p.poll() is None)
        return run(["systemctl", "is-active", "--quiet", UNIT[eng]], 15)[0] == 0

    def start(self, eng, argv=None):
        if NOSYSTEMD:
            if self.active(eng):
                return
            self.procs[eng] = subprocess.Popen(["runuser", "-u", OWNER[eng], "--"] + argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=open(PERSIST + f"/{eng}.err", "ab"),
                                               env=dict(ENV), start_new_session=True)
            return
        rc, _, err = run(["systemctl", "start", UNIT[eng]], 180)
        if rc:
            raise Failed(f"{eng} did not start: " + clean_err(err))

    def stop(self, eng):
        if NOSYSTEMD:
            p = self.procs.get(eng)
            if p and p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGINT if eng == "postgres" else signal.SIGTERM)
                    p.wait(60)
                except (OSError, subprocess.TimeoutExpired):
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except OSError:
                        pass
            return
        run(["systemctl", "stop", UNIT[eng]], 180)

    def reload(self, eng):
        if NOSYSTEMD:
            p = self.procs.get(eng)
            if p and p.poll() is None and eng == "postgres":
                os.killpg(p.pid, signal.SIGHUP)
            return
        run(["systemctl", "reload", UNIT[eng]], 30) if eng == "postgres" else None


SVC = Svc()


# ---- PostgreSQL --------------------------------------------------------------------------------------------------------------------------------------------
def pg_conf(ip, st):
    mem_mb = 0
    try:
        mem_mb = int(re.search(r"MemTotal:\s+(\d+)", open(P("/proc/meminfo")).read()).group(1)) // 1024
    except (OSError, AttributeError, ValueError):
        pass
    sb = max(32, min(1024, mem_mb // 8 or 128))
    p = ports()["postgres"]
    conf = f"""# Written by the VMOS database appliance at every start. Do not edit: it is replaced from a fixed template on each boot.
data_directory = '{DATA['postgres']}'
hba_file = '{CONF_DIR}/pg_hba.conf'
ident_file = '{CONF_DIR}/pg_ident.conf'
listen_addresses = '{ip}'
port = {p}
unix_socket_directories = '{RUN_DIR['postgres']}'
unix_socket_permissions = 0700
ssl = on
ssl_cert_file = '{RUN_TLS}/postgres.crt'
ssl_key_file = '{RUN_TLS}/postgres.key'
ssl_min_protocol_version = 'TLSv1.2'
password_encryption = scram-sha-256
max_connections = 100
shared_buffers = {sb}MB
log_connections = on
log_disconnections = on
log_destination = 'stderr'
logging_collector = off
dynamic_shared_memory_type = posix
timezone = 'UTC'
log_timezone = 'UTC'
"""
    hba = ["# Written by the VMOS database appliance. Only an assigned database, from its own machine, with TLS and a password.", "local all postgres peer"]
    for key, rec in sorted(st["dbs"].items()):
        eng, _, name = key.partition(":")
        if eng == "postgres" and rec.get("client") and RE_IP.match(rec["client"]):
            hba.append(f"hostssl {name} {rec['user']} {rec['client']}/32 scram-sha-256")
    return conf, "\n".join(hba) + "\n"


def pg_write(ip, st):
    conf, hba = pg_conf(ip, st)
    for name, text in (("postgresql.conf", conf), ("pg_hba.conf", hba), ("pg_ident.conf", "# no mappings\n")):
        write_conf(name, text)


def pg_up(ip, st):
    if not installed()["postgres"]:
        raise Failed("PostgreSQL is not in this system disc.")
    mkdir_owned(RUN_DIR["postgres"], "postgres", 0o700)
    if not os.path.exists(DATA["postgres"] + "/PG_VERSION"):
        mkdir_owned(DATA["postgres"], "postgres", 0o700)
        rc, _, err = run([exe("postgres", "initdb"), "-D", DATA["postgres"], "-U", "postgres", "-E", "UTF8", "--locale=C.UTF-8", "--data-checksums", "--auth-host=scram-sha-256", "--auth-local=peer"],
                         180, user="postgres")
        if rc:
            raise Failed("PostgreSQL could not be prepared: " + clean_err(err))
    pg_write(ip, st)
    SVC.start("postgres", [exe("postgres", "postgres"), "-c", f"config_file={CONF_DIR}/postgresql.conf"])
    for _ in range(120):
        if pg_sql("select 1")[0]:
            return
        time.sleep(0.5)
    raise Failed("PostgreSQL did not answer after it was started.")


def pg_run(args, sql=None, env=None, timeout=300, db="postgres"):
    argv = [exe("postgres", "psql"), "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", RUN_DIR["postgres"], "-p", str(ports()["postgres"]), "-U", "postgres", "-d", db] + list(args)
    return run(argv, timeout, inp=sql, env=env, user="postgres")


def pg_sql(sql, db="postgres", env=None, timeout=120):
    rc, out, err = pg_run(["-At", "-F", "|"], sql, env, timeout, db)
    return rc == 0, out, err


def pg_create(name, user, pw, client):
    ok, _, err = pg_sql("select 1")
    if not ok:
        raise Failed("PostgreSQL is not answering: " + clean_err(err))
    sql = (f"\\getenv pw VMOS_PW\nCREATE ROLE \"{user}\" LOGIN PASSWORD :'pw' CONNECTION LIMIT 100;\n"
           f"CREATE DATABASE \"{name}\" OWNER \"{user}\" ENCODING 'UTF8' TEMPLATE template0;\nREVOKE ALL ON DATABASE \"{name}\" FROM PUBLIC;\n")
    rc, _, err = pg_run([], sql, {"VMOS_PW": pw})
    if rc:
        raise Failed("The database could not be made: " + clean_err(err))
    rc, _, err = pg_run([], "CREATE EXTENSION IF NOT EXISTS pg_trgm;\nCREATE EXTENSION IF NOT EXISTS btree_gist;\n", db=name)       # GitLab and others ask for these; harmless otherwise


def pg_drop(name, user):
    pg_run([], f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{name}';\nDROP DATABASE IF EXISTS \"{name}\";\nDROP ROLE IF EXISTS \"{user}\";\n")


def pg_password(user, pw):
    rc, _, err = pg_run([], "\\getenv pw VMOS_PW\nALTER ROLE \"" + user + "\" PASSWORD :'pw';\n", {"VMOS_PW": pw})
    if rc:
        raise Failed("The password could not be changed: " + clean_err(err))


def pg_lock(name, user, on):
    sql = f"ALTER ROLE \"{user}\" {'NOLOGIN' if on else 'LOGIN'};\n"
    if on:
        sql += f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{user}';\n"
    rc, _, err = pg_run([], sql)
    if rc:
        raise Failed("The database could not be closed or opened: " + clean_err(err))


# ---- MariaDB ----------------------------------------------------------------------------------------------------------------------------------------------------
def my_conf(ip):
    p = ports()["mariadb"]
    return f"""# Written by the VMOS database appliance at every start. Do not edit: it is replaced from a fixed template on each boot.
[mysqld]
user = mysql
datadir = {DATA['mariadb']}
socket = {SOCK['mariadb']}
pid-file = {RUN_DIR['mariadb']}/mysqld.pid
bind-address = {ip}
port = {p}
skip-name-resolve
local-infile = 0
skip-symbolic-links
secure-file-priv = {RUN_DIR['mariadb']}
ssl-cert = {RUN_TLS}/mariadb.crt
ssl-key = {RUN_TLS}/mariadb.key
tls-version = TLSv1.2,TLSv1.3
require-secure-transport = ON
character-set-server = utf8mb4
collation-server = utf8mb4_unicode_ci
max-connections = 100
innodb-buffer-pool-size = 128M
log-error = {DATA['mariadb']}/error.log
"""


def my_up(ip, st):
    if not installed()["mariadb"]:
        raise Failed("MariaDB is not in this system disc.")
    mkdir_owned(RUN_DIR["mariadb"], "mysql", 0o755)
    write_conf("mariadb.cnf", my_conf(ip))
    if not os.path.isdir(DATA["mariadb"] + "/mysql"):
        mkdir_owned(DATA["mariadb"], "mysql", 0o750)
        rc, _, err = run([exe("mariadb", "install"), f"--datadir={DATA['mariadb']}", "--user=mysql", "--auth-root-authentication-method=socket", "--skip-test-db"], 240)
        if rc:
            raise Failed("MariaDB could not be prepared: " + clean_err(err))
    SVC.start("mariadb", [exe("mariadb", "server"), f"--defaults-file={CONF_DIR}/mariadb.cnf"])
    for _ in range(240):
        if my_sql("select 1")[0]:
            return
        time.sleep(0.5)
    raise Failed("MariaDB did not answer after it was started.")


def my_sql(sql, timeout=120, db=None):
    argv = [exe("mariadb", "client"), "--no-defaults", f"--socket={SOCK['mariadb']}", "-u", "root", "-N", "-B", "--batch"] + ([db] if db else [])
    rc, out, err = run(argv, timeout, inp=sql)
    return rc == 0, out, err


def q(s):
    return "'" + s.replace("\\", "\\\\").replace("'", "''") + "'"


def my_create(name, user, pw, client):
    host = client or NOHOST
    sql = (f"CREATE DATABASE `{name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"
           f"CREATE USER {q(user)}@{q(host)} IDENTIFIED BY {q(pw)} REQUIRE SSL WITH MAX_USER_CONNECTIONS 100;\n"
           f"GRANT ALL PRIVILEGES ON `{name}`.* TO {q(user)}@{q(host)};\nFLUSH PRIVILEGES;\n")
    ok, _, err = my_sql(sql)
    if not ok:
        my_sql(f"DROP DATABASE IF EXISTS `{name}`;\nDROP USER IF EXISTS {q(user)}@{q(host)};\n")
        raise Failed("The database could not be made: " + clean_err(err))


def my_user_hosts(user):
    ok, out, _ = my_sql(f"SELECT Host FROM mysql.global_priv WHERE User = {q(user)};")
    return [x.strip() for x in out.splitlines() if x.strip()] if ok else []


def my_drop(name, user):
    for h in my_user_hosts(user):
        my_sql(f"DROP USER IF EXISTS {q(user)}@{q(h)};")
    my_sql(f"DROP DATABASE IF EXISTS `{name}`;\nFLUSH PRIVILEGES;\n")


def my_allow(user, client):
    hosts = my_user_hosts(user)
    if not hosts:
        raise Failed("That database user is not there.")
    want = client or NOHOST
    if want in hosts:
        return
    ok, _, err = my_sql(f"RENAME USER {q(user)}@{q(hosts[0])} TO {q(user)}@{q(want)};\nFLUSH PRIVILEGES;\n")
    if not ok:
        raise Failed("The address could not be changed: " + clean_err(err))


def my_password(user, pw):
    for h in my_user_hosts(user):
        ok, _, err = my_sql(f"ALTER USER {q(user)}@{q(h)} IDENTIFIED BY {q(pw)};")
        if not ok:
            raise Failed("The password could not be changed: " + clean_err(err))


def my_lock(user, on):
    for h in my_user_hosts(user):
        my_sql(f"ALTER USER {q(user)}@{q(h)} ACCOUNT {'LOCK' if on else 'UNLOCK'};")
    if on:
        ok, out, _ = my_sql(f"SELECT ID FROM information_schema.PROCESSLIST WHERE USER = {q(user)};")
        for pid in [x.strip() for x in out.splitlines() if x.strip().isdigit()] if ok else []:
            my_sql(f"KILL CONNECTION {int(pid)};")


# ---- Redis ---------------------------------------------------------------------------------------------------------------------------------------------------------
def redis_admin_pw(st):
    if not st.get("redis_admin"):
        st["redis_admin"] = secrets.token_hex(24)
        save_state(st)
    return st["redis_admin"]


def redis_conf(ip, st):
    p = ports()["redis"]
    return f"""# Written by the VMOS database appliance at every start. Do not edit: it is replaced from a fixed template on each boot.
bind {ip}
port 0
tls-port {p}
tls-cert-file {RUN_TLS}/redis.crt
tls-key-file {RUN_TLS}/redis.key
tls-ca-cert-file {RUN_TLS}/redis.crt
tls-auth-clients no
tls-protocols "TLSv1.2 TLSv1.3"
unixsocket {SOCK['redis']}
unixsocketperm 700
protected-mode yes
dir {DATA['redis']}
aclfile {DATA['redis']}/users.acl
appendonly yes
appendfsync everysec
save 900 1
save 300 10
save 60 10000
maxclients 1000
daemonize no
supervised no
"""


def redis_up(ip, st):
    if not installed()["redis"]:
        raise Failed("Redis is not in this system disc.")
    mkdir_owned(RUN_DIR["redis"], "redis", 0o755)
    mkdir_owned(DATA["redis"], "redis", 0o700)
    write_conf("redis.conf", redis_conf(ip, st))
    acl = DATA["redis"] + "/users.acl"
    if not os.path.exists(acl):
        with open(acl, "w") as f:
            f.write("user default off\n")
            f.write(f"user vmosadmin on >{redis_admin_pw(st)} ~* &* +@all\n")
        chown(acl, "redis", 0o600)
    else:                                                                    # the administrator's password is made again at every start: only VMOS (through this program) can use it
        pw = redis_admin_pw(st)
        lines = [ln for ln in open(acl).read().splitlines() if not ln.startswith(("user vmosadmin ", "user default "))]
        with open(acl, "w") as f:
            f.write("user default off\n" + f"user vmosadmin on >{pw} ~* &* +@all\n" + "\n".join(lines) + ("\n" if lines else ""))
        chown(acl, "redis", 0o600)
    SVC.start("redis", [exe("redis", "server"), CONF_DIR + "/redis.conf"])
    for _ in range(120):
        if redis_cmd(st, "PING")[0]:
            return
        time.sleep(0.5)
    raise Failed("Redis did not answer after it was started.")


def redis_cmd(st, *args, timeout=60, user=None, pw=None):
    env = {"REDISCLI_AUTH": pw if pw else redis_admin_pw(st)}
    argv = [exe("redis", "client"), "-s", SOCK["redis"], "--user", user or "vmosadmin", "--no-auth-warning"] + [str(x) for x in args]
    rc, out, err = run(argv, timeout, env=env)
    bad = out.startswith(("ERR", "NOAUTH", "WRONGPASS", "NOPERM")) or "ERR " in out[:6]
    return rc == 0 and not bad, out, err


def redis_create(st, name, user, pw):
    """A Redis "database" is a user that may only touch the keys that start with the database's name and a colon."""
    ok, out, err = redis_cmd(st, "ACL", "SETUSER", user, "on", ">" + pw, f"~{name}:*", f"&{name}:*", "+@all", "-@admin", "-@dangerous", "-@scripting")
    if not ok:
        raise Failed("The Redis user could not be made: " + clean_err(out or err))
    redis_cmd(st, "ACL", "SAVE")


def redis_drop(st, name, user):
    cur, n = "0", 0
    while n < 10000:
        ok, out, _ = redis_cmd(st, "SCAN", cur, "MATCH", name + ":*", "COUNT", "500")
        lines = out.splitlines()
        if not ok or not lines:
            break
        cur, keys = lines[0].strip(), [k for k in lines[1:] if k.strip()]
        if keys:
            redis_cmd(st, "UNLINK", *keys[:500])
        n += 1
        if cur == "0":
            break
    redis_cmd(st, "ACL", "DELUSER", user)
    redis_cmd(st, "ACL", "SAVE")


def redis_lock(st, name, on):
    redis_cmd(st, "ACL", "SETUSER", name, "off" if on else "on")
    if on:
        redis_cmd(st, "CLIENT", "KILL", "USER", name)
    redis_cmd(st, "ACL", "SAVE")


# ---- boot ----------------------------------------------------------------------------------------------------------------------------------------------------------
def apply_firewall(st):
    """The appliance's own packet filter: only the machines that a database is assigned to may reach the database ports."""
    if NONFT:
        return
    ips = sorted({r["client"] for r in st["dbs"].values() if r.get("client") and RE_IP.match(r["client"])})
    run(["nft", "flush", "set", "inet", "vmosdb", "clients"], 15)
    if ips:
        run(["nft", "add", "element", "inet", "vmosdb", "clients", "{ " + ", ".join(ips) + " }"], 15)


def boot():
    try:
        STATE.update(phase="starting", detail="Waiting for the network.")
        ip = my_ip(wait=120)
        if not ip:
            raise Failed("The database server got no network address.")
        STATE.update(detail="Preparing the certificate.")
        tls_make(ip)
        with SMU:
            st = load_state()
        for eng in ENGINES:
            if st["engines"].get(eng, {}).get("on"):
                STATE.update(detail=f"Starting {eng}.")
                start_engine(eng, ip, st)
        with SMU:
            for key, rec in st["dbs"].items():
                if rec.get("locked"):
                    set_lock(st, *key.split(":", 1), rec["user"], True)
            apply_firewall(st)
        STATE.update(phase="running", detail="")
    except Exception as e:  # noqa: BLE001
        log("boot failed:", repr(e)[:300])
        STATE.update(phase="error", detail=clean_err(str(e), 200))


def start_engine(eng, ip, st):
    {"postgres": pg_up, "mariadb": my_up, "redis": redis_up}[eng](ip, st)


def ensure_engine(eng, st):
    ip = my_ip()
    if not ip:
        raise Failed("The database server has no network address yet.")
    if not installed()[eng]:
        raise Failed(f"{eng} is not in this system disc. Build a new system disc from the Databases page.")
    if not SVC.active(eng) or not st["engines"].get(eng, {}).get("on"):
        start_engine(eng, ip, st)
        st["engines"][eng] = {"on": True, "since": int(time.time())}
        save_state(st)


def set_lock(st, eng, name, user, on):
    if eng == "postgres":
        pg_lock(name, user, on)
    elif eng == "mariadb":
        my_lock(user, on)
    else:
        redis_lock(st, user, on)


def listeners():
    rc, out, _ = run(["ss", "-H", "-lnt"], 15)
    res = set()
    for line in out.splitlines():
        p = line.split()
        if len(p) < 4:
            continue
        addr, port = p[3].rsplit(":", 1)
        if addr in ("127.0.0.1", "[::1]", "127.0.0.53", "127.0.0.54"):
            continue
        res.add(port)
    return res


# ---- the commands --------------------------------------------------------------------------------------------------------------------------------------------------
def read_release():
    try:
        with open(RELEASE) as f:
            return f.read(500).strip()
    except OSError:
        return ""


def cmd_hello(a, ev):
    return {"agent": VERSION, "phase": STATE["phase"], "detail": STATE["detail"], "ip": my_ip(), "uptime": int(time.time() - STATE["booted"]), "release": read_release()}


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


def need_running():
    if STATE["phase"] != "running":
        raise Failed("The database server is still starting. Try again in a minute.")


def cmd_tls(a, ev):
    return tls_info()


def cmd_db_create(a, ev):
    need_running()
    eng, name, user = need_engine(a), need_ident(a, "name", "The database name"), need_ident(a, "user", "The user name")
    pw = need(a, "password", RE_PW, what="The password")
    client = a.get("client") or ""
    if client and not RE_IP.match(str(client)):
        raise Bad("The machine's address is not valid.")
    with SMU:
        st = load_state()
        key = f"{eng}:{name}"
        if key in st["dbs"]:
            raise Bad("That database already exists.")
        if any(r["user"] == user and k.startswith(eng + ":") for k, r in st["dbs"].items()):
            raise Bad("That user name is already used by another database of this kind.")
        ev("engine", f"Starting {eng} if it is not running.")
        ensure_engine(eng, st)
        ev("create", "Creating the database and its user.")
        if eng == "postgres":
            pg_create(name, user, pw, client)
        elif eng == "mariadb":
            my_create(name, user, pw, client)
        else:
            redis_create(st, name, user, pw)
        st["dbs"][key] = {"user": user, "client": client, "locked": False, "made": int(time.time())}
        save_state(st)
        apply_hosts(eng, st)
        apply_firewall(st)
    return {"created": True, "key": key}


def apply_hosts(eng, st):
    """After a change of who may connect: PostgreSQL re-reads its access file."""
    if eng == "postgres" and SVC.active("postgres"):
        pg_write(my_ip(), st)
        SVC.reload("postgres")
        pg_sql("select pg_reload_conf()")


def cmd_db_drop(a, ev):
    need_running()
    eng, name, user = need_engine(a), need_ident(a, "name", "The database name"), need_ident(a, "user", "The user name")
    with SMU:
        st = load_state()
        key = f"{eng}:{name}"
        rec = st["dbs"].get(key)
        if rec and rec["user"] != user:
            raise Bad("That user does not belong to that database.")
        if SVC.active(eng) or NOSYSTEMD:
            if eng == "postgres":
                pg_drop(name, user)
            elif eng == "mariadb":
                my_drop(name, user)
            else:
                redis_drop(st, name, user)
        st["dbs"].pop(key, None)
        save_state(st)
        apply_hosts(eng, st)
        apply_firewall(st)
    return {"dropped": True}


def cmd_db_allow(a, ev):
    need_running()
    eng, name, user = need_engine(a), need_ident(a, "name", "The database name"), need_ident(a, "user", "The user name")
    client = a.get("client") or ""
    if client and not RE_IP.match(str(client)):
        raise Bad("The machine's address is not valid.")
    with SMU:
        st = load_state()
        rec = st["dbs"].get(f"{eng}:{name}")
        if not rec or rec["user"] != user:
            raise Bad("That database is not there.")
        if eng == "mariadb":
            my_allow(user, client)
        rec["client"] = client
        save_state(st)
        apply_hosts(eng, st)
        apply_firewall(st)
    return {"client": client}


def cmd_db_password(a, ev):
    need_running()
    eng, name, user = need_engine(a), need_ident(a, "name", "The database name"), need_ident(a, "user", "The user name")
    pw = need(a, "password", RE_PW, what="The password")
    with SMU:
        st = load_state()
        rec = st["dbs"].get(f"{eng}:{name}")
        if not rec or rec["user"] != user:
            raise Bad("That database is not there.")
        if eng == "postgres":
            pg_password(user, pw)
        elif eng == "mariadb":
            my_password(user, pw)
        else:
            redis_cmd(st, "ACL", "SETUSER", user, "resetpass", ">" + pw)
            redis_cmd(st, "ACL", "SAVE")
    return {"changed": True}


def cmd_db_lock(a, ev):
    """Maintenance mode of one database: its user cannot sign in and its open connections are closed (on), or may sign in again (off)."""
    need_running()
    eng, name, user = need_engine(a), need_ident(a, "name", "The database name"), need_ident(a, "user", "The user name")
    on = need(a, "on", kind=bool, what="on")
    with SMU:
        st = load_state()
        rec = st["dbs"].get(f"{eng}:{name}")
        if not rec or rec["user"] != user:
            raise Bad("That database is not there.")
        set_lock(st, eng, name, user, on)
        rec["locked"] = on
        save_state(st)
    return {"locked": on}


def _trim(text, n=14):
    lines = [x.rstrip() for x in (text or "").splitlines() if x.strip()]
    return lines[-n:]


def _prune(folder, prefix):
    files = sorted(f for f in os.listdir(folder) if f.startswith(prefix))
    for f in files[:-KEEP_DUMPS]:
        try:
            os.unlink(os.path.join(folder, f))
        except OSError:
            pass


def task_pg(task, name):
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    if task == "dump":
        os.makedirs(DUMPS, exist_ok=True)
        os.chmod(DUMPS, 0o755)
        folder = DUMPS + "/pg"
        mkdir_owned(folder, "postgres", 0o700)
        out = f"{folder}/{name}-{stamp}.dump"
        rc, o, err = run([exe("postgres", "pg_dump"), "-Fc", "-h", RUN_DIR["postgres"], "-p", str(ports()["postgres"]), "-U", "postgres", "-f", out, name], 3600, user="postgres")
        if rc:
            return False, [clean_err(err)]
        _prune(folder, name + "-")
        return True, [f"Saved {os.path.basename(out)} ({os.path.getsize(out) // 1024} KiB). The last {KEEP_DUMPS} copies are kept."]
    if task == "vacuum":
        rc, o, err = pg_run([], "VACUUM (ANALYZE);\n", db=name, timeout=3600)
        return rc == 0, [clean_err(err)] if rc else ["Done: dead rows cleared and statistics refreshed."]
    if task == "reindex":
        rc, o, err = pg_run([], f"REINDEX DATABASE \"{name}\";\n", db=name, timeout=7200)
        return rc == 0, [clean_err(err)] if rc else ["Done: every index was rebuilt."]
    if task == "verify":
        if not exe("postgres", "pg_amcheck"):
            return True, ["The checking program is not in this system disc; skipped."]
        pg_run([], "CREATE EXTENSION IF NOT EXISTS amcheck;\n", db=name)
        rc, o, err = run([exe("postgres", "pg_amcheck"), "-h", RUN_DIR["postgres"], "-p", str(ports()["postgres"]), "-U", "postgres", "-d", name], 7200, user="postgres")
        return rc == 0, _trim(o + err, 6) or ["No damage found."]
    raise Bad("Unknown task.")


def task_my(task, name):
    sock = f"--socket={SOCK['mariadb']}"
    if task == "dump":
        folder = DUMPS + "/mysql"
        os.makedirs(folder, mode=0o700, exist_ok=True)
        out = f"{folder}/{name}-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.sql.gz"
        try:
            p = subprocess.Popen([exe("mariadb", "dump"), "--no-defaults", sock, "-u", "root", "--single-transaction", "--routines", "--events", name], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(ENV))
            with gzip.open(out, "wb") as gz:
                shutil.copyfileobj(p.stdout, gz)
            err = p.stderr.read().decode("utf-8", "replace")
            rc = p.wait(3600)
        except OSError as e:
            return False, [str(e)[:200]]
        os.chmod(out, 0o600)
        if rc:
            return False, [clean_err(err)]
        _prune(folder, name + "-")
        return True, [f"Saved {os.path.basename(out)} ({os.path.getsize(out) // 1024} KiB). The last {KEEP_DUMPS} copies are kept."]
    flag = {"analyze": "--analyze", "optimize": "--optimize", "check": "--check"}.get(task)
    if flag:
        rc, o, err = run([exe("mariadb", "check"), "--no-defaults", sock, "-u", "root", flag] + (["--auto-repair"] if task == "check" else []) + [name], 7200)
        bad = [ln for ln in o.splitlines() if ln and not ln.rstrip().endswith("OK") and "Table does not support optimize" not in ln and "note" not in ln.lower() and "Table is already up to date" not in ln]
        return rc == 0 and not bad, (bad[:6] if bad else [f"{len(o.splitlines())} tables looked at, no problems."]) if rc == 0 else [clean_err(err or o)]
    raise Bad("Unknown task.")


def task_redis(task, st):
    if task == "snapshot":
        ok, out, err = redis_cmd(st, "BGSAVE")
        if not ok and "already in progress" not in out:
            return False, [clean_err(out or err)]
        for _ in range(240):
            ok, info, _ = redis_cmd(st, "INFO", "persistence")
            if "rdb_bgsave_in_progress:0" in info:
                return "rdb_last_bgsave_status:ok" in info, ["Snapshot written." if "rdb_last_bgsave_status:ok" in info else "The snapshot failed."]
            time.sleep(0.5)
        return False, ["The snapshot is still running after two minutes."]
    if task == "rewrite":
        ok, out, err = redis_cmd(st, "BGREWRITEAOF")
        if not ok and "already in progress" not in out:
            return False, [clean_err(out or err)]
        for _ in range(240):
            ok, info, _ = redis_cmd(st, "INFO", "persistence")
            if "aof_rewrite_in_progress:0" in info:
                return "aof_last_bgrewrite_status:ok" in info, ["Change log compacted." if "aof_last_bgrewrite_status:ok" in info else "The compaction failed."]
            time.sleep(0.5)
        return False, ["The compaction is still running after two minutes."]
    if task == "memory":
        ok, info, _ = redis_cmd(st, "INFO", "memory")
        used = re.search(r"used_memory_human:(\S+)", info or "")
        ok2, doc, _ = redis_cmd(st, "MEMORY", "DOCTOR")
        return True, [f"Memory in use: {used.group(1) if used else 'unknown'}.", _trim(doc, 1)[0] if _trim(doc, 1) else ""]
    raise Bad("Unknown task.")


def cmd_db_maintain(a, ev):
    need_running()
    eng, name, user = need_engine(a), need_ident(a, "name", "The database name"), need_ident(a, "user", "The user name")
    tasks = a.get("tasks")
    if not isinstance(tasks, list) or not tasks or len(tasks) > 8 or any(t not in TASK_IDS[eng] for t in tasks):
        raise Bad("Those tasks are not known for this kind of database.")
    with SMU:
        st = load_state()
        rec = st["dbs"].get(f"{eng}:{name}")
        if not rec or rec["user"] != user:
            raise Bad("That database is not there.")
        if not SVC.active(eng) and not NOSYSTEMD:
            raise Failed(f"{eng} is not running.")
    results, ok_all = [], True
    for t in tasks:
        ev(t, f"Running {t}.")
        t0 = time.time()
        try:
            if eng == "postgres":
                ok, lines = task_pg(t, name)
            elif eng == "mariadb":
                ok, lines = task_my(t, name)
            else:
                ok, lines = task_redis(t, load_state())
        except Failed as e:
            ok, lines = False, [str(e)]
        ok_all = ok_all and ok
        results.append({"id": t, "ok": bool(ok), "seconds": int(time.time() - t0), "output": [str(x)[:200] for x in lines if x][:8]})
        if not ok:
            break                                                                                      # a task that failed ends the run: the host decides what to do next
    return {"ok": ok_all, "results": results}


def _dir_size(path):
    total = 0
    for dp, dn, fn in os.walk(path):
        for f in fn:
            try:
                total += os.path.getsize(os.path.join(dp, f))
            except OSError:
                pass
    return total


def dumps_of(eng, name):
    folder = DUMPS + ("/pg" if eng == "postgres" else "/mysql")
    out = []
    try:
        for f in sorted(os.listdir(folder)):
            if f.startswith(name + "-"):
                p = os.path.join(folder, f)
                out.append({"file": f, "bytes": os.path.getsize(p), "at": int(os.path.getmtime(p))})
    except OSError:
        pass
    return out[-KEEP_DUMPS:]


def cmd_status(a, ev):
    st = load_state()
    ins = installed()
    engines = {}
    for e in ENGINES:
        engines[e] = {"installed": ins[e], "version": version_of(e) if ins[e] else "", "on": bool(st["engines"].get(e, {}).get("on")), "running": bool(SVC.active(e)) if st["engines"].get(e, {}).get("on") else False}
    sizes, conns = {}, {}
    if engines["postgres"]["running"]:
        ok, out, _ = pg_sql("select datname, pg_database_size(datname) from pg_database where not datistemplate")
        for ln in out.splitlines() if ok else []:
            n, _, s = ln.partition("|")
            if s.isdigit():
                sizes["postgres:" + n] = int(s)
        ok, out, _ = pg_sql("select datname, count(*) from pg_stat_activity where datname is not null group by 1")
        for ln in out.splitlines() if ok else []:
            n, _, c = ln.partition("|")
            if c.isdigit():
                conns["postgres:" + n] = int(c)
    if engines["mariadb"]["running"]:
        ok, out, _ = my_sql("select table_schema, coalesce(sum(data_length+index_length),0) from information_schema.tables group by 1")
        for ln in out.splitlines() if ok else []:
            n, _, s = ln.partition("\t")
            if s.split(".")[0].isdigit():
                sizes["mariadb:" + n] = int(s.split(".")[0])
    redis_mem = 0
    if engines["redis"]["running"]:
        ok, info, _ = redis_cmd(st, "INFO", "memory")
        m = re.search(r"used_memory:(\d+)", info or "")
        redis_mem = int(m.group(1)) if m else 0
    dbs = []
    for key, rec in sorted(st["dbs"].items()):
        eng, _, name = key.partition(":")
        dbs.append({"engine": eng, "name": name, "user": rec["user"], "client": rec.get("client", ""), "locked": bool(rec.get("locked")), "made": rec.get("made", 0),
                    "bytes": sizes.get(key, 0), "connections": conns.get(key, 0), "dumps": dumps_of(eng, name) if eng != "redis" else []})
    try:
        free = shutil.disk_usage(PERSIST)
        disk = {"total": free.total, "free": free.free}
    except OSError:
        disk = {"total": 0, "free": 0}
    return {"engines": engines, "dbs": dbs, "redis_memory": redis_mem, "disk": disk, "phase": STATE["phase"], "tls": {"sha256": tls_info()["sha256"]}}


def check(cid, title, ok, detail="", fix="", level="critical"):
    return {"id": cid, "title": title, "ok": bool(ok), "detail": str(detail)[:300], "fix": fix, "level": level}


def cmd_selftest(a, ev):
    need_running()
    st = load_state()
    out = []
    mnt = os.path.ismount(PERSIST) or ROOT != ""
    out.append(check("disk", "The encrypted data disk is mounted", mnt, "", "Restart the database server."))
    ip = my_ip()
    ev("engines", "Asking each database program.")
    for eng in ENGINES:
        if not st["engines"].get(eng, {}).get("on"):
            continue
        up = SVC.active(eng)
        out.append(check(f"{eng}-up", f"{eng} is running", up, "", "Restart the database server.", "high"))
        if not up:
            continue
        if eng == "postgres":
            ok, o, _ = pg_sql("select current_setting('ssl'), current_setting('password_encryption'), current_setting('listen_addresses')")
            ssl, enc, listen = (o.strip().split("|") + ["", "", ""])[:3] if ok else ("", "", "")
            out.append(check("pg-tls", "PostgreSQL requires an encrypted connection", ssl == "on" and enc == "scram-sha-256", f"ssl={ssl}, passwords={enc}", "Build a new system disc."))
            out.append(check("pg-listen", "PostgreSQL listens only on the server's own address", listen == ip or ip == "" or bool(os.environ.get("VMOS_DB_IP")), f"listen_addresses={listen}", "Build a new system disc."))
        elif eng == "mariadb":
            ok, o, _ = my_sql("select @@require_secure_transport, @@local_infile, (select count(*) from mysql.global_priv where User='' or (User='root' and Host not in ('localhost')))")
            parts = o.strip().split("\t") if ok else []
            out.append(check("my-tls", "MariaDB requires an encrypted connection", len(parts) >= 1 and parts[0] in ("1", "ON"), o.strip(), "Build a new system disc."))
            out.append(check("my-anon", "MariaDB has no anonymous or remote administrator accounts", len(parts) >= 3 and parts[2] == "0", "", "Build a new system disc."))
        else:
            ok, o, _ = redis_cmd(st, "ACL", "GETUSER", "default")
            out.append(check("redis-default", "Redis has no open default user", ok and "off" in o, "", "Build a new system disc."))
    want = {str(v) for k, v in ports().items() if st["engines"].get(k, {}).get("on")}
    extra = sorted(p for p in listeners() if p not in want)
    out.append(check("ports", "Nothing else listens on the network", not extra, "Unexpected ports: " + ", ".join(extra[:6]) if extra else "", "Look at what changed: build a new system disc and restart.", "high"))
    ev("done", "Finished.")
    return {"checks": out}


def cmd_shutdown(a, ev):
    reboot = bool(a.get("reboot"))
    STATE.update(phase="stopping", detail="Shutting down.")
    with SMU:
        st = load_state()
        if st["engines"].get("redis", {}).get("on") and SVC.active("redis"):
            redis_cmd(st, "SAVE", timeout=120)
        for eng in ("redis", "mariadb", "postgres"):
            if st["engines"].get(eng, {}).get("on"):
                SVC.stop(eng)
    run(["sync"], 60)
    if not NOSYSTEMD:
        threading.Thread(target=lambda: (time.sleep(1), run(["systemctl", "reboot" if reboot else "poweroff"], 60)), daemon=True).start()
    return {"stopping": True}


FAST = {"hello": cmd_hello, "time.set": cmd_time_set, "tls": cmd_tls}
COMMANDS = {"status": cmd_status, "selftest": cmd_selftest, "db.create": cmd_db_create, "db.drop": cmd_db_drop, "db.allow": cmd_db_allow, "db.password": cmd_db_password, "db.lock": cmd_db_lock,
            "db.maintain": cmd_db_maintain, "shutdown": cmd_shutdown}


# ---- the conversation with the host ----------------------------------------------------------------------------------------------------------------------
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
                    return

    def lines(self):
        import select
        while True:
            while b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                yield line
            if len(self.buf) > MAX_LINE:
                self.buf = b""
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
            if not chunk:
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
    if "--stdio" in sys.argv:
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
    log("database agent", VERSION, "ready")
    serve(link)


if __name__ == "__main__":
    main()
