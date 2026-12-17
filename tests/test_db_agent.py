"""The database server's guest program (tools/database/overlay/usr/local/lib/vmos-db/agent.py), run against the REAL PostgreSQL, MariaDB and Redis programs in a scratch folder.

Skipped when the programs are not installed or the tests do not run as root (the agent starts each program as its own user). Needs no network and no virtual machine."""
import json
import os
import queue
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest

AGENT = Path(__file__).resolve().parent.parent / "tools/database/overlay/usr/local/lib/vmos-db/agent.py"
PG = next(iter(sorted(Path("/usr/lib/postgresql").glob("*/bin/postgres"))), None)
NEED = [shutil.which(x) for x in ("mariadbd", "redis-server", "redis-cli", "psql", "mariadb", "openssl")]
pytestmark = pytest.mark.skipif(os.geteuid() != 0 or PG is None or not all(NEED), reason="needs root and PostgreSQL, MariaDB, Redis and OpenSSL installed")

PW = "Abcdefghijklmnop1234"
PORTS = {"postgres": 15432, "mariadb": 13306, "redis": 16379}


class Agent:
    def __init__(self, root):
        self.root = root
        for d in ("", "/persist", "/etc", "/run", "/proc"):
            os.makedirs(root + d, exist_ok=True)
        for d in ("", "/persist", "/etc", "/run"):
            os.chmod(root + d, 0o755)
        env = dict(os.environ, VMOS_DB_ROOT=root, VMOS_DB_NOSYSTEMD="1", VMOS_DB_IP="127.0.0.1", VMOS_DB_PORTS=",".join(f"{k}={v}" for k, v in PORTS.items()))
        self.p = subprocess.Popen(["python3", "-I", str(AGENT), "--stdio"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
        self.q, self.n = {}, 0
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            j = json.loads(line)
            self.q.setdefault(j["id"], queue.Queue()).put(j)

    def call(self, cmd, args=None, timeout=600):
        self.n += 1
        i = self.n
        self.q[i] = queue.Queue()
        self.p.stdin.write((json.dumps({"id": i, "cmd": cmd, "args": args or {}}) + "\n").encode())
        self.p.stdin.flush()
        while True:
            j = self.q[i].get(timeout=timeout)
            if "event" not in j:
                return j

    def ok(self, cmd, args=None):
        j = self.call(cmd, args)
        assert j["ok"], j
        return j["result"]

    def stop(self):
        try:
            self.call("shutdown", timeout=180)
        except Exception:  # noqa: BLE001
            pass
        time.sleep(1)
        self.p.terminate()


@pytest.fixture(scope="module")
def ag():
    root = "/var/tmp/vdb-pytest"
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs("/var/tmp", exist_ok=True)
    a = Agent(root)
    for _ in range(60):
        if a.ok("hello")["phase"] == "running":
            break
        time.sleep(0.5)
    yield a
    a.stop()
    shutil.rmtree(root, ignore_errors=True)


def sh(argv, env=None, inp=None):
    r = subprocess.run(argv, capture_output=True, text=True, timeout=60, env=dict(os.environ, **(env or {})), input=inp)
    return r.returncode, r.stdout + r.stderr


def psql(sslmode, user=None, pw=PW, db="wpdb", sql="select 1"):
    return sh(["psql", "-At", f"host=127.0.0.1 port={PORTS['postgres']} dbname={db} user={user or 'wpuser'} sslmode={sslmode} connect_timeout=5", "-c", sql], {"PGPASSWORD": pw})


def mysql(extra, user="wpuser", pw=PW, sql="select 1"):
    return sh(["mariadb", "-h", "127.0.0.1", "-P", str(PORTS["mariadb"]), "-u", user, f"-p{pw}", "--connect-timeout=5", *extra, "wpdb", "-e", sql])


def rcli(user="cacheuser", pw=PW, *cmd):
    return sh(["redis-cli", "--tls", "--insecure", "-h", "127.0.0.1", "-p", str(PORTS["redis"]), "--user", user, "--pass", pw, "--no-auth-warning", *cmd])


def test_create_and_connect_over_tls_only(ag):
    for eng, name, user in (("postgres", "wpdb", "wpuser"), ("mariadb", "wpdb", "wpuser"), ("redis", "cache", "cacheuser")):
        assert ag.ok("db.create", {"engine": eng, "name": name, "user": user, "password": PW, "client": "127.0.0.1"})["created"]
    rc, out = psql("require", sql="create table t(a int); insert into t values (7); select a from t")
    assert rc == 0 and out.strip().endswith("7"), out
    rc, out = psql("disable")
    assert rc != 0                                                          # an unencrypted connection is refused
    rc, out = psql("require", pw="wrong-password-123456")
    assert rc != 0
    rc, out = mysql(["--ssl"])
    assert rc == 0 and "1" in out, out
    rc, out = mysql(["--skip-ssl"])
    assert rc != 0                                                          # MariaDB insists on TLS too
    rc, out = rcli("cacheuser", PW, "SET", "cache:x", "1")
    assert rc == 0 and "OK" in out, out
    rc, out = rcli("cacheuser", PW, "SET", "other:x", "1")
    assert "NOPERM" in out, out                                             # a Redis user reaches only its own prefix
    rc, out = rcli("cacheuser", PW, "FLUSHALL")
    assert "NOPERM" in out, out
    rc, out = rcli("default", "", "PING")
    assert "OK" not in out and "PONG" not in out


def test_only_the_assigned_machine_may_connect(ag):
    ag.ok("db.allow", {"engine": "postgres", "name": "wpdb", "user": "wpuser", "client": "10.9.9.9"})
    rc, out = psql("require")
    assert rc != 0, out                                                     # 127.0.0.1 is no longer the assigned machine
    ag.ok("db.allow", {"engine": "postgres", "name": "wpdb", "user": "wpuser", "client": "127.0.0.1"})
    assert psql("require")[0] == 0
    ag.ok("db.allow", {"engine": "mariadb", "name": "wpdb", "user": "wpuser", "client": ""})        # detached: nobody
    assert mysql(["--ssl"])[0] != 0
    ag.ok("db.allow", {"engine": "mariadb", "name": "wpdb", "user": "wpuser", "client": "127.0.0.1"})
    assert mysql(["--ssl"])[0] == 0


def test_maintenance_mode_closes_the_database_and_opens_it_again(ag):
    for eng, name, user in (("postgres", "wpdb", "wpuser"), ("mariadb", "wpdb", "wpuser"), ("redis", "cache", "cacheuser")):
        ag.ok("db.lock", {"engine": eng, "name": name, "user": user, "on": True})
    assert psql("require")[0] != 0
    assert mysql(["--ssl"])[0] != 0
    assert "WRONGPASS" in rcli("cacheuser", PW, "PING")[1] or "NOAUTH" in rcli("cacheuser", PW, "PING")[1] or "invalid" in rcli("cacheuser", PW, "PING")[1].lower()
    for eng, name, user in (("postgres", "wpdb", "wpuser"), ("mariadb", "wpdb", "wpuser"), ("redis", "cache", "cacheuser")):
        ag.ok("db.lock", {"engine": eng, "name": name, "user": user, "on": False})
    assert psql("require")[0] == 0
    assert mysql(["--ssl"])[0] == 0
    assert "PONG" in rcli("cacheuser", PW, "PING")[1]


def test_password_change(ag):
    new = "Zyxwvutsrqponm9876543"
    ag.ok("db.password", {"engine": "postgres", "name": "wpdb", "user": "wpuser", "password": new})
    assert psql("require")[0] != 0
    assert psql("require", pw=new)[0] == 0
    ag.ok("db.password", {"engine": "postgres", "name": "wpdb", "user": "wpuser", "password": PW})


def test_maintenance_tasks_run_and_keep_the_last_three_copies(ag):
    res = ag.ok("db.maintain", {"engine": "postgres", "name": "wpdb", "user": "wpuser", "tasks": ["dump", "vacuum", "reindex", "verify"]})
    assert res["ok"], res
    assert [r["id"] for r in res["results"]] == ["dump", "vacuum", "reindex", "verify"]
    for _ in range(4):
        time.sleep(1.1)
        ag.ok("db.maintain", {"engine": "postgres", "name": "wpdb", "user": "wpuser", "tasks": ["dump"]})
    st = ag.ok("status")
    pg = next(d for d in st["dbs"] if d["engine"] == "postgres")
    assert len(pg["dumps"]) == 3 and pg["bytes"] > 0
    res = ag.ok("db.maintain", {"engine": "mariadb", "name": "wpdb", "user": "wpuser", "tasks": ["dump", "analyze", "optimize", "check"]})
    assert res["ok"], res
    res = ag.ok("db.maintain", {"engine": "redis", "name": "cache", "user": "cacheuser", "tasks": ["snapshot", "rewrite", "memory"]})
    assert res["ok"], res


def test_requests_are_checked(ag):
    bad = [("db.create", {"engine": "oracle", "name": "abc", "user": "abc", "password": PW}), ("db.create", {"engine": "postgres", "name": "Robert'; drop", "user": "abc", "password": PW}),
           ("db.create", {"engine": "postgres", "name": "abc", "user": "postgres", "password": PW}), ("db.create", {"engine": "postgres", "name": "abc", "user": "abc", "password": "short"}),
           ("db.create", {"engine": "postgres", "name": "abc", "user": "abc", "password": PW, "client": "1.2.3.4; reboot"}), ("db.maintain", {"engine": "postgres", "name": "wpdb", "user": "wpuser", "tasks": ["drop"]}),
           ("db.maintain", {"engine": "postgres", "name": "nothere", "user": "wpuser", "tasks": ["dump"]}), ("nope", {})]
    for cmd, args in bad:
        j = ag.call(cmd, args)
        assert j["ok"] is False and j["code"] in ("bad", "failed"), (cmd, j)
    assert ag.call("db.create", {"engine": "postgres", "name": "wpdb", "user": "other", "password": PW})["ok"] is False        # the name is taken


def test_selftest_and_certificate(ag):
    res = ag.ok("selftest")
    by = {c["id"]: c for c in res["checks"]}
    for cid in ("pg-tls", "my-tls", "my-anon", "redis-default", "postgres-up", "mariadb-up", "redis-up"):
        assert by[cid]["ok"], by[cid]
    tls = ag.ok("tls")
    assert tls["pem"].startswith("-----BEGIN CERTIFICATE-----") and tls["sha256"].count(":") == 31


def test_drop_removes_everything(ag):
    for eng, name, user in (("postgres", "wpdb", "wpuser"), ("mariadb", "wpdb", "wpuser"), ("redis", "cache", "cacheuser")):
        ag.ok("db.drop", {"engine": eng, "name": name, "user": user})
    assert psql("require")[0] != 0 and mysql(["--ssl"])[0] != 0
    assert ag.ok("status")["dbs"] == []
