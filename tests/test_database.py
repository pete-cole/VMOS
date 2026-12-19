"""The database manager (vmos/database.py): the network it makes in the firewall (one rule for each machine and kind of database), the set-up job from nothing to ready, making, giving, taking
back and deleting databases (no password is ever stored), maintenance (quick and full, with the database closed and opened again whatever happens), schedules, the alerts and the
update that is undone when it does not pass its tests. A real vault, index and firewall policy; the database server's machine is played by fakes (a process, the channel to its agent),
so this needs no QEMU. The guest agent itself is tested against real PostgreSQL, MariaDB and Redis in test_db_agent.py."""
import dataclasses
import hashlib
import json
import time
from pathlib import Path

import pytest

from conftest import ADM, VOL
from test_portal import FakeRuntime
from vmos import database as DB
from vmos import dbmodel as DM
from vmos.core import VMOS
from vmos.dbmodel import DB_VID, DbError
from vmos.dirchan import ChanError

IMG1, IMG2 = "vmos-db-20261217-000000.iso", "vmos-db-20261218-000000.iso"


# ---- fakes ---------------------------------------------------------------------------------------------------------------------------
class Proc:
    pid = 4343

    def __init__(self):
        self.rc = None

    def poll(self):
        return self.rc

    @property
    def returncode(self):
        return self.rc

    def terminate(self):
        self.rc = -15

    def kill(self):
        self.rc = -9

    def wait(self, timeout=None):
        return self.rc


class Guest:
    """What the database server's agent says. `fail` maps a command to a message: that command then fails the way a real refusal would."""

    def __init__(self):
        self.proc = None
        self.dbs = {}
        self.fail = {}
        self.calls = []
        self.locked = set()
        self.tasks_ok = True
        self.on_maintain = None
        self.selftest = [{"id": "pg-tls", "title": "PostgreSQL requires an encrypted connection", "level": "critical", "ok": True}, {"id": "ports", "title": "Nothing else listens", "level": "critical", "ok": True}]

    def names(self, cmd):
        return [c for c, _ in self.calls if c == cmd]

    def handle(self, cmd, args, on_event):
        self.calls.append((cmd, args))
        f = self.fail.get(cmd)
        if f:
            if isinstance(f, list):
                msg = f.pop(0) if f else ""
                if msg:
                    raise ChanError(msg, "failed")
            else:
                raise ChanError(f, "failed")
        if cmd == "hello":
            return {"agent": 1, "phase": "running", "detail": "", "ip": "10.247.1.2", "uptime": 5}
        if cmd == "tls":
            return {"pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "sha256": "AA:BB"}
        if cmd == "status":
            return {"engines": {"postgres": {"installed": True, "version": "16.4", "on": True, "running": True}, "mariadb": {"installed": True, "version": "10.11", "on": False, "running": False},
                                "redis": {"installed": True, "version": "7.0", "on": False, "running": False}},
                    "dbs": [{"engine": k[0], "name": k[1], "user": v["user"], "client": v["client"], "locked": (k in self.locked), "bytes": 8192, "connections": 1, "dumps": v.get("dumps", [])} for k, v in self.dbs.items()],
                    "disk": {"total": 1 << 30, "free": 1 << 29}, "phase": "running", "tls": {"sha256": "AA:BB"}}
        if cmd == "selftest":
            return {"checks": self.selftest}
        if cmd == "db.create":
            k = (args["engine"], args["name"])
            assert k not in self.dbs
            self.dbs[k] = {"user": args["user"], "client": args.get("client", ""), "pw": args["password"]}
            return {"created": True}
        if cmd == "db.drop":
            self.dbs.pop((args["engine"], args["name"]), None)
            return {"dropped": True}
        if cmd == "db.allow":
            self.dbs[(args["engine"], args["name"])]["client"] = args.get("client", "")
            return {"client": args.get("client", "")}
        if cmd == "db.password":
            self.dbs[(args["engine"], args["name"])]["pw"] = args["password"]
            return {"changed": True}
        if cmd == "db.lock":
            k = (args["engine"], args["name"])
            (self.locked.add if args["on"] else self.locked.discard)(k)
            return {"locked": args["on"]}
        if cmd == "db.maintain":
            if self.on_maintain:
                self.on_maintain(args)
            if on_event:
                on_event(args["tasks"][0], "Running " + args["tasks"][0])
            res = [{"id": t, "ok": self.tasks_ok or t != args["tasks"][-1], "seconds": 1, "output": ["done"]} for t in args["tasks"]]
            return {"ok": all(r["ok"] for r in res), "results": res}
        if cmd == "shutdown":
            if self.proc:
                self.proc.rc = 0
            return {}
        if cmd == "time.set":
            return {"stepped": False}
        return {}


class Chan:
    def __init__(self, guest):
        self.g, self.alive = guest, True

    def connect(self, timeout=0):
        return True

    def request(self, cmd, args=None, timeout=0, on_event=None):
        return self.g.handle(cmd, args or {}, on_event)

    def close(self):
        self.alive = False


class FakeMon:
    def __init__(self):
        self.updates = {"checked": 0, "outdated": [], "urgent": [], "count": 0, "error": ""}
        self.exposures = {"checked": 0, "items": [], "error": ""}

    def check_updates(self, man):
        return self.updates

    def check_exposure(self, man):
        return self.exposures


class Rig:
    """A Database wired to fakes, on a real VMOS."""

    def __init__(self, core, tmp):
        self.core, self.tmp = core, Path(tmp)
        self.g = Guest()
        self.spawned = []
        core.cfg = dataclasses.replace(core.cfg, db_dir=self.tmp / "dbstate", devops_dir=self.tmp / "ops", qemu_bin="sh", db_runner="local", db_run_env=str(self.tmp / "run"))
        (self.tmp / "run").mkdir(exist_ok=True)
        (core.cfg.db_dir / "images").mkdir(parents=True)
        core.fw.attach = lambda vid: ({"ifname": "", "mac": "52:54:00:aa:bb:02"}, "")
        self.mon = FakeMon()
        self.d = DB.Database(core, spawn=self.spawn, channel=lambda path, label="": Chan(self.g), qmp=lambda *a, **k: None, sleep=lambda s: time.sleep(0.001), monitor=self.mon)
        core.database = self.d
        self.add_image(IMG1)

    def spawn(self, cmd, **kw):
        p = Proc()
        self.g.proc = p
        self.spawned.append((cmd, p))
        return p

    def add_image(self, name, manifest=None):
        d = self.core.cfg.db_dir / "images"
        data = name.encode() * 50
        (d / name).write_bytes(data)
        (d / (name + ".sha256")).write_text(hashlib.sha256(data).hexdigest() + f"  {name}\n")
        (d / (name + ".json")).write_text(json.dumps(manifest or {"built": "2026-12-17T00:00:00Z", "suite": "resolute", "engines": {"postgres": "16.4", "mariadb": "10.11", "redis": "7.0"}, "packages": [], "cves": {}}))

    def wait_job(self):
        for _ in range(3000):
            if self.d.job["state"] != "running":
                return self.d.job
            time.sleep(0.01)
        raise AssertionError("the job did not finish")

    def wait_maint(self):
        for _ in range(3000):
            if not self.d.maintenance_busy():
                return self.d.mjob
            time.sleep(0.01)
        raise AssertionError("maintenance did not finish")


@pytest.fixture
def core(cfg):
    c = VMOS(cfg, runtime=FakeRuntime(cfg))
    c.init(VOL, ADM)
    yield c
    try:
        c.lock()
    except Exception:
        pass


@pytest.fixture
def rig(core, tmp_path):
    r = Rig(core, tmp_path)
    yield r
    try:
        r.d.stop()
    except Exception:
        pass


def up(rig):
    """The database server as it is after a successful set-up: network, job, running."""
    rig.d.preflight = lambda: {"ok": True, "checks": []}
    rig.d.create_server({}, ADM)
    job = rig.wait_job()
    assert job["state"] == "done", job["error"]
    return rig.d


def fake_store(d):
    """The restore points of the data disk are the runner's own business (tested with the directory's runner); here they are only recorded."""
    orig = d.run

    def run(cmd, args=None, timeout=None):
        if cmd == "store.snapshot":
            return {"id": "snap1"}
        if cmd == "store.snaps":
            return {"snaps": []}
        if cmd == "store.restore":
            return {}
        return orig(cmd, args, timeout)
    d.run = run
    d._wait_op = lambda job, limit=0: None


def machine(core, name="Shop"):
    return core.create_vm(name, 0.02, 512, 1)["id"]


# ---- the network ------------------------------------------------------------------------------------------------------------------------
def test_the_zone_is_made_alone_with_no_way_to_the_internet_and_the_server_is_a_machine_of_the_firewall(rig):
    rig.d.update_conf(enabled=True)
    ip = rig.d.sync_rules(ADM, "database.on")
    pol = rig.core.fw.policy()
    z = next(z for z in pol["zones"] if z["id"] == "databases")
    assert z["subnet"].endswith("/28") and ip.startswith("10.247.") and not any(r["src_zone"] == "databases" and r["dst_zone"] == "wan" for r in pol["rules"])
    assert not [r for r in pol["rules"] if r["id"].startswith("sys-db-")]                           # nobody has a database yet: nothing may reach the server
    m = [m for m in rig.core.fw.machines() if m["vid"] == DB_VID]
    assert len(m) == 1 and m[0]["name"] == "Database server" and m[0]["ip"] == ip and m[0]["zone"] == "databases" and m[0]["fixed"]


def test_a_wrong_admin_password_changes_nothing(rig):
    before = rig.core.fw.policy()
    with pytest.raises(Exception):
        rig.d.sync_rules("not-the-admin-password")
    assert rig.core.fw.policy() == before and rig.core.index.kv_get(f"net:{DB_VID}") is None


def test_removing_the_network_leaves_the_firewall_as_it_was(rig):
    before = rig.core.fw.policy()
    rig.d.update_conf(enabled=True)
    rig.d.sync_rules(ADM)
    rig.d.remove_network(ADM)
    after = rig.core.fw.policy()
    assert after["zones"] == before["zones"] and after["rules"] == before["rules"]


# ---- setting the server up -------------------------------------------------------------------------------------------------------------
def test_the_form_is_checked_in_words(rig):
    ok = rig.d.clean_form({})
    assert ok["mem"] == rig.core.cfg.db_mem and ok["window"] == "03:30" and ok["auto_update"] is True
    for bad, word in (({"mem": 100}, "Memory"), ({"window": "25:99"}, "clock time"), ({"mem": "lots"}, "numbers")):
        with pytest.raises(DbError) as e:
            rig.d.clean_form(bad)
        assert word in str(e.value)


def test_create_needs_the_admin_password_and_a_ready_machine(rig):
    with pytest.raises(DbError) as e:                                                               # this server has networking off (VMOS_NET=none)
        rig.d.create_server({}, ADM)
    assert "Networking is switched off" in str(e.value) and rig.d.conf()["enabled"] is False
    rig.d.preflight = lambda: {"ok": True, "checks": []}
    with pytest.raises(Exception):
        rig.d.create_server({}, "wrong-admin-password")
    assert rig.d.conf()["enabled"] is False and "databases" not in [z["id"] for z in rig.core.fw.policy()["zones"]]


def test_set_up_runs_the_job_to_ready_and_the_page_has_what_it_needs(rig):
    d = up(rig)
    assert d.conf()["ready"] and d.conf()["ip"] == "10.247.1.2" and d.conf()["image"] == IMG1
    assert [x["id"] for x in d.job["steps"]] == ["network", "image", "disk", "start", "test", "ready"] and all(x["state"] == "done" for x in d.job["steps"])
    st = d.status()
    assert st["phase"] == "ready" and st["vm"]["up"] and [e["id"] for e in st["engines"]] == ["postgres", "mariadb", "redis"] and st["databases"] == []
    assert st["image"]["engines"]["postgres"] == "16.4" and st["maintenance"] is None
    assert "databases" in [z["id"] for z in rig.core.fw.policy()["zones"]]


def test_a_failed_security_test_stops_the_set_up_and_keeps_the_data(rig):
    rig.d.preflight = lambda: {"ok": True, "checks": []}
    rig.g.selftest[0]["ok"] = False
    rig.d.create_server({}, ADM)
    job = rig.wait_job()
    assert job["state"] == "failed" and "security test failed" in job["error"] and not rig.d.conf()["ready"]
    assert rig.d.status()["phase"] == "error"
    rig.g.selftest[0]["ok"] = True
    rig.d.retry(ADM)
    assert rig.wait_job()["state"] == "done" and rig.d.conf()["ready"]


# ---- Reset: the page goes back to its default, whatever state it got stuck in, and no database is touched ---------------------------------------------------
def stuck_set_up(rig):
    rig.d.preflight = lambda: {"ok": True, "checks": []}
    rig.g.selftest[0]["ok"] = False
    rig.d.create_server({}, ADM)
    assert rig.wait_job()["state"] == "failed" and rig.d.status()["phase"] == "error"
    return rig.d


def test_resetting_a_set_up_that_stopped_takes_the_half_made_server_away_and_the_page_is_the_first_one_again(rig):
    d = stuck_set_up(rig)
    assert d.vm_dir.exists() and "databases" in [z["id"] for z in rig.core.fw.policy()["zones"]]
    with pytest.raises(Exception):
        d.reset_page("not the admin password")
    assert d.status()["phase"] == "error" and d.conf()["enabled"]                                   # a wrong password changes nothing
    st = d.reset_page(ADM)
    assert st["phase"] == "off" and st["reset"] == {"databases": 0, "taken_away": True} and "job" not in st
    assert not d.conf()["enabled"] and d.job is None and d.records() == {} and not d.vm_dir.exists()
    assert "databases" not in [z["id"] for z in rig.core.fw.policy()["zones"]] and "preflight" in st      # no network left behind; the first page asks its questions again
    assert d.fresh is True
    rig.g.selftest[0]["ok"] = True
    d.preflight = lambda: {"ok": True, "checks": []}
    d.create_server({}, ADM)                                                                         # and a new set-up works from the beginning
    assert rig.wait_job()["state"] == "done" and d.conf()["ready"]
    assert [e for e in rig.core.audit.read(80) if e["event"] == "database.reset"][-1]["taken_away"] is True


def test_the_next_build_after_a_reset_starts_from_a_clean_base_system_once(rig, monkeypatch):
    d = stuck_set_up(rig)
    d.reset_page(ADM)
    for f in (rig.core.cfg.db_dir / "images").iterdir():
        f.unlink()
    asked = []
    monkeypatch.setattr(d, "start_build", lambda fresh=False: asked.append(fresh) or True)
    monkeypatch.setattr(d, "_wait_build", lambda job, t0: rig.add_image(IMG1))
    d._s_image({"detail": "", "tail": ""})
    assert asked == [True] and d.fresh is False
    for f in (rig.core.cfg.db_dir / "images").iterdir():
        f.unlink()
    d._s_image({"detail": "", "tail": ""})
    assert asked == [True, False]                                                                    # only the first build after a reset


def test_the_request_to_the_helper_says_fresh_only_when_asked(rig):
    asked = []
    rig.d._dev = type("D", (), {"_request": lambda self, action, **kw: asked.append((action, kw)) or "id"})()
    assert rig.d.start_build() is True and rig.d.start_build(fresh=True) is True
    assert asked == [("db-build", {}), ("db-build", {"fresh": True})]


def test_resetting_a_working_server_keeps_every_database_and_forgets_only_the_trouble(rig):
    d = up(rig)
    vid = machine(rig.core)
    r1 = d.create_db({"engine": "postgres", "name": "crm", "mode": "vm", "vid": vid}, ADM)
    d.create_db({"engine": "mariadb", "name": "shop"}, ADM)
    before_recs, before_conf = json.dumps(d.records(), sort_keys=True), json.dumps(d.conf(), sort_keys=True)
    d.job = {"id": "x", "kind": "update", "state": "failed", "error": "The update did not pass its tests", "step": "test", "detail": "", "tail": "", "started": 1, "finished": 2, "steps": []}
    d._set_alerts("job", [DM.alert("job-failed", "high", "An update did not finish", "details", "fix")])
    d._set_alerts("update", [DM.alert("update-failed", "critical", "An update failed", "details", "fix")])
    d.update = {"state": "failed", "message": "bad", "at": 5, "snapshot": "s"}
    rig.mon.updates["error"] = "could not reach the archive"
    assert d.status()["level"] != "ok" and d.status()["job"]["state"] == "failed"
    st = d.reset_page(ADM)
    assert st["reset"] == {"databases": 2, "taken_away": False}
    assert json.dumps(d.records(), sort_keys=True) == before_recs and json.dumps(d.conf(), sort_keys=True) == before_conf       # not one database, password or setting changed
    assert d.vm_dir.exists() and d.conf()["enabled"] and d.conf()["ready"] and d.fresh is False
    assert "job" not in st and d.job is None and d.all_alerts() == [] and d.update["state"] == "" and rig.mon.updates["error"] == ""
    assert st["phase"] in ("ready", "starting") and len(st["databases"]) == 2 and any(x["id"] == r1["db"]["id"] for x in st["databases"])
    assert any(r["id"] == f"sys-db-{vid}-postgres" for r in rig.core.fw.policy()["rules"])           # the firewall still lets the machine reach its database


def test_a_reset_that_finds_databases_in_an_unfinished_set_up_keeps_them(rig):
    d = up(rig)
    d.create_db({"engine": "postgres", "name": "crm"}, ADM)
    d.update_conf(ready=False)                                                                       # (a state that should not happen, but must never cost a database)
    st = d.reset_page(ADM)
    assert st["reset"] == {"databases": 1, "taken_away": False} and len(d.records()) == 1 and d.conf()["enabled"] and d.vm_dir.exists()


def test_reset_on_a_page_with_nothing_wrong_is_harmless(rig):
    assert rig.d.reset_page(ADM)["phase"] == "off"
    d = up(rig)
    assert d.reset_page(ADM)["phase"] in ("ready", "starting") and d.conf()["ready"]


def test_reset_waits_while_something_is_really_going_on(rig, monkeypatch):
    d = up(rig)
    d.job = {"id": "x", "kind": "update", "state": "running", "error": "", "step": "", "detail": "", "tail": "", "started": 1, "finished": 0, "steps": []}
    with pytest.raises(DbError, match="being set up or changed"):
        d.reset_page(ADM)
    d.job = None
    d.mjob = {"state": "running"}
    with pytest.raises(DbError, match="looked after"):
        d.reset_page(ADM)
    d.mjob = None
    monkeypatch.setattr(d, "build_status", lambda: {"state": "running"})
    with pytest.raises(DbError, match="being built"):
        d.reset_page(ADM)
    assert d.conf()["enabled"] and d.conf()["ready"]


def test_reset_will_not_touch_a_server_whose_records_cannot_be_opened(rig):
    d = up(rig)
    d.sealed_error = "the key does not fit"
    d.doc = None
    d.key = None
    assert d.sealed
    with pytest.raises(DbError, match="Nothing was changed"):
        d.reset_page(ADM)


# ---- the wizard's plan --------------------------------------------------------------------------------------------------------------------
def test_the_plan_explains_in_words_and_refuses_what_cannot_work(rig):
    d = up(rig)
    p = d.plan({"engine": "postgres", "app": "nextcloud"})
    assert p["name"] == "nextcloud" and p["mode"] == "later" and any("Nobody can connect" in s for s in p["steps"])
    for form, word in (({"engine": "mssql"}, "kinds of database that Yado One can run"), ({"engine": "redis", "app": "gitlab"}, "cannot use Redis"), ({"engine": "postgres", "app": "nope"}, "not on the list"),
                       ({"engine": "postgres", "name": "Bad Name"}, "must start with a letter"), ({"engine": "postgres", "name": "postgres"}, "reserved"), ({"engine": "postgres", "mode": "vm", "vid": "x" * 10}, "not there")):
        with pytest.raises(DbError) as e:
            d.plan(form)
        assert word in str(e.value)
    assert d.plan({"engine": "redis", "app": "wordpress"})["engine_name"].startswith("Redis")                          # an app's cache is allowed


# ---- making, giving, taking back, deleting ------------------------------------------------------------------------------------------------------
def test_a_database_made_in_advance_is_closed_and_its_password_is_never_stored(rig):
    d = up(rig)
    r = d.create_db({"engine": "postgres", "name": "reports", "label": "Reports"}, ADM)
    pw = r["password"]
    assert len(pw) == 28 and pw.isalnum() and r["db"]["vid"] == "" and r["db"]["label"] == "Reports"
    assert rig.g.dbs[("postgres", "reports")]["client"] == "" and pw in json.dumps(r["instructions"])                  # the answer carries it, once
    assert pw not in json.dumps(d.records()) and pw not in json.dumps(d.status()) and pw not in json.dumps(d.instructions(r["db"]["id"]))
    assert not [x for x in rig.core.fw.policy()["rules"] if x["id"].startswith("sys-db-")]                           # no machine, no rule
    assert d.status()["databases"][0]["engine_name"] == "PostgreSQL"


def test_a_database_for_a_machine_and_app_gets_its_address_a_rule_and_instructions(rig):
    d = up(rig)
    vid = machine(rig.core, "Shop")
    ip = rig.core.fw._assignments().get(vid, {}).get("ip") or rig.core.fw.ensure(vid)["ip"]
    r = d.create_db({"engine": "mariadb", "app": "wordpress", "mode": "vm", "vid": vid}, ADM)
    assert rig.g.dbs[("mariadb", "wordpress")]["client"] == ip and r["db"]["vm_name"] == "Shop" and r["db"]["app_name"] == "WordPress"
    rule = next(x for x in rig.core.fw.policy()["rules"] if x["id"] == f"sys-db-{vid}-mysql")
    assert (rule["src"], rule["dst"], rule["dst_zone"], rule["service"], rule["action"]) == (f"machine:{vid}", f"machine:{DB_VID}", "databases", "mysql", "allow")
    text = json.dumps(r["instructions"])
    assert "wp-config.php" in text and r["password"] in text and "10.247.1.2" in text and r["instructions"]["maintenance_mode"]["on"] == "wp maintenance-mode activate"
    pol_rules = [x for x in rig.core.fw.policy()["rules"] if x["id"].startswith("sys-db-")]
    assert len(pol_rules) == 1
    again = d.create_db({"engine": "mariadb", "name": "wordpress_2", "mode": "vm", "vid": vid}, ADM)                      # one rule for each machine and kind, however many databases
    assert len([x for x in rig.core.fw.policy()["rules"] if x["id"].startswith("sys-db-")]) == 1 and again["db"]["name"] == "wordpress_2"


def test_a_failed_firewall_change_leaves_no_database_behind(rig):
    d = up(rig)
    vid = machine(rig.core)
    orig = rig.core.fw.change

    def boom(*a, **k):
        raise RuntimeError("the firewall refused")
    rig.core.fw.change = boom
    with pytest.raises(RuntimeError):
        d.create_db({"engine": "postgres", "name": "shop", "mode": "vm", "vid": vid}, ADM)
    rig.core.fw.change = orig
    assert d.records() == {} and ("postgres", "shop") not in rig.g.dbs


def test_attach_moves_a_database_between_machines_and_detach_closes_it(rig):
    d = up(rig)
    a, b = machine(rig.core, "A"), machine(rig.core, "B")
    rec = d.create_db({"engine": "postgres", "name": "crm"}, ADM)["db"]
    ia, ib = (rig.core.fw._assignments().get(v) or rig.core.fw.ensure(v) for v in (a, b))
    d.attach(rec["id"], a, "", ADM)
    assert rig.g.dbs[("postgres", "crm")]["client"] == ia["ip"] and any(x["id"] == f"sys-db-{a}-postgres" for x in rig.core.fw.policy()["rules"])
    d.attach(rec["id"], b, "odoo", ADM)
    ids = [x["id"] for x in rig.core.fw.policy()["rules"] if x["id"].startswith("sys-db-")]
    assert ids == [f"sys-db-{b}-postgres"] and rig.g.dbs[("postgres", "crm")]["client"] == ib["ip"] and d.records()[rec["id"]]["app"] == "odoo"
    with pytest.raises(DbError) as e:
        d.attach(rec["id"], a, "wordpress", ADM)                                                       # WordPress cannot use PostgreSQL
    assert "cannot use" in str(e.value)
    d.detach(rec["id"], ADM)
    assert rig.g.dbs[("postgres", "crm")]["client"] == "" and not [x for x in rig.core.fw.policy()["rules"] if x["id"].startswith("sys-db-")] and d.records()[rec["id"]]["vid"] == ""


def test_deleting_a_machine_closes_its_databases_even_if_the_server_is_busy_at_the_time(rig):
    d = up(rig)
    vid = machine(rig.core)
    rec = d.create_db({"engine": "redis", "name": "cache", "mode": "vm", "vid": vid}, ADM)["db"]
    assert rig.g.dbs[("redis", "cache")]["client"]
    rig.g.fail["db.allow"] = ["busy now", ""]
    d.vm_deleted(vid)
    assert d.records()[rec["id"]]["vid"] == "" and d.records()[rec["id"]]["close"] is True
    rig.g.fail.pop("db.allow")
    d._close_pending()
    assert rig.g.dbs[("redis", "cache")]["client"] == "" and "close" not in d.records()[rec["id"]]


def test_a_new_password_replaces_the_old_and_deleting_asks_for_the_name(rig):
    d = up(rig)
    rec = d.create_db({"engine": "postgres", "name": "crm"}, ADM)
    new = d.reset_password(rec["db"]["id"], ADM)
    assert new["password"] != rec["password"] and rig.g.dbs[("postgres", "crm")]["pw"] == new["password"]
    with pytest.raises(DbError) as e:
        d.delete_db(rec["db"]["id"], "nope", ADM)
    assert "type its name" in str(e.value) and ("postgres", "crm") in rig.g.dbs
    with pytest.raises(Exception):
        d.delete_db(rec["db"]["id"], "crm", "wrong-admin-password")
    assert ("postgres", "crm") in rig.g.dbs
    d.delete_db(rec["db"]["id"], "CRM", ADM)
    assert d.records() == {} and ("postgres", "crm") not in rig.g.dbs


def test_every_change_needs_the_admin_password(rig):
    d = up(rig)
    with pytest.raises(Exception):
        d.create_db({"engine": "postgres", "name": "crm"}, "wrong-admin-password")
    rec = d.create_db({"engine": "postgres", "name": "crm"}, ADM)["db"]
    for fn in (lambda: d.reset_password(rec["id"], "bad"), lambda: d.maintain(rec["id"], "quick", "bad"), lambda: d.set_schedule(rec["id"], {"on": True}, "bad"), lambda: d.detach(rec["id"], "bad")):
        with pytest.raises(Exception):
            fn()
    assert not d.maintenance_busy() and d.records()[rec["id"]]["schedule"]["on"] is False


# ---- maintenance ------------------------------------------------------------------------------------------------------------------------------
def test_quick_maintenance_keeps_the_app_running_and_records_the_result(rig):
    d = up(rig)
    vid = machine(rig.core)
    rec = d.create_db({"engine": "postgres", "name": "crm", "mode": "vm", "vid": vid}, ADM)["db"]
    seen = {}
    rig.g.on_maintain = lambda a: seen.update(flag=rig.core.index.kv_get(f"dbmaint:{vid}"), locked=("postgres", "crm") in rig.g.locked, tasks=a["tasks"])
    d.maintain(rec["id"], "quick", ADM)
    job = rig.wait_maint()
    assert job["state"] == "done" and seen["tasks"] == ["dump", "vacuum"] and seen["locked"] is False                        # nothing is closed
    assert json.loads(seen["flag"])["level"] == "quick" and rig.core.index.kv_get(f"dbmaint:{vid}") is None
    last = d.records()[rec["id"]]["last"]
    assert last["ok"] and last["level"] == "quick" and [t["id"] for t in last["tasks"]] == ["dump", "vacuum"] and d.records()[rec["id"]]["maint"] is None


def test_full_maintenance_closes_the_database_and_always_opens_it_again(rig):
    d = up(rig)
    vid = machine(rig.core)
    rec = d.create_db({"engine": "mariadb", "name": "shop", "mode": "vm", "vid": vid}, ADM)["db"]
    seen = {}
    rig.g.on_maintain = lambda a: seen.update(locked=("mariadb", "shop") in rig.g.locked, flag=json.loads(rig.core.index.kv_get(f"dbmaint:{vid}")), tasks=a["tasks"])
    d.maintain(rec["id"], "full", ADM)
    assert rig.wait_maint()["state"] == "done"
    assert seen["locked"] is True and seen["flag"]["level"] == "full" and seen["tasks"] == ["dump", "analyze", "optimize", "check"]
    assert ("mariadb", "shop") not in rig.g.locked and rig.core.index.kv_get(f"dbmaint:{vid}") is None
    rig.g.tasks_ok = False                                                                          # a task reports damage: the run says so, and the database is opened anyway
    d.maintain(rec["id"], "full", ADM)
    job = rig.wait_maint()
    assert job["state"] == "failed" and ("mariadb", "shop") not in rig.g.locked and not d.records()[rec["id"]]["last"]["ok"]
    assert any(a["id"] == f"maint-failed:{rec['id']}" for a in d.all_alerts())


def test_a_guest_that_fails_in_the_middle_still_gets_the_database_opened(rig):
    d = up(rig)
    rec = d.create_db({"engine": "redis", "name": "cache"}, ADM)["db"]
    rig.g.fail["db.maintain"] = "the engine fell over"
    d.maintain(rec["id"], "full", ADM)
    job = rig.wait_maint()
    assert job["state"] == "failed" and "fell over" in job["error"] and ("redis", "cache") not in rig.g.locked and d.records()[rec["id"]]["maint"] is None


def test_a_database_that_cannot_be_opened_is_retried_by_the_watch_and_never_left_closed(rig):
    d = up(rig)
    vid = machine(rig.core)
    rec = d.create_db({"engine": "postgres", "name": "crm", "mode": "vm", "vid": vid}, ADM)["db"]
    rig.g.fail["db.lock"] = ["", "no", "no", "no"]                                                  # closing works; opening fails
    d.maintain(rec["id"], "full", ADM)
    rig.wait_maint()
    m = d.records()[rec["id"]]["maint"]
    assert m and m["state"] == "stuck" and ("postgres", "crm") in rig.g.locked
    assert json.loads(rig.core.index.kv_get(f"dbmaint:{vid}"))["state"] == "stuck" and any(a["id"].startswith("maint-stuck") for a in d.all_alerts())
    rig.g.fail.pop("db.lock")
    d._recover_maintenance()
    assert ("postgres", "crm") not in rig.g.locked and d.records()[rec["id"]]["maint"] is None and rig.core.index.kv_get(f"dbmaint:{vid}") is None


def test_maintenance_that_was_interrupted_by_a_restart_is_undone(rig):
    d = up(rig)
    rec = d.create_db({"engine": "postgres", "name": "crm"}, ADM)["db"]
    rig.g.locked.add(("postgres", "crm"))
    d.put_record({**d.records()[rec["id"]], "maint": {"state": "running", "level": "full", "since": 1, "source": "manual"}})              # VMOS died while it ran
    d._recover_maintenance()
    r = d.records()[rec["id"]]
    assert ("postgres", "crm") not in rig.g.locked and r["maint"] is None and not r["last"]["ok"] and "interrupted" in r["last"]["error"]


def test_only_one_run_at_a_time_and_not_while_the_server_is_being_updated(rig):
    d = up(rig)
    a = d.create_db({"engine": "postgres", "name": "a1"}, ADM)["db"]
    b = d.create_db({"engine": "postgres", "name": "b1"}, ADM)["db"]
    gate = {"go": False}
    rig.g.on_maintain = lambda args: [time.sleep(0.01) for _ in range(300) if not gate["go"]]
    d.maintain(a["id"], "quick", ADM)
    with pytest.raises(DbError) as e:
        d.maintain(b["id"], "quick", ADM)
    assert "Another database" in str(e.value)
    gate["go"] = True
    rig.wait_maint()


def test_the_choice_of_level_is_checked(rig):
    d = up(rig)
    rec = d.create_db({"engine": "postgres", "name": "crm"}, ADM)["db"]
    with pytest.raises(DbError):
        d.maintain(rec["id"], "extreme", ADM)


# ---- schedules ----------------------------------------------------------------------------------------------------------------------------------
def test_a_schedule_is_checked_saved_and_run_without_a_password(rig):
    d = up(rig)
    rec = d.create_db({"engine": "postgres", "name": "crm"}, ADM)["db"]
    with pytest.raises(DbError):
        d.set_schedule(rec["id"], {"on": True, "every": "week", "day": 9, "time": "03:30", "level": "quick"}, ADM)
    v = d.set_schedule(rec["id"], {"on": True, "every": "day", "time": "04:15", "level": "full"}, ADM)
    assert v["schedule_text"] == "Every day at 04:15 (full)" and v["next"] > d.now()
    d.put_record({**d.records()[rec["id"]], "next": int(d.now()) - 60})
    d._tick_schedules()
    job = rig.wait_maint()
    assert job["source"] == "schedule" and job["level"] == "full" and job["state"] == "done"
    assert d.records()[rec["id"]]["next"] > d.now() and d.records()[rec["id"]]["last"]["source"] == "schedule"
    d.set_schedule(rec["id"], {"on": False}, ADM)
    assert d.records()[rec["id"]]["next"] == 0 and d.records()[rec["id"]]["schedule"]["on"] is False


def test_a_run_that_was_due_hours_ago_while_the_server_was_off_is_skipped(rig):
    d = up(rig)
    rec = d.create_db({"engine": "postgres", "name": "crm"}, ADM)["db"]
    d.set_schedule(rec["id"], {"on": True, "every": "day", "time": "04:15", "level": "quick"}, ADM)
    d.put_record({**d.records()[rec["id"]], "next": int(d.now()) - 8 * 3600})
    d._tick_schedules()
    assert not d.maintenance_busy() and rig.g.names("db.maintain") == [] and d.records()[rec["id"]]["next"] > d.now()


# ---- alerts -------------------------------------------------------------------------------------------------------------------------------------------
def test_alerts_for_urgent_updates_open_flaws_and_old_copies(rig):
    d = up(rig)
    rec = d.create_db({"engine": "postgres", "name": "crm"}, ADM)["db"]
    rig.mon.updates = {"checked": 1, "outdated": [], "urgent": [{"name": "postgresql-16", "have": "16.4-1", "new": "16.5-1"}], "count": 3, "security_count": 1, "error": ""}
    rig.mon.exposures = {"checked": 1, "error": "", "items": [{"id": "CVE-2026-0001", "level": "high", "title": "A flaw in PostgreSQL", "detail": "x", "fix": "wait", "cve": "CVE-2026-0001", "published": "2026-12-01"}]}
    d._checks(d.conf())
    ids = {a["id"]: a for a in d.all_alerts()}
    assert ids["upd-urgent"]["level"] == "high" and "postgresql-16" in ids["upd-urgent"]["detail"] and "CVE-2026-0001" in ids and ids["CVE-2026-0001"]["level"] == "high"
    d.put_record({**d.records()[rec["id"]], "created": int(d.now()) - 3 * 86400})
    d._stale_copies(d.guest["status"] or rig.g.handle("status", {}, None))
    assert any(a["id"] == f"nocopy:{rec['id']}" for a in d.all_alerts())
    d.ack("upd-urgent")
    assert next(a for a in d.all_alerts() if a["id"] == "upd-urgent")["ack"] is True


def test_a_machine_that_moved_or_vanished_and_a_missing_rule_are_noticed_and_repair_fixes_them(rig):
    d = up(rig)
    vid = machine(rig.core)
    rec = d.create_db({"engine": "postgres", "name": "crm", "mode": "vm", "vid": vid}, ADM)["db"]
    d._drift()
    assert not [a for a in d.all_alerts() if a["source"] == "assign"]
    d.put_record({**d.records()[rec["id"]], "ip": "10.1.1.1"})                                      # the machine's address is not what the database was given
    rig.core.fw.change(lambda p: p.update(rules=[r for r in p["rules"] if not r["id"].startswith("sys-db-")]), ADM, "test.remove")
    d._drift()
    got = {a["id"] for a in d.all_alerts() if a["source"] == "assign"}
    assert got == {f"moved:{rec['id']}", "rules-out"}
    d.repair(ADM)
    d._drift()
    assert not [a for a in d.all_alerts() if a["source"] == "assign"] and any(x["id"] == f"sys-db-{vid}-postgres" for x in rig.core.fw.policy()["rules"])


# ---- updates and patches ----------------------------------------------------------------------------------------------------------------------
def test_a_newer_disc_is_switched_to_after_a_restore_point_and_undone_if_it_fails_its_test(rig):
    d = up(rig)
    fake_store(d)
    rig.add_image(IMG2)
    rig.g.selftest[0]["ok"] = False
    d.update_now(ADM)
    job = rig.wait_job()
    assert job["state"] == "failed" and "put back" in job["error"] and d.conf()["image"] == IMG1
    assert any(a["id"] == "update-failed" for a in d.all_alerts())
    rig.g.selftest[0]["ok"] = True
    d.update_now(ADM)
    job = rig.wait_job()
    assert job["state"] == "done" and d.conf()["image"] == IMG2 and d.conf()["prev_image"] == IMG1


def test_apply_patch_asks_for_a_build_when_there_is_no_newer_disc(rig):
    d = up(rig)
    started = []
    d.start_build = lambda: started.append(1) or True
    d.patch(ADM)
    assert started == [1] and d.update["patch"] is True
    with pytest.raises(Exception):
        d.patch("wrong-admin-password")


def test_the_watch_updates_by_itself_when_a_flaw_is_urgent_or_at_the_quiet_time(rig):
    d = up(rig)
    fake_store(d)
    rig.add_image(IMG2)
    d.mon.updates = {"urgent": [], "count": 0}
    d._in_window = lambda w: False
    d._maybe_update(d.conf())
    assert d.job["state"] == "done" and d.conf()["image"] == IMG1                                      # nothing urgent, outside the window: left alone
    d.mon.updates = {"urgent": [{"name": "postgresql-16"}], "count": 1}
    d._maybe_update(d.conf())
    assert rig.wait_job()["kind"] == "update" and d.conf()["image"] == IMG2


# ---- switching off and the preview -------------------------------------------------------------------------------------------------------------------
def test_switching_off_keeps_the_databases_and_switching_on_brings_them_back(rig):
    d = up(rig)
    vid = machine(rig.core)
    d.create_db({"engine": "postgres", "name": "crm", "mode": "vm", "vid": vid}, ADM)
    d.disable(ADM)
    assert d.conf()["kept"] and not d.conf()["enabled"] and d.status()["phase"] == "kept" and len(d.records()) == 1
    assert not [r for r in rig.core.fw.policy()["rules"] if r["id"].startswith("sys-db-")] and "databases" not in [z["id"] for z in rig.core.fw.policy()["zones"]]
    d.switch_on(ADM)
    assert rig.wait_job()["state"] == "done" and d.conf()["enabled"] and any(r["id"] == f"sys-db-{vid}-postgres" for r in rig.core.fw.policy()["rules"])


def test_deleting_everything_needs_the_words_and_removes_all_records(rig):
    d = up(rig)
    d.create_db({"engine": "postgres", "name": "crm"}, ADM)
    with pytest.raises(DbError) as e:
        d.disable(ADM, delete_data=True, confirm="yes")
    assert "delete all databases" in str(e.value) and d.conf()["enabled"]
    d.disable(ADM, delete_data=True, confirm="Delete all databases")
    assert d.records() == {} and d.conf()["enabled"] is False and not d.conf()["kept"]


def test_the_preview_can_be_gone_through_but_changes_nothing(core, tmp_path):
    core.cfg = dataclasses.replace(core.cfg, staging=True, db_dir=tmp_path / "dbstate", db_runner="local", db_run_env=str(tmp_path / "run2"))
    (tmp_path / "run2").mkdir()
    d = DB.Database(core, sleep=lambda s: time.sleep(0.001), monitor=FakeMon())
    core.database = d
    assert d.status()["phase"] == "off" and d.status()["preflight"]["preview"]
    d.create_server({}, ADM)
    for _ in range(300):
        if d.job["state"] != "running":
            break
        time.sleep(0.01)
    assert d.job["state"] == "done" and d.conf()["demo"] and d.status()["phase"] == "ready"
    assert "databases" not in [z["id"] for z in core.fw.policy()["zones"]]
    r = d.create_db({"engine": "postgres", "name": "crm"}, ADM)                      # the same screens work, with made-up answers
    rid = r["db"]["id"]
    assert len(r["password"]) >= 24 and r["db"]["bytes"] > 0 and d.status()["vm"]["up"]
    d.maintain(rid, "full", ADM)
    for _ in range(300):
        if not d.maintenance_busy():
            break
        time.sleep(0.01)
    row = d.databases()[0]
    assert row["last"]["ok"] and row["maint"] is None and row["dumps"] and not row["locked"]
    assert d.run_selftest()["ok"]
    with pytest.raises(DbError) as e:                                                # only what would reach outside the preview is refused
        d.patch(ADM)
    assert "only a preview" in str(e.value)
    assert "databases" not in [z["id"] for z in core.fw.policy()["zones"]] and not [r for r in core.fw.policy()["rules"] if str(r.get("id", "")).startswith("sys-db-")]
    d.delete_db(rid, "crm", ADM)
    assert d.records() == {}
