"""The Databases web API: the page is behind its own gate (the admin password, or a paired phone), every change needs the administrator's password again, and a request that cannot be
done is a plain-words 400, never a server error. (The manager behind it is tested in test_database.py; the page in test_db_ui.py.)"""
import json
import time

import pytest
from fastapi.testclient import TestClient

from conftest import ADM
from test_console_api import site                                    # noqa: F401  (fixture)
from test_database import Rig
from test_portal_api import H, post
from vmos.dbmodel import DB_VID

CHANGES = [
    ("/api/db/server", {"form": {}}),
    ("/api/db/server/reset", {}),
    ("/api/db/server/retry", {}),
    ("/api/db/server/off", {"delete_data": True, "confirm": "x"}),
    ("/api/db/server/on", {}),
    ("/api/db/server/build", {}),
    ("/api/db/server/patch", {}),
    ("/api/db/server/update", {}),
    ("/api/db/server/options", {"auto_update": False}),
    ("/api/db/server/repair", {}),
    ("/api/db/server/snapshots", {}),
    ("/api/db/server/snapshots/restore", {"id": "abc"}),
    ("/api/db/databases", {"form": {"engine": "postgres", "name": "crm"}}),
    ("/api/db/databases/abcd1234/attach", {"vid": "x"}),
    ("/api/db/databases/abcd1234/detach", {}),
    ("/api/db/databases/abcd1234/password", {}),
    ("/api/db/databases/abcd1234/delete", {"confirm": "crm"}),
    ("/api/db/databases/abcd1234/maintain", {"level": "quick"}),
    ("/api/db/databases/abcd1234/schedule", {"schedule": {"on": True}}),
]
READS = ["/api/db/status", "/api/db/catalog", "/api/db/certificate", "/api/db/certificate.crt", "/api/db/machines/abcdef0123/apps", "/api/db/databases/abcd1234/instructions"]


def enter(op):
    r = post(op, "/api/db/enter", admin_password=ADM)
    assert r.status_code == 200, r.text
    return r


def test_everything_but_the_gate_and_the_summary_is_closed_until_the_password_was_given(site):
    app, op, core, g = site
    assert op.get("/api/db/gate", headers=H).json()["open"] is False
    for url in READS:
        r = op.get(url, headers=H)
        assert r.status_code == 403 and r.json()["code"] == "db-locked", (url, r.status_code, r.text)
    for url, body in CHANGES:
        r = op.post(url, json={**body, "admin_password": ADM}, headers=H)
        assert r.status_code == 403 and r.json()["code"] == "db-locked", (url, r.status_code)
    assert op.post("/api/db/plan", json={"form": {"engine": "postgres"}}, headers=H).status_code == 403
    s = op.get("/api/db/summary", headers=H)
    assert s.status_code == 200 and s.json() == {"enabled": False, "phase": "off", "level": "ok", "count": 0}      # no names, no addresses
    assert core.database.conf()["enabled"] is False


def test_the_gate_takes_the_admin_password_not_the_volume_password_and_can_be_left_and_times_out(site):
    app, op, core, g = site
    r = post(op, "/api/db/enter", admin_password="wrong-admin-password")
    assert r.status_code in (400, 401) and op.get("/api/db/gate", headers=H).json()["open"] is False
    enter(op)
    assert op.get("/api/db/gate", headers=H).json()["open"] is True and op.get("/api/db/status", headers=H).status_code == 200
    post(op, "/api/db/leave")
    assert op.get("/api/db/status", headers=H).status_code == 403
    enter(op)
    gate = app.state.dbgate
    real = gate.now
    gate.now = lambda: real() + 1300                                                                               # twenty minutes without touching it
    assert op.get("/api/db/status", headers=H).status_code == 403
    gate.now = real
    ev = [e for e in core.audit.read(500) if e.get("action") == "database.enter"]
    assert ev


def test_the_gate_belongs_to_one_console(site):
    app, op, core, g = site
    enter(op)
    other = TestClient(app)
    assert other.post("/api/unlock", json={"volume_password": "Correct-Horse-1234!x"}, headers=H).status_code in (200, 400, 401)
    assert other.get("/api/db/status", headers=H).status_code in (401, 403)


def test_anonymous_callers_get_nothing(site):
    app, op, core, g = site
    anon = TestClient(app)
    for url in READS + ["/api/db/gate", "/api/db/summary"]:
        assert anon.get(url, headers=H).status_code in (401, 403), url
    for url, body in CHANGES + [("/api/db/enter", {}), ("/api/db/plan", {"form": {}})]:
        assert anon.post(url, json={**body, "admin_password": ADM}, headers=H).status_code in (401, 403), url


def test_every_change_needs_the_admin_password_once_the_page_is_open(site):
    app, op, core, g = site
    enter(op)
    for url, body in CHANGES:
        for pw in ({}, {"admin_password": "wrong-admin-password"}):
            r = op.post(url, json={**body, **pw}, headers=H)
            assert r.status_code in (400, 401), (url, pw, r.status_code, r.text)
            assert "Traceback" not in r.text
    assert len(core.fw.policy()["zones"]) == 1 and core.database.conf()["enabled"] is False


def test_with_no_server_everything_answers_in_words_not_errors(site):
    app, op, core, g = site
    enter(op)
    for url, body in CHANGES[2:]:
        r = op.post(url, json={**body, "admin_password": ADM}, headers=H)
        assert r.status_code == 400 and r.json()["error"] and "Traceback" not in r.text, (url, r.status_code, r.text)
    st = op.get("/api/db/status", headers=H).json()
    assert st["phase"] == "off" and "preflight" in st and st["suggest"]["window"] == "03:30"
    cat = op.get("/api/db/catalog", headers=H).json()
    names = [e["id"] for k in cat["engines"] for e in k["items"]]
    assert {"postgres", "mariadb", "redis", "mssql", "mongodb", "sqlite"} <= set(names)
    nothosted = [e for k in cat["engines"] for e in k["items"] if not e["hosted"]]
    assert nothosted and all(e["why"] and e["instead"] for e in nothosted)                                         # never a dead end: every one says why not and what to do instead
    assert {a["id"] for a in cat["apps"]} >= {"wordpress", "nextcloud", "gitea"}
    assert post(op, "/api/db/databases", form={"engine": "postgres"}, admin_password=ADM).status_code == 400


def test_validation_is_in_the_models_not_the_manager(site):
    app, op, core, g = site
    enter(op)
    for url, body in (("/api/db/databases/abcd1234/maintain", {"level": "extreme"}), ("/api/db/server/options", {"checks_hours": 99}), ("/api/db/ack", {"id": ""})):
        assert op.post(url, json={**body, "admin_password": ADM}, headers=H).status_code == 422, url


def test_a_whole_working_day_through_the_api(site, tmp_path):
    app, op, core, g = site
    rig = Rig(core, tmp_path)
    d = rig.d
    d.preflight = lambda: {"ok": True, "checks": []}
    enter(op)
    assert op.get("/api/db/status", headers=H).json()["preflight"]["ok"] is True
    assert post(op, "/api/db/server", form={}, admin_password=ADM).status_code == 200
    rig.wait_job()
    st = op.get("/api/db/status", headers=H).json()
    assert st["phase"] == "ready" and st["vm"]["up"] and st["databases"] == []
    vid = g
    p = post(op, "/api/db/plan", form={"engine": "mariadb", "app": "wordpress", "mode": "vm", "vid": vid})
    assert p.status_code == 200 and p.json()["name"] == "wordpress" and p.json()["vm_name"] == "Golden Mint"
    made = post(op, "/api/db/databases", form={"engine": "mariadb", "app": "wordpress", "mode": "vm", "vid": vid}, admin_password=ADM)
    assert made.status_code == 200, made.text
    m = made.json()
    pw, rid = m["password"], m["db"]["id"]
    st = op.get("/api/db/status", headers=H).json()
    assert [x["name"] for x in st["databases"]] == ["wordpress"] and st["databases"][0]["vm_name"] == "Golden Mint"
    assert pw not in json.dumps(st) and pw not in op.get(f"/api/db/databases/{rid}/instructions", headers=H).text and "wp-config.php" in op.get(f"/api/db/databases/{rid}/instructions", headers=H).text
    crt = op.get("/api/db/certificate.crt", headers=H)
    assert crt.status_code == 200 and b"BEGIN CERTIFICATE" in crt.content and "attachment" in crt.headers["content-disposition"]
    assert op.get("/api/db/certificate", headers=H).json()["sha256"] == "AA:BB"
    assert post(op, f"/api/db/databases/{rid}/schedule", schedule={"on": True, "every": "week", "day": 6, "time": "03:30", "level": "quick"}, admin_password=ADM).json()["schedule_text"] == "Every Sunday at 03:30 (quick)"
    assert post(op, f"/api/db/databases/{rid}/maintain", level="full", admin_password=ADM).status_code == 200
    seen = []
    for _ in range(300):                                                                                           # while it runs, the machine list says so
        vms = op.get("/api/vms", headers=H).json()["vms"]
        seen += [v.get("db_maint") for v in vms if v["id"] == vid]
        if not d.maintenance_busy():
            break
        time.sleep(0.01)
    rig.wait_maint()
    after = next(v for v in op.get("/api/vms", headers=H).json()["vms"] if v["id"] == vid)
    assert "db_maint" not in after and op.get("/api/db/status", headers=H).json()["databases"][0]["last"]["ok"] is True
    assert post(op, f"/api/db/databases/{rid}/password", admin_password=ADM).json()["password"] != pw
    assert post(op, f"/api/db/databases/{rid}/delete", confirm="wordpress", admin_password=ADM).json() == {"deleted": True}
    assert op.get("/api/db/status", headers=H).json()["databases"] == []
    assert core.index.kv_get(f"net:{DB_VID}")


def test_the_machine_list_carries_the_maintenance_chip_data(site):
    app, op, core, g = site
    assert "db_maint" not in next(v for v in op.get("/api/vms", headers=H).json()["vms"] if v["id"] == g)
    core.index.kv_set(f"dbmaint:{g}", json.dumps({"db": "crm", "engine": "postgres", "level": "full", "since": 1, "state": "running"}))
    v = next(v for v in op.get("/api/vms", headers=H).json()["vms"] if v["id"] == g)
    assert v["db_maint"]["level"] == "full" and v["db_maint"]["db"] == "crm"


@pytest.mark.parametrize("path", ["/api/db/server/off"])
def test_a_garbled_body_is_a_422_not_a_crash(site, path):
    app, op, core, g = site
    enter(op)
    assert op.post(path, content=b"not json", headers={**H, "content-type": "application/json"}).status_code == 422
