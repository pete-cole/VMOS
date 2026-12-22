"""Web API of VM Backups: just the HTTP wiring (routes exist, need a signed-in console, validate their bodies, and call through to vmos/vmbackupsvc.py)
-- the actual backup/restore logic has its own tests in test_vmbackupsvc.py and test_vmbackup.py."""
import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from vmos.api import create_app
from vmos.core import VMOS

H = {"X-VMOS": "1"}


@pytest.fixture
def site(cfg):
    core = VMOS(cfg)
    c = TestClient(create_app(cfg, core))
    c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H)
    yield c, core
    if core.vault.unlocked:
        core.lock()


def machine(core, name="Desk"):
    return core.create_vm(name, 1, 256, 1)["id"]


def test_overview_lists_destinations_plan_and_machines(site):
    c, core = site
    vid = machine(core)
    r = c.get("/api/vmbackup", headers=H)
    assert r.status_code == 200
    body = r.json()
    assert any(d["id"] == "system" for d in body["destinations"])
    assert body["plan"]["machines"] == []
    assert any(m["id"] == vid for m in body["machines"])
    assert body["ready"] is False


def test_opt_in_then_plan_then_run_and_restore_through_the_api(site):
    c, core = site
    vid = machine(core)
    r = c.post("/api/vmbackup/destinations/system", json={"admin_password": ADM, "on": True}, headers=H)
    assert r.status_code == 200 and r.json()["destinations"][0]["allowed"] is True

    r = c.post("/api/vmbackup/plan", json={"admin_password": ADM, "machines": [vid], "destination": "system", "keep_days": 30, "steady_type": "incremental"}, headers=H)
    assert r.status_code == 200 and r.json()["machines"] == [vid]

    core._store(vid).write(0, bytes([1]) * 4096)
    r = c.post(f"/api/vmbackup/{vid}/run", json={"admin_password": ADM}, headers=H)
    assert r.status_code == 200 and r.json()["type"] == "full"
    point_id = r.json()["id"]

    r = c.get(f"/api/vmbackup/{vid}/points", headers=H)
    assert r.status_code == 200 and [p["id"] for p in r.json()["points"]] == [point_id]

    r = c.post(f"/api/vmbackup/{vid}/restore", json={"point": point_id, "to": "new", "new_name": "Copy", "admin_password": ADM}, headers=H)
    assert r.status_code == 200
    new_vid = r.json()["vm"]
    assert core._store(new_vid).read(0, 4096) == bytes([1]) * 4096


def test_plan_schedule_and_new_full_days_round_trip_through_the_api(site):
    c, core = site
    vid = machine(core)
    c.post("/api/vmbackup/destinations/system", json={"admin_password": ADM, "on": True}, headers=H)
    r = c.post("/api/vmbackup/plan", json={"admin_password": ADM, "machines": [vid], "destination": "system", "keep_days": 30,
                                            "steady_type": "incremental", "schedule": {"on": True, "every": "week", "day": 2, "time": "03:00"},
                                            "new_full_days": 60}, headers=H)
    assert r.status_code == 200
    body = r.json()
    assert body["schedule"] == {"on": True, "every": "week", "day": 2, "time": "03:00"}
    assert body["new_full_days"] == 60 and body["next"] > 0

    r = c.get("/api/vmbackup", headers=H)
    assert r.json()["plan"]["schedule"]["on"] is True

    r = c.post("/api/vmbackup/plan", json={"admin_password": ADM, "machines": [vid], "destination": "system", "keep_days": 30,
                                            "steady_type": "incremental", "schedule": {"on": True, "every": "fortnight"}}, headers=H)
    assert r.status_code == 400


def test_destination_rejects_bad_password_and_unknown_id(site):
    c, _ = site
    r = c.post("/api/vmbackup/destinations/system", json={"admin_password": "wrong", "on": True}, headers=H)
    assert r.status_code == 401
    r = c.post("/api/vmbackup/destinations/no-such-thing", json={"admin_password": ADM, "on": True}, headers=H)
    assert r.status_code == 400


def test_api_requires_a_signed_in_console(cfg):
    core = VMOS(cfg)
    c = TestClient(create_app(cfg, core))
    c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H)
    c.cookies.clear()
    assert c.get("/api/vmbackup", headers=H).status_code == 401
