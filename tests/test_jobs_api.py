"""Web API of the Jobs page: just the HTTP wiring (routes exist, need a signed-in console, every change needs the admin password again, and
bodies are validated and passed through to vmos/jobs.py) -- the manager's own behaviour (schedules, enabling, running, the pen test's SSH
setup and run) has its own tests in test_jobs.py."""
import time

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from test_jobs import PoweringRuntime
from test_portal_api import H, post
from vmos.api import create_app
from vmos.core import VMOS

READS = ["/api/jobs"]
CHANGES = [
    ("/api/jobs/host-updates/schedule", {"schedule": {"freq": "daily", "time": "04:00"}}),
    ("/api/jobs/host-updates/enabled", {"enabled": True}),
    ("/api/jobs/host-updates/run", {}),
    ("/api/jobs/pentest/key", {}),
    ("/api/jobs/pentest/setup", {"vm_id": "", "user": "kali", "port": 22}),
    ("/api/jobs/pentest/check", {}),
]


@pytest.fixture
def site(cfg):
    core = VMOS(cfg, runtime=PoweringRuntime(cfg))
    c = TestClient(create_app(cfg, core))
    c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H)
    yield c, core
    if core.vault.unlocked:
        core.lock()


def machine(core, name="Kali Linux - Pen Test"):
    return core.create_vm(name, 0.01, 256, 1)["id"]


def wait_until_idle(core, timeout=10):
    end = time.time() + timeout
    while core.jobs._running and time.time() < end:
        time.sleep(0.05)


def test_signing_out_closes_every_route(site):
    c, core = site
    c.post("/api/logout", headers=H)
    for url in READS:
        assert c.get(url, headers=H).status_code in (401, 403)
    for url, body in CHANGES:
        assert c.post(url, json={**body, "admin_password": ADM}, headers=H).status_code in (401, 403)


def test_list_shows_the_five_built_in_jobs_with_their_defaults(site):
    c, core = site
    r = c.get("/api/jobs", headers=H)
    assert r.status_code == 200
    d = r.json()
    assert d["ssh_key"] is None
    ids = {j["id"]: j for j in d["jobs"]}
    assert set(ids) == {"prune-overlay", "findfiles-cleanup", "tidy-backups", "host-updates", "pentest-kali"}
    assert ids["prune-overlay"]["enabled"] is True and ids["findfiles-cleanup"]["enabled"] is True and ids["host-updates"]["enabled"] is False


def test_a_wrong_admin_password_is_a_plain_401_not_a_server_error(site):
    c, core = site
    r = c.post("/api/jobs/host-updates/run", json={"admin_password": "wrong"}, headers=H)
    assert r.status_code == 401 and isinstance(r.json().get("error"), str)      # repeating this would hit the vault's own brute-force throttle (429), tested elsewhere


def test_schedule_validates_its_body_and_saves(site):
    c, core = site
    r = c.post("/api/jobs/host-updates/schedule", json={"admin_password": ADM, "schedule": {"freq": "weekly", "time": "04:00"}}, headers=H)
    assert r.status_code == 400                                                 # weekly needs a weekday
    r = c.post("/api/jobs/host-updates/schedule",
                json={"admin_password": ADM, "schedule": {"freq": "weekly", "weekday": 3, "time": "05:00"}, "notify": "pete@example.com"}, headers=H)
    assert r.status_code == 200
    j = r.json()
    assert j["schedule"] == {"freq": "weekly", "weekday": 3, "time": "05:00"} and j["notify"] == "pete@example.com"


def test_enabled_refuses_an_unready_ssh_vm_job(site):
    c, core = site
    r = post(c, "/api/jobs/pentest-kali/enabled", admin_password=ADM, enabled=True)
    assert r.status_code == 400
    r = post(c, "/api/jobs/host-updates/enabled", admin_password=ADM, enabled=True)
    assert r.status_code == 200 and r.json()["enabled"] is True


def test_run_now_starts_a_job_and_its_result_appears_on_a_later_list(site):
    c, core = site
    core.jobs.proc_run = lambda *a, **k: type("R", (), {"stdout": ""})()      # a fake runner: no real apt call, so this stays fast and steady
    post(c, "/api/jobs/host-updates/enabled", admin_password=ADM, enabled=True)
    r = post(c, "/api/jobs/host-updates/run", admin_password=ADM)
    assert r.status_code == 200
    wait_until_idle(core)
    j = next(x for x in c.get("/api/jobs", headers=H).json()["jobs"] if x["id"] == "host-updates")
    assert j["last_status"] in ("ok", "error") and j["last_run"] > 0


def test_pentest_setup_and_check_round_trip_over_http(site):
    c, core = site
    vid = machine(core)
    r = post(c, "/api/jobs/pentest/key", admin_password=ADM)
    assert r.status_code == 200 and r.json()["public"].startswith("ssh-ed25519")
    r = post(c, "/api/jobs/pentest/setup", admin_password=ADM, vm_id="not-a-real-machine", user="kali", port=22)
    assert r.status_code == 400
    r = post(c, "/api/jobs/pentest/setup", admin_password=ADM, vm_id=vid, user="root", port=22)
    assert r.status_code == 400
    r = post(c, "/api/jobs/pentest/setup", admin_password=ADM, vm_id=vid, user="kali", port=22)
    assert r.status_code == 200 and r.json()["vm_id"] == vid
    # a real connection needs a real Kali and real asyncssh network access, neither of which this test has -- stand in a fake transport,
    # the way test_jobs.py does, so this checks the HTTP wiring without waiting on a real (and here, unreachable) SSH connection
    core.jobs.ssh = lambda ip, port, user, pem, script, timeout=120, on_line=None: (0, "ok")
    r = post(c, "/api/jobs/pentest/check", admin_password=ADM)
    assert r.status_code == 200 and r.json()["checked"]["ok"] is True
    assert not core.is_running(vid)                                             # Kali was woken for the check and put back to sleep either way
