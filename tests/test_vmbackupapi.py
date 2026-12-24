"""Web API of VM Backups: just the HTTP wiring (routes exist, need a signed-in console, validate their bodies, and call through to vmos/vmbackupsvc.py)
-- the actual backup/restore logic has its own tests in test_vmbackupsvc.py and test_vmbackup.py."""
import shutil
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from vmos import prefetch
from vmos.api import create_app
from vmos.core import VMOS

H = {"X-VMOS": "1"}
NEEDS_FS = pytest.mark.skipif(not prefetch.available() or not shutil.which("mke2fs"), reason="needs pytsk3 and mke2fs")


def wait_for_job(c, jid, timeout=5.0):
    """The "Back up now" button's own endpoint hands back a running job at once (see run_now's wait=False) rather than blocking the request for
    as long as the backup itself takes -- this waits for it to finish, the way the page's own polling does."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = next((j for j in c.get("/api/vmbackup", headers=H).json()["jobs"] if j["id"] == jid), None)
        if job and job["status"] != "running":
            return job
        time.sleep(0.02)
    raise AssertionError(f"job {jid} did not finish within {timeout}s")


def wait_for_job2(c, jid, timeout=5.0):
    """Same as wait_for_job, but for the separate jobs2 list -- browse-open, search and zip-a-selection (see vmbackupsvc.py's own _Jobs)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = next((j for j in c.get("/api/vmbackup/jobs2", headers=H).json()["jobs"] if j["id"] == jid), None)
        if job and job["status"] != "running":
            return job
        time.sleep(0.02)
    raise AssertionError(f"job {jid} did not finish within {timeout}s")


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
    assert r.status_code == 200 and r.json()["status"] == "running" and r.json()["type"] == "full"
    job = wait_for_job(c, r.json()["id"])
    assert job["status"] == "done"
    point_id = job["point"]["id"]

    r = c.get(f"/api/vmbackup/{vid}/points", headers=H)
    assert r.status_code == 200 and [p["id"] for p in r.json()["points"]] == [point_id]

    r = c.post(f"/api/vmbackup/{vid}/restore", json={"point": point_id, "to": "new", "new_name": "Copy", "admin_password": ADM}, headers=H)
    assert r.status_code == 200
    new_vid = r.json()["vm"]
    assert core._store(new_vid).read(0, 4096) == bytes([1]) * 4096


def test_delete_through_the_api_removes_the_real_files_and_needs_the_admin_password(site):
    c, core = site
    vid = machine(core)
    c.post("/api/vmbackup/destinations/system", json={"admin_password": ADM, "on": True}, headers=H)
    c.post("/api/vmbackup/plan", json={"admin_password": ADM, "machines": [vid], "destination": "system", "keep_days": 30, "steady_type": "incremental"}, headers=H)
    core._store(vid).write(0, bytes([1]) * 4096)
    r = c.post(f"/api/vmbackup/{vid}/run", json={"admin_password": ADM}, headers=H)
    job = wait_for_job(c, r.json()["id"])
    point_id = job["point"]["id"]

    r = c.post(f"/api/vmbackup/{vid}/delete", json={"admin_password": "wrong", "point": point_id}, headers=H)
    assert r.status_code in (400, 401, 403)
    assert c.get(f"/api/vmbackup/{vid}/points", headers=H).json()["points"]      # the wrong password really changed nothing

    r = c.post(f"/api/vmbackup/{vid}/delete", json={"admin_password": ADM, "point": point_id}, headers=H)
    assert r.status_code == 200 and r.json() == {"deleted": 1}
    assert c.get(f"/api/vmbackup/{vid}/points", headers=H).json()["points"] == []


def test_overview_backed_up_outlives_being_dropped_from_the_plan(site):
    """The reported bug, at the HTTP layer: back a machine up, then move the plan on to a different machine entirely -- the first machine's
    history must still be in the overview's own "backed_up" list, which is what the page uses to decide which machines get a card and which
    machines the guided restore wizard offers, regardless of the plan's current membership."""
    c, core = site
    v1, v2 = machine(core, "Preview"), machine(core, "Linux Mint 27")
    c.post("/api/vmbackup/destinations/system", json={"admin_password": ADM, "on": True}, headers=H)
    c.post("/api/vmbackup/plan", json={"admin_password": ADM, "machines": [v1], "destination": "system", "keep_days": 30, "steady_type": "incremental"}, headers=H)
    core._store(v1).write(0, bytes([1]) * 4096)
    r = c.post(f"/api/vmbackup/{v1}/run", json={"admin_password": ADM}, headers=H)
    wait_for_job(c, r.json()["id"])

    r = c.post("/api/vmbackup/plan", json={"admin_password": ADM, "machines": [v2], "destination": "system", "keep_days": 30, "steady_type": "incremental"}, headers=H)
    assert r.json()["machines"] == [v2]                                 # the plan really did move on

    body = c.get("/api/vmbackup", headers=H).json()
    assert body["plan"]["machines"] == [v2]
    assert v1 in body["backed_up"] and v2 not in body["backed_up"]      # v1 has history (and isn't in the plan); v2 is in the plan but has none yet


def test_plan_schedule_and_new_full_days_round_trip_through_the_api(site):
    c, core = site
    vid = machine(core)
    c.post("/api/vmbackup/destinations/system", json={"admin_password": ADM, "on": True}, headers=H)
    r = c.post("/api/vmbackup/plan", json={"admin_password": ADM, "machines": [vid], "destination": "system", "keep_days": 30,
                                            "steady_type": "incremental",
                                            "schedule": {"on": True, "every": "week", "day": 2, "time": "03:00", "tz": "Europe/Kiev"},
                                            "new_full_days": 60}, headers=H)
    assert r.status_code == 200
    body = r.json()
    assert body["schedule"] == {"on": True, "every": "week", "day": 2, "time": "03:00", "tz": "Europe/Kiev"}
    assert body["new_full_days"] == 60 and body["next"] > 0

    r = c.get("/api/vmbackup", headers=H)
    assert r.json()["plan"]["schedule"]["on"] is True
    tz = r.json()["timezones"]
    assert "Europe/Kiev" in tz["zones"] and tz["zones"] == sorted(tz["zones"]) and tz["system"]

    r = c.post("/api/vmbackup/plan", json={"admin_password": ADM, "machines": [vid], "destination": "system", "keep_days": 30,
                                            "steady_type": "incremental", "schedule": {"on": True, "every": "fortnight"}}, headers=H)
    assert r.status_code == 400

    r = c.post("/api/vmbackup/plan", json={"admin_password": ADM, "machines": [vid], "destination": "system", "keep_days": 30,
                                            "steady_type": "incremental",
                                            "schedule": {"on": True, "every": "day", "time": "03:00", "tz": "Not/AZone"}}, headers=H)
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


def ext4_point(core, vid, files):
    """Writes a small real ext4 filesystem onto the machine's disk0 and backs it up -- see test_vmbackupsvc.py's own copy for why."""
    root = core.cfg.vault_dir.parent / "fsroot"
    shutil.rmtree(root, ignore_errors=True)
    for path, text in files.items():
        p = root / path.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    img = core.cfg.vault_dir.parent / "disk.img"
    subprocess.run(["truncate", "-s", "64M", img], check=True)
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", str(root), str(img)], check=True)
    core._store(vid).write(0, img.read_bytes())
    img.unlink()
    shutil.rmtree(root, ignore_errors=True)
    return core.vmbk.run_now(ADM, vid)


def browse_open(c, vid, point_id):
    """Starts browse_open's own background job through the API and waits for it (see wait_for_job2) -- returns its (handle, volumes)."""
    r = c.post(f"/api/vmbackup/{vid}/browse", json={"point": point_id}, headers=H)
    assert r.status_code == 200
    job = wait_for_job2(c, r.json()["id"])
    assert job["status"] == "done", job
    return job["result"]["bid"], job["result"]["volumes"]


@NEEDS_FS
def test_browse_open_list_download_and_close_round_trip_through_the_api(site):
    c, core = site
    vid = machine(core)
    c.post("/api/vmbackup/destinations/system", json={"admin_password": ADM, "on": True}, headers=H)
    c.post("/api/vmbackup/plan", json={"admin_password": ADM, "machines": [vid], "destination": "system", "keep_days": 30, "steady_type": "incremental"}, headers=H)
    point = ext4_point(core, vid, {"docs/report.txt": "Q3 figures"})

    handle, volumes = browse_open(c, vid, point["id"])
    assert volumes and volumes[0]["type"] == "ext4"
    vol = volumes[0]["id"]

    r = c.get(f"/api/vmbackup/browse/{handle}/list", params={"volume": vol, "path": "/docs"}, headers=H)
    assert r.status_code == 200 and [e["name"] for e in r.json()["entries"]] == ["report.txt"]

    r = c.get(f"/api/vmbackup/browse/{handle}/download", params={"volume": vol, "path": "/docs/report.txt"}, headers=H)
    assert r.status_code == 200 and r.content == b"Q3 figures"
    assert "report.txt" in r.headers["content-disposition"]

    r = c.post(f"/api/vmbackup/browse/{handle}/download-selected", json={"items": [{"volume": vol, "path": "/docs/report.txt", "type": "file"}]}, headers=H)
    assert r.status_code == 200
    zjob = wait_for_job2(c, r.json()["id"])
    assert zjob["status"] == "done" and zjob["result"]["files"] == 1

    r = c.get(f"/api/vmbackup/browse/{handle}/download-zip", headers=H)
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    import io
    import zipfile
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        assert z.read("docs/report.txt") == b"Q3 figures"

    r = c.post(f"/api/vmbackup/browse/{handle}/close", headers=H)
    assert r.status_code == 200
    assert c.get(f"/api/vmbackup/browse/{handle}/list", params={"volume": vol, "path": "/"}, headers=H).status_code == 400


@NEEDS_FS
def test_browse_download_refuses_a_path_traversal_attempt(site):
    """A ".." in the path never reaches the disk reader as a literal path segment -- it is refused outright, the same as it would be for a live
    machine's own file transfer -- so this can never be used to read a file outside the backup's own reconstructed disk."""
    c, core = site
    vid = machine(core)
    c.post("/api/vmbackup/destinations/system", json={"admin_password": ADM, "on": True}, headers=H)
    c.post("/api/vmbackup/plan", json={"admin_password": ADM, "machines": [vid], "destination": "system", "keep_days": 30, "steady_type": "incremental"}, headers=H)
    point = ext4_point(core, vid, {"a.txt": "one"})
    handle, volumes = browse_open(c, vid, point["id"])
    vol = volumes[0]["id"]

    r = c.get(f"/api/vmbackup/browse/{handle}/download", params={"volume": vol, "path": "/../../../etc/passwd"}, headers=H)
    assert r.status_code == 400
    c.post(f"/api/vmbackup/browse/{handle}/close", headers=H)


def test_browse_open_rejects_a_machine_id_that_is_not_the_real_shape(site):
    """A machine id is always ten lowercase hex characters -- anything else is refused by vmbackupsvc itself (see test_vmbackupsvc.py for the
    full list of shapes tried), surfacing here as a clean 400, never a 500 or a path that happens to resolve somewhere unexpected."""
    c, core = site
    core.vmbk.set_allowed(ADM, "system", True)
    core.vmbk.plan_set(ADM, [], "system", 30, "incremental")      # a real destination, so these routes actually reach vmbackupsvc's own vid check
    for bad in ("not-a-real-id", "..", "UPPERCASE1"):
        # ".." never even reaches vmbackupsvc -- the HTTP client itself folds "vmbackup/../browse" down to "/api/browse", which is a 404. Either
        # way nothing here ever succeeds or crashes, which is the property this test actually cares about.
        r = c.post(f"/api/vmbackup/{bad}/browse", json={"point": "20260101-000000-000000"}, headers=H)
        assert r.status_code in (400, 404), (bad, r.status_code, r.text)
        r = c.get(f"/api/vmbackup/{bad}/points", headers=H)
        assert r.status_code in (400, 404), (bad, r.status_code, r.text)


@NEEDS_FS
def test_search_finds_a_file_through_the_api(site):
    c, core = site
    vid = machine(core)
    c.post("/api/vmbackup/destinations/system", json={"admin_password": ADM, "on": True}, headers=H)
    c.post("/api/vmbackup/plan", json={"admin_password": ADM, "machines": [vid], "destination": "system", "keep_days": 30, "steady_type": "incremental"}, headers=H)
    ext4_point(core, vid, {"march_invoice.pdf": "x"})

    r = c.get("/api/vmbackup/search", params={"q": "invoice"}, headers=H)
    assert r.status_code == 200
    job = wait_for_job2(c, r.json()["id"])
    assert job["status"] == "done"
    body = job["result"]
    assert body["results"] and body["results"][0]["vid"] == vid
    assert any(m["path"] == "/march_invoice.pdf" for m in body["results"][0]["matches"])

    r = c.get("/api/vmbackup/search", params={"q": "invoice", "vid": vid}, headers=H)
    assert wait_for_job2(c, r.json()["id"])["result"]["results"]

    r = c.get("/api/vmbackup/search", params={"q": "   "}, headers=H)
    assert r.status_code == 400


def test_search_with_no_destination_set_up_yet_returns_quietly_empty(site):
    c, _ = site
    r = c.get("/api/vmbackup/search", params={"q": "anything"}, headers=H)
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "done"
    assert body["result"] == {"results": [], "errors": [], "points_searched": 0, "points_available": 0, "truncated": False}
