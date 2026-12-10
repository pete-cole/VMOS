"""Updating a switched-off Windows machine with nothing installed inside it: the job is written onto its disk, Windows runs it at the next start, and VMOS reads the result from the
disk. Real libguestfs on a real NTFS volume; the only thing pretended is Windows itself (a function that does what the job's script would do, by writing its result and the new
registry onto the disk)."""
import json
import os
import subprocess
import threading
import time

import pytest

import hivekit
import vulnkit as K
from conftest import ADM
from test_vuln_outside import box, nz  # noqa: F401  (fixtures: the lab with libguestfs)
from vmos import winjob
from vmos.vuln import offline, patching
from vmos.core import VMOSError  # noqa: F401

SCRIPTS = b"[Startup]\r\n0CmdLine=backup.cmd\r\n0Parameters=/nightly\r\n"
FIX_UBR = 6532


def software(ubr):
    return hivekit.build({"Microsoft": {"Windows NT": {"CurrentVersion": {"@values": {"ProductName": "Windows Server 2019 Standard", "CurrentBuildNumber": "17763", "UBR": ubr, "EditionID": "ServerStandard", "InstallationType": "Server"}}},
                                        "Windows": {"CurrentVersion": {"Uninstall": {"Chrome": {"@values": {"DisplayName": "Google Chrome", "DisplayVersion": "120.0.6099.130", "Publisher": "Google LLC"}}}}}}})


@pytest.fixture
def wbox(box, tmp_path, cfg):  # noqa: F811
    img = tmp_path / "w.img"
    subprocess.run(["truncate", "-s", "96M", img], check=True)
    (tmp_path / "SOFTWARE").write_bytes(software(5122))
    b = hivekit.Builder()
    b.depth_kinds = ("lh", "lh", "lh")
    (tmp_path / "SYSTEM").write_bytes(b.build({"Select": {"@values": {"Current": 1, "Default": 1}}, "ControlSet001": {"Services": {"Spooler": {"@values": {"Start": 2}}}}}))
    (tmp_path / "scripts.ini").write_bytes(SCRIPTS)
    gfs = tmp_path / "w.gfs"
    gfs.write_text(f"run\npart-disk /dev/sda gpt\nmkfs ntfs /dev/sda1\nmount /dev/sda1 /\nmkdir-p /Windows/System32/config\nupload {tmp_path}/SOFTWARE /Windows/System32/config/SOFTWARE\n"
                   f"upload {tmp_path}/SYSTEM /Windows/System32/config/SYSTEM\nmkdir-p /Windows/System32/GroupPolicy/Machine/Scripts/Startup\n"
                   f"upload {tmp_path}/scripts.ini /Windows/System32/GroupPolicy/Machine/Scripts/scripts.ini\nmkdir-p /ProgramData\n")
    r = subprocess.run(["guestfish", "-a", str(img), "-f", str(gfs)], capture_output=True, text=True, env=dict(os.environ, LIBGUESTFS_BACKEND="direct"), timeout=180)
    if r.returncode != 0:
        pytest.skip("this host's libguestfs cannot make an NTFS volume: " + r.stderr[-200:])
    box.svc.wait["job_start"] = 5

    def new_win(name):
        import shutil
        shutil.copy(img, cfg.images_dir / f"{name}.img")
        return box.cl.post("/api/vms/import", json={"image": f"{name}.img", "name": name}, headers=K.H).json()["id"]
    box.new_win = new_win
    box.files = lambda vid: next(f for f in offline.filesystems(box.core._store(vid)) if f.exists(offline.HIVE))
    return box


def put(box, vid, rel, data):
    res = box.core.maint.write_files(vid, [{"id": 1, "kind": "inbox", "fsid": "", "rel": rel, "data": data, "sha": "", "base_sha": "", "version": 1}])
    assert res[0]["status"] == "applied", res


def result(jid, ok=True, error="", dry=False, installed=(), offered=(), failed=(), ubr=FIX_UBR):
    return json.dumps({"id": jid, "mode": "dryrun" if dry else "update", "dry": dry, "ok": ok, "error": error, "build": "17763", "ubr": ubr, "ubr0": 5122, "offered": list(offered), "installed": list(installed),
                       "failed": list(failed), "hotfixes": [], "reboot_pending": False, "boots": 2, "cleaned": True, "started": "2026-12-10T10:00:00Z", "finished": "2026-12-10T10:50:00Z"}).encode()


KB = {"kb": "5044277", "title": "2026-12 Cumulative Update for Windows Server 2019 (KB5044277)", "size": 123456, "reboot": True, "cves": ["CVE-2024-0004"]}


class Guest:
    """Pretend Windows. mode: 'ok' (installs and writes the result), 'silent' (never runs the job), 'stuck' (starts it, never finishes), 'fail' (an update fails)."""
    def __init__(self, box, vid, plan):
        self.box, self.vid, self.plan, self.calls = box, vid, list(plan), []

    def __call__(self, t, jid, job, step):
        what = self.plan.pop(0) if self.plan else "silent"
        f = self.box.files(self.vid)
        script = f.read(f"/ProgramData/VMOS/job-{jid}.ps1")
        launcher = "service" if f.read(f"{winjob.STARTUP_DIR}/vmos-job-{jid}.cmd") is None else "gpo"
        self.calls.append({"jid": jid, "launcher": launcher, "mode": "dryrun" if b"(mode dryrun)" in script else "update", "ini": f.read(winjob.SCRIPTS_INI), "running": self.box.core.runtime.active})
        if what == "silent":
            return "idle"
        dry = b"(mode dryrun)" in script
        put(self.box, self.vid, f"/ProgramData/VMOS/job-{jid}.log", b"2026-12-10T10:00:00 start, boot 1, stage 1, mode update\r\n")
        if what == "stuck":
            return "late"
        if what == "fail":
            put(self.box, self.vid, f"/ProgramData/VMOS/job-{jid}.json", result(jid, ok=False, error="1 update(s) did not install.", failed=[{"kb": "5044277", "title": "x", "code": 4, "hresult": -2145124329}]))
            return "off"
        put(self.box, self.vid, f"/ProgramData/VMOS/job-{jid}.json", result(jid, dry=dry, offered=[KB], installed=[] if dry else [{"kb": "5044277", "title": KB["title"], "code": 2, "hresult": 0}], ubr=5122 if dry else FIX_UBR))
        if not dry:
            put(self.box, self.vid, "/Windows/System32/config/SOFTWARE", software(FIX_UBR))
        return "off"


def start(box, name="Web"):
    a = box.new_win(name)
    j = box.run(lambda: box.svc.check("awake"))
    assert j["state"] == "done", j
    d = box.svc._mdoc(a)
    assert d["report"]["source"] == "disk" and d["report"]["os"]["family"] == "windows" and d["report"]["os"]["ubr"] == 5122, d
    return a


def left_behind(box, vid):
    f = box.files(vid)
    return {"ps1": [n for n in (f.listdir("/ProgramData/VMOS") or []) if n.endswith((".ps1", "-start.cmd", ".state.json"))], "startup": f.listdir(winjob.STARTUP_DIR), "ini": f.read(winjob.SCRIPTS_INI)}


def test_a_switched_off_windows_machine_is_updated_by_a_job_and_proved_fixed_from_its_new_build(wbox, monkeypatch):
    box = wbox
    a = start(box)
    prev = box.svc.plan_preview([a])
    row = prev["machines"][0]
    assert row["how"] == "job" and prev["jobs"] == 1 and prev["shutdowns"] == 0 and "30 to 90 minutes" in row["how_note"] and row["plan"]["kbs"] == ["5044277"], row
    g = Guest(box, a, ["ok"])
    monkeypatch.setattr(box.svc, "_run_guest", g)
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=300)
    assert j["state"] == "done", j
    r = j["result"]["machines"][0]
    assert r["ok"] and r["how"] == "job" and not r["dry"] and nz(r["tally"]) == {"fixed": 1} and r["restore_point"] and r["error"] == "", r
    assert r["installed"] == [{"n": KB["title"], "v": "5044277"}] and r["launcher"] == "gpo" and r["steps"][0]["ok"]
    c = g.calls[0]
    assert c["launcher"] == "gpo" and c["mode"] == "update" and c["running"] is None                                              # written merged with the machine's own start-up script, machine off
    assert c["ini"].decode().replace("\r\n", "\n") == f"[Startup]\n0CmdLine=backup.cmd\n0Parameters=/nightly\n1CmdLine=vmos-job-{c['jid']}.cmd\n1Parameters=\n"
    assert box.svc._mdoc(a)["report"]["os"]["ubr"] == FIX_UBR and nz(box.svc._mdoc(a)["report"]["os"]) and box.core.runtime.active is None and box.core.bay_hold is None
    lb = left_behind(box, a)
    assert lb["ps1"] == [] and lb["startup"] == [] and lb["ini"] == SCRIPTS                                                      # nothing of the job is left, the machine's own script is as it was
    assert any(s["kind"] == "pre-patch" for s in box.core.snapshots(a))
    ev = [e for e in box.core.audit.read(120) if e["event"] == "vuln.patch"]
    assert ev and ev[0]["how"] == "job" and ev[0]["ok"] and ev[0]["dry_run"] is False


def test_a_practice_run_asks_windows_what_it_would_install_and_installs_nothing(wbox, monkeypatch):
    box = wbox
    a = start(box)
    g = Guest(box, a, ["ok"])
    monkeypatch.setattr(box.svc, "_run_guest", g)
    j = box.run(lambda: box.svc.patch(ADM, [a], dry_run=True), timeout=300)
    assert j["state"] == "done" and j["title"].startswith("Practice run"), j
    r = j["result"]["machines"][0]
    assert r["ok"] and r["dry"] and r["results"] == [] and r["installed"] == [] and r["offered"][0]["kb"] == "5044277" and "Practice run" in r["note"] and "1 update" in r["note"], r
    assert r["restore_point"] is None and g.calls[0]["mode"] == "dryrun"                                                         # no restore point for a run that changes nothing
    assert j["result"].get("practice") and box.svc._mdoc(a)["report"]["os"]["ubr"] == 5122
    assert left_behind(box, a)["ps1"] == []
    lin = box.new("Alpha")
    box.run(lambda: box.svc.check("awake"))
    from vmos.vuln.service import VulnError
    with pytest.raises(VulnError, match="practice run"):
        box.svc.patch(ADM, [lin], dry_run=True)                                                                                  # a practice run is for Windows only


def test_when_windows_does_not_run_the_job_the_other_way_of_starting_it_is_tried_and_the_first_is_taken_away(wbox, monkeypatch):
    box = wbox
    a = start(box)
    g = Guest(box, a, ["silent", "ok"])
    monkeypatch.setattr(box.svc, "_run_guest", g)
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=400)
    r = j["result"]["machines"][0]
    assert j["state"] == "done" and r["ok"] and r["launcher"] == "service", r
    assert [c["launcher"] for c in g.calls] == ["gpo", "service"] and g.calls[0]["jid"] == g.calls[1]["jid"]
    assert g.calls[1]["ini"] == SCRIPTS                                                                                           # the first way was removed before the second was tried
    lb = left_behind(box, a)
    assert lb["ps1"] == [] and lb["ini"] == SCRIPTS
    sysh = offline.filesystems(box.core._store(a))[0]
    from vmos.vuln.hive import Hive
    assert Hive(*box.files(a).reader("/Windows/System32/config/SYSTEM")).open(r"ControlSet001\Services\VMOSJob") is None


def test_a_job_that_never_runs_either_way_changes_nothing_and_says_so(wbox, monkeypatch):
    box = wbox
    a = start(box)
    monkeypatch.setattr(box.svc, "_run_guest", Guest(box, a, ["silent", "silent"]))
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=400)
    r = j["result"]["machines"][0]
    assert not r["ok"] and "did not run the update job" in r["error"] and "nothing was installed" in r["error"], r
    assert box.svc._mdoc(a)["report"]["os"]["ubr"] == 5122 and left_behind(box, a)["ps1"] == [] and left_behind(box, a)["ini"] == SCRIPTS and box.core.bay_hold is None


def test_a_job_that_started_but_did_not_finish_is_not_started_a_second_time(wbox, monkeypatch):
    box = wbox
    a = start(box)
    g = Guest(box, a, ["stuck", "ok"])
    monkeypatch.setattr(box.svc, "_run_guest", g)
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=300)
    r = j["result"]["machines"][0]
    assert not r["ok"] and "started inside Windows but did not finish" in r["error"] and len(g.calls) == 1, r
    assert left_behind(box, a)["ps1"] == [] and left_behind(box, a)["ini"] == SCRIPTS


def test_an_update_that_windows_could_not_install_is_reported_with_what_windows_said(wbox, monkeypatch):
    box = wbox
    a = start(box)
    monkeypatch.setattr(box.svc, "_run_guest", Guest(box, a, ["fail"]))
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=300)
    r = j["result"]["machines"][0]
    assert not r["ok"] and "did not install" in r["error"] and r["failed"][0]["kb"] == "5044277" and nz(r["tally"]) == {"still": 1}, r


def test_the_real_wait_ends_when_windows_switches_itself_off_and_a_job_that_never_shows_up_is_asked_to_stop(wbox):
    box = wbox
    a = box.new_win("Web")
    box.rt.machines[a] = K.SimWindows()
    t = {"vid": a, "name": "Web"}
    jid = "0a1b2c3d"
    threading.Timer(0.8, box.rt.request_powerdown).start()                                                                      # Windows finishing and powering itself off
    job = {"log": [], "pct": 0}
    assert box.svc._run_guest(t, jid, job, {"text": ""}) == "off" and box.core.runtime.active is None
    box.svc.wait["job_start"] = 0.3                                                                                              # nothing ever writes a log: asked to shut down after the grace time
    assert box.svc._run_guest(t, jid, job, {"text": ""}) == "idle" and box.core.runtime.active is None
    assert [s for s in box.rt.starts if s[0] == a] == [(a, "boot"), (a, "boot")]
    store = box.core._store(a)                                                                                                    # a machine that is busy writing is not interrupted, even with no sign of the job
    threading.Timer(0.1, lambda: store.write(60 << 20, b"x" * (5 << 20))).start()
    threading.Timer(1.5, box.rt.request_powerdown).start()
    assert box.svc._run_guest(t, jid, job, {"text": ""}) == "off"


def test_the_way_of_starting_the_job_can_be_chosen_in_the_settings(box):
    assert box.svc.public_settings()["winjob_launcher"] == "auto"
    assert box.svc.save_settings(ADM, {"winjob_launcher": "service"})["winjob_launcher"] == "service"
    from vmos.vuln.service import VulnError
    with pytest.raises(VulnError):
        box.svc.save_settings(ADM, {"winjob_launcher": "magic"})
