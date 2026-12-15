"""Updating a switched-off Windows machine with nothing installed inside it: the job is written onto its disk, Windows runs it at the next start, and VMOS reads the result from the
disk. Real libguestfs on a real NTFS volume; the only thing pretended is Windows itself (a function that does what the job's script would do, by writing its result and the new
registry onto the disk)."""
import json
import os
import re
import subprocess
import threading
import time
from pathlib import Path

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


def result(jid, ok=True, error="", dry=False, installed=(), offered=(), failed=(), ubr=FIX_UBR, skipped=()):
    return json.dumps({"id": jid, "mode": "dryrun" if dry else "update", "dry": dry, "ok": ok, "error": error, "build": "17763", "ubr": ubr, "ubr0": 5122, "offered": list(offered), "skipped": list(skipped), "installed": list(installed),
                       "failed": list(failed), "hotfixes": [], "reboot_pending": False, "boots": 2, "cleaned": True, "started": "2026-12-10T10:00:00Z", "finished": "2026-12-10T10:50:00Z"}).encode()


KB = {"kb": "5044277", "title": "2026-12 Cumulative Update for Windows Server 2019 (KB5044277)", "size": 123456, "reboot": True, "cves": ["CVE-2024-0004"]}


class Guest:
    """Pretend Windows. mode: 'ok' (installs and writes the result), 'silent' (never runs the job), 'stuck' (starts it, never finishes), 'fail' (an update fails)."""
    def __init__(self, box, vid, plan, extra=()):
        self.box, self.vid, self.plan, self.calls, self.extra = box, vid, list(plan), [], list(extra)

    def __call__(self, t, jid, job, step):
        what = self.plan.pop(0) if self.plan else "silent"
        f = self.box.files(self.vid)
        script = f.read(f"/ProgramData/VMOS/job-{jid}.ps1")
        launcher = "service" if f.read(f"{winjob.STARTUP_DIR}/vmos-job-{jid}.cmd") is None else "gpo"
        skip = re.findall(r"'(\d+)'", (re.search(rb"\$Skip = @\((.*?)\)\r?\n", script) or [0, b""])[1].decode())                  # the KB numbers the job was told to leave out
        self.calls.append({"jid": jid, "launcher": launcher, "mode": "dryrun" if b"(mode dryrun)" in script else "update", "ini": f.read(winjob.SCRIPTS_INI), "running": self.box.core.runtime.active, "skip": skip})
        if what == "silent":
            return "idle"
        dry = b"(mode dryrun)" in script
        put(self.box, self.vid, f"/ProgramData/VMOS/job-{jid}.log", b"2026-12-10T10:00:00 start, boot 1, stage 1, mode update\r\n")
        if what == "stuck":
            return "late"
        if what == "fail":
            put(self.box, self.vid, f"/ProgramData/VMOS/job-{jid}.json", result(jid, ok=False, error="1 update(s) did not install.", failed=[{"kb": "5044277", "title": "x", "code": 4, "hresult": -2145124329}]))
            return "off"
        if what == "nonames":                                                                                              # Windows could not look up the update servers (the error from the screenshot)
            put(self.box, self.vid, f"/ProgramData/VMOS/job-{jid}.json", result(jid, ok=False, error="Windows Update could not be asked for updates: Exception from HRESULT: 0x8024402C"))
            return "off"
        left = [{"kb": x["kb"], "title": x["title"]} for x in [KB, *self.extra] if x["kb"] in skip]                                  # what the real job does: leave out what it was told to, install the rest
        offered = [x for x in [KB, *self.extra] if x["kb"] not in skip]
        put(self.box, self.vid, f"/ProgramData/VMOS/job-{jid}.json", result(jid, dry=dry, offered=offered, skipped=left, installed=[] if dry else [{"kb": x["kb"], "title": x["title"], "code": 2, "hresult": 0} for x in offered], ubr=5122 if dry else FIX_UBR))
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
    assert box.svc._get("winjobs", {}) == {}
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


OTHER = {"kb": "5044100", "title": "2026-12 .NET Framework update (KB5044100)", "size": 5000, "reboot": False, "cves": []}


def test_a_rejected_update_is_written_into_the_job_and_windows_leaves_it_out(wbox, monkeypatch):
    box = wbox
    a = start(box)
    assert {e["kb"] for e in box.svc.kb_issues()["issues"]} >= {"5044277", "5044100"}                                          # both are listed by the sites
    g = Guest(box, a, ["ok"], extra=[OTHER])
    monkeypatch.setattr(box.svc, "_run_guest", g)
    j = box.run(lambda: box.svc.patch(ADM, [a], kb_choices=[{"kb": "5044100", "reject": True}, {"kb": "5044277", "reject": False}]), timeout=300)
    assert j["state"] == "done", j
    r = j["result"]["machines"][0]
    assert g.calls[0]["skip"] == ["5044100"]                                                                                    # only the rejected one was written into the script
    assert r["ok"] and nz(r["tally"]) == {"fixed": 1} and r["installed"] == [{"n": KB["title"], "v": "5044277"}], r
    assert len(r["left_out"]) == 1 and r["left_out"][0]["kb"] == "5044100" and r["left_out"][0]["title"] == OTHER["title"] and r["left_out"][0]["cves"] == []
    assert [x["site"] for x in r["left_out"][0]["reasons"]] == ["AskWoody patch list"] and r["left_out"][0]["reasons"][0]["url"].startswith("https://www.askwoody.com/")      # why, where, and the link
    ev = [e for e in box.core.audit.read(200) if e["event"] in ("vuln.kb.reject", "vuln.kb.approve")]
    assert {(e["event"], e["kb"]) for e in ev} >= {("vuln.kb.reject", "5044100"), ("vuln.kb.approve", "5044277")}


def test_a_practice_run_shows_both_what_would_be_installed_and_what_would_be_left_out(wbox, monkeypatch):
    box = wbox
    a = start(box)
    box.svc.kb_decide(ADM, [{"kb": "5044100", "reject": True}])
    g = Guest(box, a, ["ok"], extra=[OTHER])
    monkeypatch.setattr(box.svc, "_run_guest", g)
    j = box.run(lambda: box.svc.patch(ADM, [a], dry_run=True), timeout=300)
    r = j["result"]["machines"][0]
    assert j["state"] == "done" and r["dry"] and g.calls[0]["skip"] == ["5044100"] and [x["kb"] for x in r["offered"]] == ["5044277"], r
    assert "would install 1 update and leave out 1 you rejected" in r["note"] and [x["kb"] for x in r["left_out"]] == ["5044100"]
    assert box.svc.kb_issues()["rejected"][0]["kb"] == "5044100"                                                                # a practice run does not undo the decision


def test_when_the_only_update_that_fixes_the_weakness_is_rejected_nothing_is_started(wbox, monkeypatch):
    box = wbox
    a = start(box)
    g = Guest(box, a, ["ok"])
    monkeypatch.setattr(box.svc, "_run_guest", g)
    box.svc.kb_decide(ADM, [{"kb": "5044277", "reject": True}])
    row = box.svc.plan_preview([a])["machines"][0]
    assert row["plan"]["kbs"] == [] and row["plan"]["held_kbs"] == ["5044277"] and row["plan"]["held_cves"] == ["CVE-2024-0004"] and row["plan"]["empty"], row
    assert "You rejected the update that fixes this (KB5044277)" in row["skip"]
    from vmos.vuln.service import VulnError
    with pytest.raises(VulnError, match="you rejected KB5044277"):
        box.svc.patch(ADM, [a])
    assert g.calls == [] and box.core.runtime.active is None                                                                    # the machine was not touched
    box.svc.kb_decide(ADM, [{"kb": "5044277", "reject": False}])
    assert box.svc.plan_preview([a])["machines"][0]["plan"]["kbs"] == ["5044277"]                                              # approving it puts it back in the plan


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


# ---------------------------------------------------------------------------------------------------------------------- a job that was cut off
def cut_off(box, a, jid="0a1b2c3d", launcher="gpo"):
    """What a service restart in the middle of a job leaves: the job's files and start-up entry on the disk, and the note that it is there."""
    t = next(x for x in box.svc.targets() if x["vid"] == a)
    items, ops = winjob.build(jid, "update", launcher, box.svc._job_existing(t))
    res = box.core.maint.write_files(a, items, ops=ops)
    assert all(r["status"] == "applied" for r in res), res
    put(box, a, f"/ProgramData/VMOS/job-{jid}.log", b"2026-12-10T10:00:00 start, boot 1, stage 1, mode update\r\n")
    put(box, a, f"/ProgramData/VMOS/job-{jid}.state.json", b"{}")
    box.svc._journal_add(jid, t)
    return t


def test_a_job_cut_off_by_a_restart_is_taken_off_the_disk_once_the_machine_is_off_and_its_log_is_kept(wbox):
    box = wbox
    a = start(box)
    cut_off(box, a)
    lb = left_behind(box, a)
    assert lb["ps1"] and lb["startup"] and b"vmos-job-0a1b2c3d" in lb["ini"], lb
    box.svc.tick()                                                                                                                # the scheduler's half-minute call
    j = box.wait(120)
    assert j["state"] == "done" and j["kind"] == "recover" and j["result"] == {"cleaned": 1}, j
    lb = left_behind(box, a)
    assert lb["ps1"] == [] and lb["startup"] == [] and lb["ini"] == SCRIPTS
    assert box.files(a).read("/ProgramData/VMOS/job-0a1b2c3d.log")                                                                # what it wrote is left for the person to read
    assert box.svc._get("winjobs", {}) == {} and box.core.bay_hold is None and box.svc.recover_jobs() is False
    assert any(e["event"] == "vuln.patch.recover" for e in box.core.audit.read(50))


def test_a_cut_off_job_is_left_alone_while_its_machine_is_awake_or_frozen_and_a_machine_that_is_gone_is_forgotten(wbox, monkeypatch):
    box = wbox
    a = start(box)
    cut_off(box, a)
    monkeypatch.setattr(box.core.maint, "cold", lambda vid: "awake")
    assert box.svc.recover_jobs() is False and list(box.svc._get("winjobs", {})) == [a]
    assert left_behind(box, a)["ps1"]
    monkeypatch.undo()
    box.svc._put("winjobs", {**box.svc._get("winjobs", {}), "gone": {"jid": "deadbeef", "name": "Old", "at": 0}})
    box.run(lambda: box.svc.recover_jobs(), timeout=300)                                                                         # it cleans the disk and reads it again: two real disk mounts
    assert box.svc._get("winjobs", {}) == {}


def test_a_clean_up_that_fails_is_tried_again_later_and_not_at_once(wbox, monkeypatch):
    box = wbox
    a = start(box)
    cut_off(box, a)
    real = box.svc._job_clean
    monkeypatch.setattr(box.svc, "_job_clean", lambda t, jid, job: False)
    j = box.run(lambda: box.svc.recover_jobs())
    assert j["state"] == "done" and j["result"] == {"cleaned": 0} and j["steps"][0]["state"] == "failed" and "Start menu" in j["steps"][0]["text"], j
    e = box.svc._get("winjobs", {})[a]
    assert e["tries"] == 1 and e["next"] > box.svc.now() + 1000
    assert box.svc.recover_jobs() is False                                                                                       # not again straight away
    monkeypatch.setattr(box.svc, "_job_clean", real)
    box.clock.advance(patching.RECOVER_RETRY + 5)
    j = box.run(lambda: box.svc.recover_jobs(), timeout=300)
    assert j["result"] == {"cleaned": 1} and box.svc._get("winjobs", {}) == {} and left_behind(box, a)["ps1"] == []


def test_the_next_update_also_takes_away_what_an_older_cut_off_job_left_and_replaces_its_start_up_entry(wbox, monkeypatch):
    box = wbox
    a = start(box)
    t = cut_off(box, a, jid="cafebabe")
    box.svc._journal_drop(a)                                                                                                       # the note was lost, only the files are there
    g = Guest(box, a, ["ok"])
    monkeypatch.setattr(box.svc, "_run_guest", g)
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=300)
    assert j["state"] == "done" and j["result"]["machines"][0]["ok"], j
    ini = g.calls[0]["ini"].decode().replace("\r\n", "\n")
    assert "cafebabe" not in ini and f"1CmdLine=vmos-job-{g.calls[0]['jid']}.cmd" in ini and "0CmdLine=backup.cmd" in ini, ini           # only one job entry at a time
    lb = left_behind(box, a)
    assert lb["ps1"] == [] and lb["startup"] == [] and lb["ini"] == SCRIPTS
    assert box.files(a).read("/ProgramData/VMOS/job-cafebabe.log")


# ---------------------------------------------------------------------------------------------------------------------- a disk that was not shut down completely
READ_ONLY = [{"status": "error", "detail": "upload: /ProgramData/VMOS/job-x.ps1: Read-only file system"}]


def test_a_windows_disk_that_was_not_shut_down_completely_is_settled_by_a_start_and_a_clean_shut_down_and_then_written(wbox, monkeypatch):
    box = wbox
    a = start(box)
    g = Guest(box, a, ["ok"])
    settles = []

    def run(t, jid, job, step, settle=False):
        if settle:
            settles.append(jid)
            return "idle"                                                                                                         # started, quiet, asked to shut down
        return g(t, jid, job, step)
    real, left = box.core.maint.write_files, [True]

    def write(vid, items, **kw):
        if left[0] and any(i["rel"].endswith(".ps1") for i in items):                                                              # the first time the job's script is written
            left[0] = False
            return READ_ONLY
        return real(vid, items, **kw)
    monkeypatch.setattr(box.svc, "_run_guest", run)
    monkeypatch.setattr(box.core.maint, "write_files", write)
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=300)
    r = j["result"]["machines"][0]
    assert j["state"] == "done" and r["ok"] and nz(r["tally"]) == {"fixed": 1}, r
    assert settles == ["00000000"] and len(g.calls) == 1 and left == [False]
    assert any("not shut down completely" in ln for ln in j["log"]) and box.svc._get("winjobs", {}) == {} and left_behind(box, a)["ps1"] == []


def test_a_disk_that_is_still_read_only_after_the_settling_start_says_what_to_do_and_installs_nothing(wbox, monkeypatch):
    box = wbox
    a = start(box)
    settles = []
    monkeypatch.setattr(box.svc, "_run_guest", lambda t, jid, job, step, settle=False: settles.append(settle) or "idle")
    monkeypatch.setattr(box.core.maint, "write_files", lambda vid, items, **kw: READ_ONLY)
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=300)
    r = j["result"]["machines"][0]
    assert not r["ok"] and "still marked as not shut down completely" in r["error"] and "Start menu" in r["error"] and "Nothing was installed" in r["error"], r
    assert settles == [True]                                                                                                       # one settling start, not a loop
    assert a in box.svc._get("winjobs", {})                                                                                        # what may be on the disk is cleaned up as soon as it can be written


def test_a_machine_killed_from_outside_in_the_middle_of_the_job_is_not_taken_for_one_that_finished(wbox):
    from vmos.vuln.service import VulnError
    box = wbox
    a = box.new_win("Web")
    box.rt.machines[a] = K.SimWindows()
    t = {"vid": a, "name": "Web"}
    box.rt.exit_code = -9                                                                                                        # the kernel's out-of-memory killer
    threading.Timer(0.8, box.rt.request_powerdown).start()
    with pytest.raises(VulnError) as e:
        box.svc._run_guest(t, "0a1b2c3d", {"log": [], "pct": 0}, {"text": ""})
    assert "killed from outside" in str(e.value) and "ran out of memory" in str(e.value) and "signal 9" in str(e.value)
    assert any(r["event"] == "vm.killed" and r.get("signal") == 9 for r in box.core.audit.read(50))
    box.rt.exit_code, box.rt._down = 0, False                                                                                    # a normal shut down is still a normal shut down
    threading.Timer(0.8, box.rt.request_powerdown).start()
    assert box.svc._run_guest(t, "0a1b2c3d", {"log": [], "pct": 0}, {"text": ""}) == "off"


def test_the_service_unit_has_no_comment_on_a_directive_line_and_keeps_running_when_a_machine_is_killed():
    lines = (Path(__file__).resolve().parent.parent / "deploy" / "vmos.service").read_text().splitlines()
    assert not [l for l in lines if "#" in l and not l.lstrip().startswith("#")]                                                 # systemd reads such a "comment" as more unit names
    assert "OOMPolicy=continue" in lines


def test_an_update_that_the_servers_memory_cannot_carry_is_refused_before_anything_is_changed(wbox, monkeypatch):
    box = wbox
    a = start(box)
    ran = []
    monkeypatch.setattr(box.svc, "_run_guest", lambda *x, **k: ran.append(1) or "off")
    monkeypatch.setattr(box.core, "_meminfo", lambda: (8 << 30, 1 << 30))                                                         # 8 GB server with 1 GB free; the machine has 2 GB
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=300)
    r = j["result"]["machines"][0]
    assert not r["ok"] and "1.0 GB of free memory" in r["error"] and "needs 2.0 GB" in r["error"] and "Nothing was changed" in r["error"], r
    assert ran == [] and not any(s["kind"] == "pre-patch" for s in box.core.snapshots(a)) and box.svc._get("winjobs", {}) == {} and left_behind(box, a)["ps1"] == []


def test_name_servers_that_do_not_answer_stop_the_patch_before_the_machine_is_touched(wbox, monkeypatch):
    box = wbox
    a = start(box)
    ran = []
    monkeypatch.setattr(box.svc, "_run_guest", lambda *x, **k: ran.append(1) or "off")
    asked = []
    monkeypatch.setattr(box.svc, "dns_probe", lambda servers: asked.append(list(servers)) or [{"server": s, "ok": False, "detail": "no answer"} for s in servers])
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=300)
    r = j["result"]["machines"][0]
    assert not r["ok"] and "Nothing was changed" in r["error"] and "name servers" in r["error"] and "9.9.9.9 (no answer)" in r["error"] and "Name servers machines use" in r["error"] and "Overview" in r["error"], r
    assert asked and "9.9.9.9" in asked[0]
    assert ran == [] and not any(s["kind"] == "pre-patch" for s in box.core.snapshots(a)) and box.svc._get("winjobs", {}) == {} and left_behind(box, a)["ps1"] == []


def test_one_name_server_that_answers_is_enough_and_a_practice_run_is_checked_too(wbox, monkeypatch):
    box = wbox
    a = start(box)
    g = Guest(box, a, ["ok", "ok"])
    monkeypatch.setattr(box.svc, "_run_guest", g)
    monkeypatch.setattr(box.svc, "dns_probe", lambda servers: [{"server": servers[0], "ok": False, "detail": "no answer"}, {"server": servers[1], "ok": True, "detail": "answered"}])
    j = box.run(lambda: box.svc.patch(ADM, [a], dry_run=True), timeout=300)
    assert j["state"] == "done" and j["result"]["machines"][0]["ok"] and g.calls, j
    monkeypatch.setattr(box.svc, "dns_probe", lambda servers: [{"server": s, "ok": False, "detail": "no answer"} for s in servers])
    n = len(g.calls)
    j = box.run(lambda: box.svc.patch(ADM, [a], dry_run=True), timeout=300)
    assert not j["result"]["machines"][0]["ok"] and len(g.calls) == n


def test_the_error_windows_gave_inside_the_machine_is_explained_in_plain_words(wbox, monkeypatch):
    box = wbox
    a = start(box)
    monkeypatch.setattr(box.svc, "_run_guest", Guest(box, a, ["nonames"]))
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=300)
    r = j["result"]["machines"][0]
    assert not r["ok"] and "look up the names of the update servers" in r["error"] and "nothing was installed" in r["error"] and "nslookup download.windowsupdate.com 9.9.9.9" in r["error"] and "0x8024402C" in r["error"], r


# ---------------------------------------------------------------------------------------------------------------------- a machine that is slow, or still busy
def slow_box(box, soft, most):
    box.svc.wait = {"patch": soft, "patch_max": most, "settle": 6, "job_start": 100}


def busy_writes(store, at=0.1):
    threading.Timer(at, lambda: store.write(60 << 20, b"x" * (5 << 20))).start()                                                 # Windows writing its updates to the disk


def test_a_machine_that_is_still_writing_to_its_disk_is_given_more_time_than_the_usual_limit(wbox):
    box = wbox
    a = box.new_win("Web")
    box.rt.machines[a] = K.SimWindows()
    slow_box(box, 1.0, 3.0)
    busy_writes(box.core._store(a))
    threading.Timer(2.0, box.rt.request_powerdown).start()                                                                       # it finishes after the usual limit, before the long one
    asked = []
    real = box.core.shutdown_active
    box.core.shutdown_active = lambda *x, **k: asked.append(1) or real(*x, **k)
    t0 = time.time()
    job, step = {"log": [], "pct": 0}, {"text": ""}
    assert box.svc._run_guest({"vid": a, "name": "Web"}, "0a1b2c3d", job, step) == "off"
    assert time.time() - t0 >= 1.9 and asked == [] and box.core.runtime.active is None
    assert len([x for x in job["log"] if "installing its updates inside" in x]) == 1, job["log"]                                 # the screen's line is renewed every second, the log is not flooded
    assert "GB written" not in step["text"] and "min" in step["text"]                                                          # 5 MB is too little to be worth a line about gigabytes


def test_a_machine_that_is_still_busy_after_the_long_limit_is_left_running_and_never_cut_off_or_frozen(wbox):
    box = wbox
    a = box.new_win("Web")
    box.rt.machines[a] = K.SimWindows()
    slow_box(box, 1.0, 1.6)
    busy_writes(box.core._store(a))
    asked = []
    box.core.shutdown_active = lambda *x, **k: asked.append(1)
    job = {"log": [], "pct": 0}
    step = {"text": ""}
    assert box.svc._run_guest({"vid": a, "name": "Web"}, "0a1b2c3d", job, step) == "running"
    assert box.core.runtime.active == a and asked == [] and box.rt._down is False
    assert "installing its updates inside" in step["text"] and "min" in step["text"]


def test_a_quiet_machine_past_the_usual_limit_is_asked_to_shut_down_and_one_that_ignores_it_is_left_running(wbox):
    box = wbox
    a = box.new_win("Web")
    box.rt.machines[a] = K.SimWindows()
    slow_box(box, 0.5, 1.5)
    t = {"vid": a, "name": "Web"}
    assert box.svc._run_guest(t, "0a1b2c3d", {"log": [], "pct": 0}, {"text": ""}) == "late" and box.core.runtime.active is None
    box.rt._down = False

    def deaf(*x, **k):
        raise VMOSError("The machine did not shut down in time.")
    box.core.shutdown_active = deaf
    assert box.svc._run_guest(t, "0a1b2c3d", {"log": [], "pct": 0}, {"text": ""}) == "running" and box.core.runtime.active == a


def test_a_machine_still_updating_when_vmos_stops_waiting_is_not_frozen_and_is_read_again_by_itself_when_it_is_off(wbox, monkeypatch):
    box = wbox
    a = start(box)
    box.rt.machines[a] = K.SimWindows()
    started = []

    def still_busy(t, jid, job, step, settle=False):
        put(box, a, f"/ProgramData/VMOS/job-{jid}.log", b"2026-12-10T10:00:00 start, boot 1, stage 1, mode update\r\n")
        box.core.open_vm(t["vid"], _hold_ok=True)
        started.append(jid)
        return "running"
    monkeypatch.setattr(box.svc, "_run_guest", still_busy)
    settled = []
    real_settle = box.svc._settle
    monkeypatch.setattr(box.svc, "_settle", lambda *x, **k: settled.append(1) or real_settle(*x, **k))
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=300)
    r = j["result"]["machines"][0]
    assert not r["ok"] and r["running"] and "still installing its updates" in r["error"] and "Nothing was cut off" in r["error"] and "still shown as open" in r["error"], r
    assert settled == [] and box.core.runtime.active == a and r["restarted"] is False                                           # not frozen, not switched off, not started a second time
    assert list(box.svc._get("winjobs", {})) == [a]                                                                             # the job is noted: it is taken off the disk when the machine is off
    assert box.svc.recover_jobs() is False                                                                                      # not while it is still on
    box.rt.request_powerdown()                                                                                                  # Windows finishes, and switches itself off; the new build is on its disk
    box.core.reap()
    assert box.core.runtime.active is None
    put(box, a, "/Windows/System32/config/SOFTWARE", software(FIX_UBR))
    j = box.run(lambda: box.svc.recover_jobs(), timeout=300)
    assert j["state"] == "done" and j["result"] == {"cleaned": 1}, j
    assert box.svc._get("winjobs", {}) == {} and left_behind(box, a)["ps1"] == [] and left_behind(box, a)["ini"] == SCRIPTS
    assert box.svc._mdoc(a)["report"]["os"]["ubr"] == FIX_UBR                                                                   # the page tells the truth without another check
    assert any(e["event"] == "vuln.patch.reread" and e.get("vm") == a for e in box.core.audit.read(80))


def test_the_scheduler_notices_a_machine_that_switched_itself_off_while_a_job_is_noted(wbox, monkeypatch):
    box = wbox
    a = start(box)
    reaped, me = [], threading.get_ident()
    monkeypatch.setattr(box.core, "reap", lambda: reaped.append(1) if threading.get_ident() == me else None)             # the server's own threads call it too: count this call only
    box.svc.tick()
    assert reaped == []                                                                                                         # nothing noted: no extra work
    cut_off(box, a)
    monkeypatch.setattr(box.core.maint, "cold", lambda vid: "awake")
    box.svc.tick()
    assert reaped == [1]


def test_how_long_windows_took_is_told_in_one_plain_sentence_from_the_jobs_own_log():
    log = ("2026-12-10T10:00:00 start, boot 1, stage 1, mode update\r\n2026-12-10T10:02:00 Windows Update offers 3 update(s)\r\n2026-12-10T10:11:00 download result 2\r\n"
           "2026-12-10T10:25:00 install result 2, restart needed: True\r\n2026-12-10T11:52:00 finished ok=True\r\n")
    res = {"started": "2026-12-10T10:00:00Z", "finished": "2026-12-10T11:52:00Z"}
    s = winjob.timing(log, res)
    assert s == "Windows took 1 h 52 min in all: looking for updates 2 min, downloading 9 min, installing 14 min, restarting and finishing off 1 h 27 min.", s
    assert winjob.timing("", res) == "Windows took 1 h 52 min in all."                                                           # no log: the total alone
    assert winjob.timing(log, None).startswith("Windows took 1 h 52 min in all: ")                                              # no result: the log's first and last lines
    assert winjob.timing("", None) == "" and winjob.timing("garbage", {"started": "x", "finished": "y"}) == ""
    assert winjob.timing("", {"started": "2026-12-10T11:00:00Z", "finished": "2026-12-10T10:00:00Z"}) == ""                    # a clock that went backwards says nothing


def test_the_time_windows_took_is_in_the_result_and_the_results_window(wbox, monkeypatch):
    box = wbox
    a = start(box)
    monkeypatch.setattr(box.svc, "_run_guest", Guest(box, a, ["ok"]))
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=300)
    r = j["result"]["machines"][0]
    assert r["ok"] and r["timing"] == "Windows took 50 min in all.", r                                                         # the stub's log has a start line only; the result has both times
    src = (Path(__file__).resolve().parent.parent / "vmos/static/js/views/vpatch.js").read_text()
    assert "r.timing" in src


def test_a_server_without_hardware_virtualization_says_so_before_windows_starts_and_a_fast_one_says_nothing(wbox, monkeypatch):
    import types
    real_os = patching.os
    fake = lambda kvm: types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: kvm), access=lambda p, m: kvm, R_OK=4, W_OK=2)      # noqa: E731
    monkeypatch.setattr(patching, "os", fake(False))
    slow = patching.PatchMixin._slow_note(None)
    monkeypatch.setattr(patching, "os", fake(True))
    assert patching.PatchMixin._slow_note(None) == "" and "Slow mode" in slow and "several hours" in slow and "keeps waiting" in slow
    monkeypatch.setattr(patching, "os", real_os)
    box = wbox
    a = start(box)
    monkeypatch.setattr(box.svc, "_slow_note", lambda: slow)
    monkeypatch.setattr(box.svc, "_run_guest", Guest(box, a, ["ok"]))
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=300)
    r = j["result"]["machines"][0]
    assert r["ok"] and r["slow"] is True and slow in j["log"], r
