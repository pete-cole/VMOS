"""The Windows update job: what is written onto a switched-off Windows disk, how it is merged with what is already there, how it is taken away again, and how the
result is read back. The text parts are plain unit tests; the disk parts use real libguestfs on a real NTFS volume (skipped where it is not installed)."""
import os
import re
import shutil
import subprocess

import pytest

import hivekit
from test_maint import M, NEEDS, world  # noqa: F401  (the fixture that starts a disk server and a vault)
from vmos import winjob
from vmos.vuln import offline
from vmos.vuln.hive import Hive

JID = "0a1b2c3d"


# ------------------------------------------------------------------------------------------------------------------ text
def test_the_job_script_is_fixed_text_with_only_a_checked_number_and_mode_filled_in():
    s = winjob.script(JID, "update").decode("utf-8-sig")
    assert s.startswith("# VMOS update job 0a1b2c3d (mode update).") and "$Id = '0a1b2c3d'" in s and "$Mode = 'update'" in s and "__" not in s
    assert "\r\n" in s and "\n" not in s.replace("\r\n", "")                                                     # Windows line endings throughout
    dry = winjob.script(JID, "dryrun").decode("utf-8-sig")
    diff = [a for a, b in zip(dry.split("\r\n"), s.split("\r\n")) if a != b]
    assert "$Mode = 'dryrun'" in dry and len(dry.split("\r\n")) == len(s.split("\r\n")) and diff == ["# VMOS update job 0a1b2c3d (mode dryrun).", "$Mode = 'dryrun'"]       # only the mode word differs
    for bad in ("0A1B2C3D", "0a1b2c3", "0a1b2c3d0", "'; Remove-Item C:\\ -Recurse; '", "../../x", ""):
        with pytest.raises(ValueError):
            winjob.script(bad, "update")
    with pytest.raises(ValueError):
        winjob.script(JID, "update'; calc; '")
    assert re.search(r"Microsoft\.Update\.Session", s) and "AutoSelectOnWebSites" in s and "shutdown.exe /s" in s                      # asks Windows Update, then switches the machine off


def test_the_updates_to_leave_out_are_written_into_the_script_as_plain_digits_and_nothing_else():
    none = winjob.script(JID, "update").decode("utf-8-sig")
    assert "$Skip = @()\r\n" in none
    s = winjob.script(JID, "update", ["5044277", "5044100", "5044277"]).decode("utf-8-sig")
    assert "$Skip = @('5044100','5044277')\r\n" in s and "__" not in s                                                    # sorted, once each, quoted digits
    only = [a for a, b in zip(s.split("\r\n"), none.split("\r\n")) if a != b]
    assert only == ["$Skip = @('5044100','5044277')"]                                                                   # that is the only line that differs
    for bad in (["5044277'; calc; '"], ["abc"], ["12345"], ["123456789"], ["5044277\r\nRemove-Item C:\\ -Recurse"], ["$(calc)"], [""], ["5044277", "x"], [str(n) for n in range(100000, 100201)]):
        with pytest.raises(ValueError):
            winjob.script(JID, "update", bad)
    assert len(winjob.script(JID, "update", [str(n) for n in range(100000, 100200)])) > len(none)                              # two hundred are fine
    items, ops = winjob.build(JID, "update", "service", None, ["5044277"])
    assert b"$Skip = @('5044277')" in items[0]["data"] and b"$Skip = @()" not in items[0]["data"]
    with pytest.raises(ValueError):
        winjob.build(JID, "update", "gpo", {}, ["x'; calc"])


def test_the_job_leaves_out_an_offered_update_whose_kb_is_in_the_list_and_says_so_in_its_result():
    s = winjob.script(JID, "update", ["5044277"]).decode("utf-8-sig").replace("\r\n", "\n")
    get = s[s.index("function Get-Offered"):s.index("$st = $null")]
    assert get.index("AutoSelectOnWebSites") < get.index("$Skip -contains") < get.index("[void]$coll.Add($u)")             # only an update that would have been installed is left out, and before it is collected
    assert "foreach ($k in $u.KBArticleIDs)" in get and "$left += [pscustomobject]@{ kb = [string]$hit[0]; title = [string]$u.Title }; continue" in get and "skipped = $left" in get
    assert "$st.skipped = @($o.skipped)" in s and "skipped = @($st.skipped)" in s and "skipped = @();" in s                      # kept in the state, and written to the result
    stage = s[s.index("if ([int]$st.stage -eq 1)"):s.index("foreach ($u in $o.coll) { if (-not $u.EulaAccepted)")]
    assert "@($o.rows).Count -eq 0" in stage and "$Mode -eq 'dryrun'" in stage                                              # nothing left to install: the job finishes without installing, in either mode
    assert winjob.parse_result(b'{"id": "0a1b2c3d", "skipped": [{"kb": "5044277", "title": "x"}, {"kb": "<b>", "title": "y"}]}')["skipped"][0]["kb"] == "5044277"
    assert winjob.parse_result(b'{"id": "0a1b2c3d", "skipped": [{"kb": "<b>1</b>", "title": "y"}]}')["skipped"][0]["kb"] == "1"      # a number is only digits
    assert winjob.parse_result(b'{"id": "0a1b2c3d"}')["skipped"] == [] and winjob.parse_result(b'{"id": "0a1b2c3d", "skipped": "no"}')["skipped"] == []


def test_the_start_command_only_creates_and_runs_a_one_time_task_for_that_job():
    c = winjob.start_cmd(JID).decode("ascii")
    assert "job-0a1b2c3d.ps1" in c and "schtasks.exe /create /tn VMOSJob /ru SYSTEM" in c and "/sc onstart" in c and "\r\n" in c and "__" not in c
    assert c.count("powershell.exe") == 1 and "/f " in c and "/query" not in c                                    # always replaces a task left by an interrupted earlier job
    with pytest.raises(ValueError):
        winjob.start_cmd("zzzzzzzz")


def test_a_new_scripts_ini_is_made_and_an_existing_one_keeps_what_it_had():
    new = winjob.add_to_scripts_ini(None, JID).decode("ascii")
    assert new == "[Startup]\r\n0CmdLine=vmos-job-0a1b2c3d.cmd\r\n0Parameters=\r\n"
    old = b"[Startup]\r\n0CmdLine=backup.cmd\r\n0Parameters=/nightly\r\n1CmdLine=other.ps1\r\n1Parameters=\r\n\r\n[Shutdown]\r\n0CmdLine=bye.cmd\r\n0Parameters=\r\n"
    merged = winjob.add_to_scripts_ini(old, JID).decode("ascii")
    assert merged.index("2CmdLine=vmos-job-0a1b2c3d.cmd") < merged.index("[Shutdown]") and "0CmdLine=backup.cmd" in merged and "0CmdLine=bye.cmd" in merged
    assert winjob.add_to_scripts_ini(winjob.add_to_scripts_ini(old, "11111111"), JID).decode("ascii").count("vmos-job-") == 1        # a job that was never cleaned up is replaced, not piled up
    left = winjob.remove_from_scripts_ini(merged.encode("ascii"), JID).decode("ascii")
    assert "vmos-job" not in left and left.replace("\r\n", "\n").strip() == old.decode("ascii").replace("\r\n", "\n").strip()
    assert winjob.remove_from_scripts_ini(new.encode("ascii"), JID) is None                                       # nothing else in it: the file can go
    u16 = "[Startup]\r\n0CmdLine=x.cmd\r\n0Parameters=\r\n".encode("utf-16")
    again = winjob.add_to_scripts_ini(u16, JID)
    assert again[:2] in (b"\xff\xfe", b"\xfe\xff") and "1CmdLine=vmos-job-0a1b2c3d.cmd" in again.decode("utf-16")                # a UTF-16 file stays UTF-16


def test_gpt_ini_says_the_start_up_scripts_changed_and_keeps_everything_else():
    first = winjob.gpt_ini(None).decode("ascii")
    assert first.startswith("[General]") and winjob.SCRIPTS_CSE in first and "Version=1" in first
    old = b"[General]\r\ngPCMachineExtensionNames=[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]\r\nVersion=131075\r\nOther=1\r\n"
    new = winjob.gpt_ini(old).decode("ascii")
    assert "{35378EAC-683F-11D2-A89A-00C04FBBCFA2}" in new and winjob.SCRIPTS_CSE in new and "Other=1" in new
    assert "Version=131076" in new                                                                               # the computer half (3) went up; the user half (2) is left alone
    assert winjob.gpt_ini(new.encode("ascii")).decode("ascii").count(winjob.SCRIPTS_CSE) == 1                      # not added twice
    assert "Version=65535" in winjob.gpt_ini(b"[General]\r\nVersion=65534\r\n").decode("ascii") and "Version=1\r" in winjob.gpt_ini(b"[General]\r\nVersion=65535\r\n").decode("ascii")


def test_what_is_written_for_each_way_of_starting_the_job():
    items, ops = winjob.build(JID, "update", "gpo", {"scripts.ini": None, "gpt.ini": None})
    rels = [i["rel"] for i in items]
    assert ops == [] and "/ProgramData/VMOS/job-0a1b2c3d.ps1" in rels and "/Windows/System32/GroupPolicy/Machine/Scripts/scripts.ini" in rels and "/Windows/System32/GroupPolicy/gpt.ini" in rels
    assert "/Windows/System32/GroupPolicy/Machine/Scripts/Startup/vmos-job-0a1b2c3d.cmd" in rels and all(i["kind"] == "inbox" and isinstance(i["data"], bytes) for i in items)
    items, ops = winjob.build(JID, "dryrun", "service")
    assert [i["rel"] for i in items] == ["/ProgramData/VMOS/job-0a1b2c3d.ps1", "/ProgramData/VMOS/job-0a1b2c3d-start.cmd"]
    assert ops[0]["op"] == "reg_set" and ops[0]["hive"] == "SYSTEM" and ops[0]["path"] == ["CurrentControlSet", "Services", "VMOSJob"]
    vals = {v["name"]: v for v in ops[0]["values"]}
    assert vals["Start"]["value"] == 2 and vals["Type"]["value"] == 0x10 and vals["ImagePath"]["value"].endswith("job-0a1b2c3d-start.cmd") and vals["ObjectName"]["value"] == "LocalSystem"
    with pytest.raises(ValueError):
        winjob.build(JID, "update", "something-else")


def test_the_result_is_checked_before_it_is_believed():
    good = (b'\xef\xbb\xbf{"id":"0a1b2c3d","mode":"update","dry":false,"ok":true,"error":"","build":"26100","ubr":33650,"ubr0":32230,'
            b'"offered":[{"kb":"KB5099999","title":"Cumulative Update","size":123,"reboot":true,"cves":["CVE-2026-1234","not a cve"]}],'
            b'"installed":{"kb":"5099999","title":"Cumulative Update","code":2,"hresult":0},"failed":[],"reboot_pending":false,"boots":2,"cleaned":true,"started":"s","finished":"f"}')
    r = winjob.parse_result(good)
    assert r["ok"] and r["ubr"] == 33650 and r["ubr0"] == 32230 and r["offered"][0]["kb"] == "5099999" and r["offered"][0]["cves"] == ["CVE-2026-1234"]
    assert r["installed"][0]["code"] == 2 and r["failed"] == [] and r["boots"] == 2 and r["cleaned"]                       # one object where PowerShell wrote a list of one
    for junk in (None, b"", b"not json", b"[1,2]", b'{"id":"nope"}', b'{"ok":true}'):
        assert winjob.parse_result(junk) is None


def test_taking_the_job_away_again_names_only_its_own_files_and_leaves_other_scripts():
    both = winjob.add_to_scripts_ini(b"[Startup]\r\n0CmdLine=keep.cmd\r\n0Parameters=\r\n", JID)
    items, ops = winjob.cleanup(JID, both)
    assert len(items) == 1 and items[0]["rel"] == winjob.SCRIPTS_INI and b"keep.cmd" in items[0]["data"] and b"vmos-job" not in items[0]["data"]
    assert {o["rel"] for o in ops if o["op"] == "remove"} == {"/ProgramData/VMOS/job-0a1b2c3d.ps1", "/ProgramData/VMOS/job-0a1b2c3d-start.cmd", "/ProgramData/VMOS/job-0a1b2c3d.state.json",
                                                            "/Windows/System32/GroupPolicy/Machine/Scripts/Startup/vmos-job-0a1b2c3d.cmd"}
    assert any(o["op"] == "reg_delete" and o["path"][-1] == "VMOSJob" for o in ops)
    items, ops = winjob.cleanup(JID, winjob.add_to_scripts_ini(None, JID))
    assert items == [] and {"op": "remove", "rel": winjob.SCRIPTS_INI} in ops                                        # ours was the only entry: the file goes
    items, ops = winjob.cleanup(JID, b"[Startup]\r\n0CmdLine=keep.cmd\r\n")
    assert items == [] and not any(o.get("rel") == winjob.SCRIPTS_INI for o in ops)                                  # a file that never had ours is not touched


# ------------------------------------------------------------------------------------------------------------------ a real NTFS disk
@pytest.fixture(scope="module")
def win(world):  # noqa: F811
    tmp = world.tmp
    img = tmp / "winjob.img"
    subprocess.run(["truncate", "-s", "96M", img], check=True)
    soft = tmp / "SOFTWARE"
    soft.write_bytes(hivekit.build({"Microsoft": {"Windows NT": {"CurrentVersion": {"@values": {"ProductName": "Windows Server 2025 Standard", "CurrentBuildNumber": "26100", "UBR": 32230}}}}}))
    system = tmp / "SYSTEM"
    b = hivekit.Builder()
    b.depth_kinds = ("lh", "lh", "lh")                                                                            # the kind of key list real Windows files use (hivex can remove a key from those)
    system.write_bytes(b.build({"Select": {"@values": {"Current": 2, "Default": 2}}, "ControlSet001": {"Services": {"Old": {"@values": {"Start": 4}}}},
                                "ControlSet002": {"Services": {"Spooler": {"@values": {"Start": 2, "ImagePath": "spoolsv.exe"}}}}}))
    ini = tmp / "scripts.ini"
    ini.write_bytes(b"[Startup]\r\n0CmdLine=backup.cmd\r\n0Parameters=/nightly\r\n")
    script = tmp / "win.gfs"
    script.write_text(f"run\npart-disk /dev/sda gpt\nmkfs ntfs /dev/sda1\nmount /dev/sda1 /\nmkdir-p /Windows/System32/config\nupload {soft} /Windows/System32/config/SOFTWARE\n"
                      f"upload {system} /Windows/System32/config/SYSTEM\nmkdir-p /Windows/System32/GroupPolicy/Machine/Scripts/Startup\nupload {ini} /Windows/System32/GroupPolicy/Machine/Scripts/scripts.ini\n"
                      "mkdir-p /ProgramData\n")
    r = subprocess.run(["guestfish", "-a", str(img), "-f", str(script)], capture_output=True, text=True, env=dict(os.environ, LIBGUESTFS_BACKEND="direct"), timeout=180)
    if r.returncode != 0:
        pytest.skip("this host's libguestfs cannot make an NTFS volume: " + r.stderr[-200:])
    world.core.add("winjob", img, 96 << 20)
    return world


def disk(win):
    fs = offline.filesystems(win.core.stores["winjob"])
    return next(f for f in fs if f.exists(offline.HIVE))


def service_values(win):
    f = disk(win)
    rd = f.reader("/Windows/System32/config/SYSTEM")
    k = Hive(*rd).open(r"ControlSet002\Services\VMOSJob")
    return None if k is None else k.values()


def test_the_job_is_written_onto_the_disk_merged_with_the_scripts_already_there_and_taken_away_again(win):
    f = disk(win)
    ex = {"scripts.ini": f.read(winjob.SCRIPTS_INI), "gpt.ini": f.read(winjob.GPT_INI)}
    assert ex["scripts.ini"].startswith(b"[Startup]") and ex["gpt.ini"] is None
    items, ops = winjob.build(JID, "dryrun", "gpo", ex)
    res = win.m.write_files("winjob", items, ops=ops)
    assert [r["status"] for r in res] == ["applied"] * len(items), res
    f = disk(win)
    assert f.read("/programdata/vmos/JOB-0A1B2C3D.PS1").startswith(b"\xef\xbb\xbf# VMOS update job 0a1b2c3d")                 # names match without regard to case
    ini = f.read(winjob.SCRIPTS_INI).decode("ascii")
    assert "0CmdLine=backup.cmd" in ini and "1CmdLine=vmos-job-0a1b2c3d.cmd" in ini
    assert f.read(f"{winjob.STARTUP_DIR}/vmos-job-{JID}.cmd") == winjob.start_cmd(JID) and winjob.SCRIPTS_CSE.encode() in f.read(winjob.GPT_INI)
    items, ops = winjob.cleanup(JID, f.read(winjob.SCRIPTS_INI))
    res = win.m.write_files("winjob", items, ops=ops)
    assert all(r["status"] == "applied" for r in res), res
    f = disk(win)
    assert f.read(winjob.SCRIPTS_INI).decode("ascii") == "[Startup]\r\n0CmdLine=backup.cmd\r\n0Parameters=/nightly\r\n"
    assert not f.exists("/ProgramData/VMOS/job-0a1b2c3d.ps1") and not f.exists(f"{winjob.STARTUP_DIR}/vmos-job-{JID}.cmd")


def test_the_service_entry_goes_into_the_control_set_the_machine_starts_from_and_comes_out_again(win):
    assert service_values(win) is None
    items, ops = winjob.build(JID, "update", "service")
    res = win.m.write_files("winjob", items, ops=ops)
    assert all(r["status"] == "applied" for r in res), res
    v = service_values(win)
    assert v["Start"] == 2 and v["Type"] == 0x10 and v["ErrorControl"] == 1 and v["ObjectName"] == "LocalSystem"
    assert v["ImagePath"] == r"%SystemRoot%\System32\cmd.exe /c C:\ProgramData\VMOS\job-0a1b2c3d-start.cmd"
    assert Hive(*disk(win).reader("/Windows/System32/config/SYSTEM")).open(r"ControlSet001\Services\VMOSJob") is None             # not the other control set
    other = Hive(*disk(win).reader("/Windows/System32/config/SYSTEM")).open(r"ControlSet002\Services\Spooler").values()
    assert other["ImagePath"] == "spoolsv.exe"                                                                    # what was there is untouched
    items, ops = winjob.cleanup(JID, None)
    res = win.m.write_files("winjob", items, ops=ops)
    assert all(r["status"] == "applied" for r in res), res
    assert service_values(win) is None
    assert offline.read_machine(win.core.stores["winjob"])["os"]["build"] == 26100                                 # the machine still reads as the same Windows


def test_a_registry_or_file_change_that_is_not_allowed_is_refused_and_the_rest_still_happens(win):
    ops = [{"op": "reg_set", "hive": "SAM", "path": ["A"], "values": []}, {"op": "reg_set", "hive": "SYSTEM", "path": ["Services", "a\\b"], "values": []}, {"op": "remove", "rel": "../../etc/passwd"},
           {"op": "remove", "rel": "/ProgramData/not-there.txt"}, {"op": "frobnicate"}]
    res = win.m.write_files("winjob", [], ops=ops)
    assert [r["status"] for r in res] == ["error", "error", "error", "applied", "error"], res
    assert res[3]["detail"] == "absent"


def test_what_an_interrupted_earlier_job_left_behind_is_found_by_exact_name_and_nothing_else():
    ops = winjob.stale_ops(["job-11112222.ps1", "JOB-11112222-start.cmd", "job-11112222.state.json", "job-11112222.json", "job-11112222.log", "job-0a1b2c3d.ps1", "job-zzzzzzzz.ps1", "notes.txt", "job-11112222.ps1.bak"],
                           ["vmos-job-11112222.cmd", "vmos-job-0a1b2c3d.cmd", "backup.cmd", "vmos-job-1.cmd"], keep=JID)
    assert [o["rel"] for o in ops] == ["/ProgramData/VMOS/job-11112222.ps1", "/ProgramData/VMOS/JOB-11112222-start.cmd", "/ProgramData/VMOS/job-11112222.state.json", f"{winjob.STARTUP_DIR}/vmos-job-11112222.cmd"]
    assert winjob.stale_ops(None, None) == [] and len(winjob.stale_ops(["job-0a1b2c3d.ps1"], [])) == 1               # with no job to keep, every job number counts
