"""The Jobs manager: schedule-due logic, enabling/disabling and running the built-in jobs, and (with a fake SSH transport and subprocess
runner, so no real network, Kali VM or asyncssh server is needed) the Outside-In Pen Test job's one-time connection setup and its run.
The two always-on jobs just call core's own existing maintenance (already tested in test_index_maintenance.py and test_backups.py) -- this
file only checks that Jobs schedules, gates and records them correctly. The web API is tested in test_jobs_api.py."""
import threading
import time

import pytest

from conftest import ADM, VOL
from test_portal import FakeRuntime
from vmos.core import VMOS, VMOSError
from vmos.jobs import _scheduled_at, describe_schedule, is_due
from vmos.vault import AuthError

# ---- pure schedule logic: no core needed -----------------------------------------------------------------------------------------------


def test_daily_schedule_is_due_once_a_day_and_not_again_the_same_day():
    now = time.mktime((2026, 12, 23, 3, 10, 0, 0, 0, -1))
    sched = {"freq": "daily", "time": "03:10"}
    assert is_due(sched, now, 0)
    assert is_due(sched, now, now - 1)
    assert not is_due(sched, now, now)
    assert not is_due(sched, now + 3600, now)                      # an hour later the same day: not due again


def test_weekly_schedule_does_not_refire_until_its_next_occurrence():
    sched = {"freq": "weekly", "weekday": 6, "time": "02:00"}      # Sunday
    sun = time.mktime((2026, 12, 20, 2, 0, 0, 0, 0, -1))
    assert is_due(sched, sun, 0)
    assert not is_due(sched, sun, sun)                             # just ran at that moment: not due again
    midweek = time.mktime((2026, 12, 23, 2, 0, 0, 0, 0, -1))       # the Wednesday after that Sunday
    assert not is_due(sched, midweek, sun)                         # already ran this week's occurrence
    next_sun = time.mktime((2026, 12, 27, 2, 0, 0, 0, 0, -1))
    assert is_due(sched, next_sun, sun)                            # a full week has passed: due again


def test_monthly_schedule_clamps_to_a_day_that_exists_every_month():
    sched = {"freq": "monthly", "day": 28, "time": "04:00"}
    assert is_due(sched, time.mktime((2026, 2, 28, 4, 0, 0, 0, 0, -1)), 0)


def test_off_and_incomplete_schedules_are_never_due():
    assert _scheduled_at({"freq": "off"}, time.time()) is None
    assert _scheduled_at({"freq": "weekly", "time": "02:00"}, time.time()) is None     # no weekday given
    assert _scheduled_at({"freq": "monthly", "time": "02:00"}, time.time()) is None    # no day given


def test_describe_schedule_reads_naturally():
    assert describe_schedule({"freq": "off"}) == "Off"
    assert describe_schedule({"freq": "daily", "time": "03:10"}) == "Every day at 03:10"
    assert describe_schedule({"freq": "weekly", "weekday": 0, "time": "09:00"}) == "Every Monday at 09:00"
    assert describe_schedule({"freq": "monthly", "day": 1, "time": "04:00"}) == "Day 1 of every month at 04:00"


# ---- the manager, with a real (but tiny) core -------------------------------------------------------------------------------------------

class PoweringRuntime(FakeRuntime):
    """A guest that answers the ACPI power button straightaway, the way test_kiosk.py's own fake does."""
    down = False

    def request_powerdown(self):
        self.down = True

    def exited(self):
        return self.vm if self.down else None

    def kill(self):
        self.down = False
        if self.vm:
            self.stop()


@pytest.fixture
def core(cfg):
    c = VMOS(cfg, runtime=PoweringRuntime(cfg))
    c.init(VOL, ADM)
    yield c
    if c.vault.unlocked:
        c.lock()


def machine(core, name="Kali Linux - Pen Test"):
    return core.create_vm(name, 0.01, 256, 1)["id"]


def wait_until_idle(jobs, timeout=10):
    end = time.time() + timeout
    while jobs._running and time.time() < end:
        time.sleep(0.05)


def test_the_catalog_lists_all_five_built_in_jobs_with_their_defaults(core):
    ids = {j["id"]: j for j in core.jobs.list()}
    assert set(ids) == {"prune-overlay", "findfiles-cleanup", "tidy-backups", "host-updates", "pentest-kali"}
    assert ids["prune-overlay"]["enabled"] is True and ids["tidy-backups"]["enabled"] is True
    assert ids["findfiles-cleanup"]["enabled"] is True
    assert ids["host-updates"]["enabled"] is False and ids["pentest-kali"]["enabled"] is False
    assert ids["pentest-kali"]["ready"] is False


def test_schedule_and_enabled_need_the_admin_password(core):
    with pytest.raises(AuthError):
        core.jobs.set_schedule("host-updates", "wrong", {"freq": "daily", "time": "04:00"})
    with pytest.raises(AuthError):
        core.jobs.set_enabled("host-updates", "wrong", True)


def test_set_schedule_validates_and_saves(core):
    with pytest.raises(VMOSError):
        core.jobs.set_schedule("host-updates", ADM, {"freq": "weekly", "time": "04:00"})           # no weekday
    with pytest.raises(VMOSError):
        core.jobs.set_schedule("host-updates", ADM, {"freq": "daily", "time": "04:00"}, notify="not-an-email")
    j = core.jobs.set_schedule("host-updates", ADM, {"freq": "weekly", "weekday": 2, "time": "05:30"}, notify="pete@example.com")
    assert j["schedule"] == {"freq": "weekly", "weekday": 2, "time": "05:30"} and j["notify"] == "pete@example.com"


def test_an_ssh_vm_job_cannot_be_turned_on_until_its_connection_is_ready(core):
    with pytest.raises(VMOSError):
        core.jobs.set_enabled("pentest-kali", ADM, True)
    assert core.jobs.set_enabled("host-updates", ADM, True)["enabled"] is True


def test_run_now_refuses_an_unready_ssh_vm_job_and_an_already_running_job(core):
    with pytest.raises(VMOSError):
        core.jobs.run_now("pentest-kali", ADM)
    core.jobs._running.add("host-updates")
    try:
        with pytest.raises(VMOSError):
            core.jobs.run_now("host-updates", ADM)
    finally:
        core.jobs._running.discard("host-updates")


def test_run_now_executes_a_host_job_and_records_the_result(core):
    core.jobs.proc_run = lambda *a, **k: type("R", (), {"stdout": "Listing...\npkg/noble 1.0\n"})()
    core.jobs.run_now("host-updates", ADM)
    wait_until_idle(core.jobs)
    j = core.jobs.get("host-updates")
    assert j["last_status"] == "ok" and "1 package" in j["last_summary"]


def test_a_job_that_raises_is_recorded_as_an_error_not_a_crash(core):
    def boom(*a, **k): raise OSError("no apt here")
    core.jobs.proc_run = boom
    core.jobs.run_now("host-updates", ADM)
    wait_until_idle(core.jobs)
    assert core.jobs.get("host-updates")["last_status"] == "error"


def test_tick_fires_a_due_enabled_job_and_does_not_refire_a_running_one(core):
    core.jobs.proc_run = lambda *a, **k: type("R", (), {"stdout": ""})()
    core.jobs.set_enabled("host-updates", ADM, True)
    core.jobs.set_schedule("host-updates", ADM, {"freq": "daily", "time": "00:00"})
    core.jobs.tick(time.time())
    wait_until_idle(core.jobs)
    first = core.jobs.get("host-updates")["last_run"]
    assert first > 0
    core.jobs._running.add("host-updates")                                       # pretend it is already running
    try:
        core.jobs.tick(time.time())                                              # must not start a second thread
        assert core.jobs._kv("host-updates")["last_run"] == first
    finally:
        core.jobs._running.discard("host-updates")


def test_disabled_jobs_are_never_started_by_tick(core):
    core.jobs.proc_run = lambda *a, **k: type("R", (), {"stdout": ""})()
    core.jobs.set_schedule("host-updates", ADM, {"freq": "daily", "time": "00:00"})       # stays disabled
    core.jobs.tick(time.time())
    time.sleep(0.2)
    assert core.jobs.get("host-updates")["last_run"] == 0


# ---- the pen test job's one-time setup, and its run, with a fake SSH transport ----------------------------------------------------------

def fake_ssh_ok(ip, port, user, pem, script, timeout=120, on_line=None):
    return 0, f"ran on {ip}:{port} as {user}, script was {len(script)} bytes"


def test_make_key_and_set_pentest_setup(core):
    assert core.jobs.ssh_key_info() is None
    info = core.jobs.make_ssh_key(ADM)
    assert info["public"].startswith("ssh-ed25519") and "vmos-jobs" in info["public"] and info["fingerprint"].startswith("SHA256:")
    vid = machine(core)
    with pytest.raises(VMOSError):
        core.jobs.set_pentest_setup(ADM, "does-not-exist", "kali", 22)
    with pytest.raises(VMOSError):
        core.jobs.set_pentest_setup(ADM, vid, "root", 22)
    with pytest.raises(VMOSError):
        core.jobs.set_pentest_setup(ADM, vid, "kali", 70000)
    j = core.jobs.set_pentest_setup(ADM, vid, "kali", 22)
    assert j["vm_id"] == vid and j["ssh_user"] == "kali" and j["checked"] is None


def test_a_new_key_clears_an_earlier_successful_check(core):
    core.jobs.ssh = fake_ssh_ok
    core.jobs.make_ssh_key(ADM)
    vid = machine(core)
    core.jobs.set_pentest_setup(ADM, vid, "kali", 22)
    core.jobs.check_pentest_connection(ADM)
    assert core.jobs.get("pentest-kali")["ready"] is True
    core.jobs.make_ssh_key(ADM)
    assert core.jobs.get("pentest-kali")["checked"] is None and core.jobs.get("pentest-kali")["ready"] is False


def test_check_pentest_connection_boots_and_shuts_kali_back_down_when_it_was_asleep(core):
    core.jobs.ssh = fake_ssh_ok
    core.jobs.make_ssh_key(ADM)
    vid = machine(core)
    core.jobs.set_pentest_setup(ADM, vid, "kali", 22)
    assert not core.is_running(vid)
    j = core.jobs.check_pentest_connection(ADM)
    assert j["checked"]["ok"] is True
    assert not core.is_running(vid)                                   # put back to sleep: it was woken just for the check
    assert core.jobs.get("pentest-kali")["ready"] is True


def test_check_pentest_connection_leaves_kali_running_if_it_already_was(core):
    core.jobs.ssh = fake_ssh_ok
    core.jobs.make_ssh_key(ADM)
    vid = machine(core)
    core.jobs.set_pentest_setup(ADM, vid, "kali", 22)
    core.open_vm(vid)
    assert core.is_running(vid)
    core.jobs.check_pentest_connection(ADM)
    assert core.is_running(vid)                                       # was already awake: left as it was


def test_a_failed_connection_is_reported_not_crashed_and_kali_is_still_put_back_to_sleep(core, monkeypatch):
    core.jobs.ssh = lambda *a, **k: (_ for _ in ()).throw(OSError("refused"))
    monkeypatch.setattr(core.jobs, "_wait_ssh", lambda *a, **k: (_ for _ in ()).throw(VMOSError("did not answer in time")))
    core.jobs.make_ssh_key(ADM)
    vid = machine(core)
    core.jobs.set_pentest_setup(ADM, vid, "kali", 22)
    with pytest.raises(VMOSError):
        core.jobs.check_pentest_connection(ADM)
    j = core.jobs.get("pentest-kali")
    assert j["checked"]["ok"] is False and j["ready"] is False
    assert not core.is_running(vid)


def test_pentest_job_can_be_enabled_once_ready_and_runs_over_ssh_then_shuts_kali_down(core):
    core.jobs.ssh = fake_ssh_ok
    core.jobs.make_ssh_key(ADM)
    vid = machine(core)
    core.jobs.set_pentest_setup(ADM, vid, "kali", 22)
    core.jobs.check_pentest_connection(ADM)
    core.jobs.set_enabled("pentest-kali", ADM, True)
    core.jobs.run_now("pentest-kali", ADM)
    wait_until_idle(core.jobs)
    j = core.jobs.get("pentest-kali")
    assert j["last_status"] == "ok" and "ran on" in j["last_output"]
    assert not core.is_running(vid)


def test_pentest_run_still_shuts_kali_down_when_the_script_itself_fails(core):
    core.jobs.ssh = lambda ip, port, user, pem, script, timeout=120, on_line=None: (3, "nmap: command not found")
    core.jobs.make_ssh_key(ADM)
    vid = machine(core)
    core.jobs.set_pentest_setup(ADM, vid, "kali", 22)
    core.jobs.check_pentest_connection(ADM)                                      # the probe only checks the connection, not the exit status
    core.jobs.set_enabled("pentest-kali", ADM, True)
    core.jobs.run_now("pentest-kali", ADM)
    wait_until_idle(core.jobs)
    j = core.jobs.get("pentest-kali")
    assert j["last_status"] == "ok"                                              # a bad exit status is not a Python crash
    assert "error" in j["last_summary"].lower()
    assert not core.is_running(vid)


def test_pentest_run_shows_a_live_tail_while_it_runs_then_clears_it(core):
    sent_lines, released = threading.Event(), threading.Event()

    def fake_stream(ip, port, user, pem, script, timeout=120, on_line=None):
        if on_line:                                        # the connection-check's own "true" probe passes no on_line -- ignore that call
            for ln in ("one", "two", "three", "four"):
                on_line(ln)
            sent_lines.set()
            released.wait(5)
        return 0, "done"

    core.jobs.ssh = fake_stream
    core.jobs.make_ssh_key(ADM)
    vid = machine(core)
    core.jobs.set_pentest_setup(ADM, vid, "kali", 22)
    core.jobs.check_pentest_connection(ADM)
    core.jobs.set_enabled("pentest-kali", ADM, True)
    assert core.jobs.get("pentest-kali")["tail"] == []      # nothing while it is not running
    core.jobs.run_now("pentest-kali", ADM)
    try:
        assert sent_lines.wait(5)
        j = core.jobs.get("pentest-kali")
        assert j["running"] is True
        assert j["tail"] == ["two", "three", "four"]        # only the last 3 lines are kept
    finally:
        released.set()
    wait_until_idle(core.jobs)
    assert core.jobs.get("pentest-kali")["tail"] == []       # cleared once the run is over


def test_pentest_notify_mail_carries_a_friendly_pdf_report(core):
    core.jobs.ssh = fake_ssh_ok
    core.jobs.make_ssh_key(ADM)
    vid = machine(core)
    core.jobs.set_pentest_setup(ADM, vid, "kali", 22)
    core.jobs.check_pentest_connection(ADM)
    core.jobs.set_schedule("pentest-kali", ADM, {"freq": "weekly", "weekday": 6, "time": "02:00"}, notify="pete@example.com")
    core.jobs.set_enabled("pentest-kali", ADM, True)
    core.jobs.mail.save("smtp.example.net", 587, "starttls", "yado@yado.one", "mail-pass-secret", "yado@yado.one", "Yado One")
    sent = []
    core.jobs.mail.transport = lambda cfg, pw, msg: sent.append(msg)
    core.jobs.run_now("pentest-kali", ADM)
    wait_until_idle(core.jobs)
    assert len(sent) == 1
    msg = sent[0]
    body = msg.get_body(("plain",)).get_content()
    assert "pen-test-report.pdf" not in body and "attached PDF" in body   # the body is the friendly headline, not the raw dump
    attachments = list(msg.iter_attachments())
    assert len(attachments) == 1
    att = attachments[0]
    assert att.get_filename() == "pen-test-report.pdf" and att.get_content_type() == "application/pdf"
    assert att.get_content()[:5] == b"%PDF-"


def test_pentest_notify_mail_still_goes_out_in_plain_text_if_the_pdf_itself_cannot_be_built(core, monkeypatch):
    core.jobs.ssh = fake_ssh_ok
    core.jobs.make_ssh_key(ADM)
    vid = machine(core)
    core.jobs.set_pentest_setup(ADM, vid, "kali", 22)
    core.jobs.check_pentest_connection(ADM)
    core.jobs.set_schedule("pentest-kali", ADM, {"freq": "weekly", "weekday": 6, "time": "02:00"}, notify="pete@example.com")
    core.jobs.set_enabled("pentest-kali", ADM, True)
    core.jobs.mail.save("smtp.example.net", 587, "starttls", "yado@yado.one", "mail-pass-secret", "yado@yado.one", "Yado One")
    sent = []
    core.jobs.mail.transport = lambda cfg, pw, msg: sent.append(msg)

    def boom(*a, **k):
        raise ValueError("synthetic failure")

    monkeypatch.setattr("vmos.jobs.pentestreport.build_pdf", boom)
    core.jobs.run_now("pentest-kali", ADM)
    wait_until_idle(core.jobs)
    assert len(sent) == 1
    msg = sent[0]
    assert list(msg.iter_attachments()) == []
    assert "ran on" in msg.get_body(("plain",)).get_content()             # falls back to the plain summary/output body


def test_other_jobs_notify_mail_is_unchanged_by_the_pentest_report_work(core):
    core.jobs.mail.save("smtp.example.net", 587, "starttls", "yado@yado.one", "mail-pass-secret", "yado@yado.one", "Yado One")
    sent = []
    core.jobs.mail.transport = lambda cfg, pw, msg: sent.append(msg)
    core.jobs.set_schedule("tidy-backups", ADM, {"freq": "daily", "time": "03:00"}, notify="pete@example.com")
    core.jobs.run_now("tidy-backups", ADM)
    wait_until_idle(core.jobs)
    assert len(sent) == 1
    assert list(sent[0].iter_attachments()) == []


def test_the_pentest_kali_is_exempted_from_smartsecurity_and_a_destroyed_kali_prompts_for_a_new_one(core):
    if getattr(core, "smart", None) is None:
        pytest.skip("SmartSecurity not built in this configuration")
    a = machine(core, "Kali Linux A")
    b = machine(core, "Kali Linux B")
    core.jobs.set_pentest_setup(ADM, a, "kali", 22)
    assert a in core.smart.cfg()["exclude"]                          # the pen-test Kali is left out of SmartSecurity
    core.jobs.set_pentest_setup(ADM, b, "kali", 22)                  # replacing the Kali moves the exemption to the new one
    ex = core.smart.cfg()["exclude"]
    assert b in ex and a not in ex
    core.delete_vm(b, ADM)                                           # the Kali is destroyed
    j = core.jobs.get("pentest-kali")
    assert j["vm_gone"] is True and j["suggested_vm_id"] == a        # the job flags it and suggests the other Kali as a replacement
