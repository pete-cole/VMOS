"""The directory manager (vmos/directory.py): the network it makes in the firewall, the set-up job from nothing to ready (and what happens when a step fails), updates that are
undone when they do not pass their tests, the automatic-update rules, switching off and deleting, and the preview. A real vault, index and firewall policy; the directory
server's machine is played by fakes (a process, the channel to its agent), so this needs no QEMU. The real appliance image was exercised separately, end to end."""
import dataclasses
import hashlib
import json
import threading
import time
from pathlib import Path

import pytest

from conftest import ADM, VOL
from test_portal import FakeRuntime
from vmos import directory as DR
from vmos.dirchan import ChanError
from vmos.dirmodel import DIR_VID, DirError
from vmos.core import VMOS

DC_PW = "Corr3ct-Horse-Battery-9!x"
IMG1, IMG2 = "vmos-dir-20261217-000000.iso", "vmos-dir-20261218-000000.iso"


# ---- fakes ---------------------------------------------------------------------------------------------------------------------------
class Proc:
    pid = 4242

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
    """What the directory server's agent says. `fail` maps a command to a message: that command then fails the way a real refusal would."""

    def __init__(self):
        self.proc = None
        self.provisioned = False
        self.realm = ""
        self.fail = {}
        self.calls = []
        self.selftest = [{"id": "kerberos", "title": "A Kerberos ticket can be had", "level": "critical", "ok": True}, {"id": "dbcheck", "title": "Database is healthy", "level": "warn", "ok": True}]
        self.groups = {"Domain Admins": ["Administrator"]}

    def handle(self, cmd, args, on_event):
        self.calls.append((cmd, args))
        if cmd in self.fail:
            raise ChanError(self.fail[cmd], "failed")
        if cmd == "hello":
            return {"agent": 2, "phase": "running" if self.provisioned else "empty", "detail": "", "ip": "10.247.0.2", "uptime": 5}
        if cmd == "status":
            return {"provisioned": self.provisioned, "phase": "running" if self.provisioned else "empty", "realm": self.realm, "samba": {"version": "4.23.6"}, "counts": {"users": 3, "computers": 0}}
        if cmd == "provision":
            if on_event:
                on_event("domain", "Creating the domain")
            self.provisioned, self.realm = True, args["realm"]
            return {"ok": True}
        if cmd == "selftest":
            return {"checks": self.selftest}
        if cmd == "integrity":
            return {"groups": self.groups, "maq": 0, "preauth_off": [], "unconstrained": [], "plaintext": False, "guest_enabled": False, "krbtgt_age_days": 3, "spn_users": []}
        if cmd == "computers.list":
            return {"computers": [{"name": "DC1", "controller": True}, {"name": "PC1", "os": "Windows 11", "controller": False}]}
        if cmd == "logs":
            return {"events": []}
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


class Rig:
    """A Directory wired to fakes, on a real VMOS."""

    def __init__(self, core, tmp):
        self.core, self.tmp = core, Path(tmp)
        self.g = Guest()
        self.spawned = []
        self.spawn_error = None
        core.cfg = dataclasses.replace(core.cfg, dir_dir=self.tmp / "dirstate", devops_dir=self.tmp / "ops", qemu_bin="sh", dir_runner="local", dir_run_env=str(self.tmp / "run"))
        (self.tmp / "run").mkdir(exist_ok=True)
        (core.cfg.dir_dir / "images").mkdir(parents=True)
        core.fw.attach = lambda vid: ({"ifname": "", "mac": "52:54:00:aa:bb:01"}, "")             # the firewall here is not live: pretend the port was made
        self.d = DR.Directory(core, spawn=self.spawn, channel=lambda path: Chan(self.g), qmp=lambda *a, **k: None, sleep=lambda s: time.sleep(0.001))
        core.directory = self.d
        self.d._new_key()
        self.add_image(IMG1)

    def spawn(self, cmd, **kw):
        if self.spawn_error:
            raise OSError(self.spawn_error)
        p = Proc()
        self.g.proc = p
        self.spawned.append((cmd, p))
        return p

    def add_image(self, name, manifest=None):
        d = self.core.cfg.dir_dir / "images"
        data = name.encode() * 50
        (d / name).write_bytes(data)
        (d / (name + ".sha256")).write_text(hashlib.sha256(data).hexdigest() + f"  {name}\n")
        (d / (name + ".json")).write_text(json.dumps(manifest or {"built": "2026-12-17T00:00:00Z", "suite": "resolute", "samba": "4.23.6", "packages": [], "cves": {}}))

    def make_conf(self, **kw):
        c = {"enabled": True, "domain": "lab.local", "netbios": "LAB", "host": "dc1", "kind": "local", "zone": "directory", "zone_new": True, "clients": ["machines"], **kw}
        self.d.update_conf(**c)
        return self.d.conf()

    def run_job(self, kind, **kw):
        self.d._start_job(kind, **kw)
        for _ in range(3000):
            if self.d.job["state"] != "running":
                return self.d.job
            time.sleep(0.01)
        raise AssertionError("the job did not finish")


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


def zone_ids(core):
    return [z["id"] for z in core.fw.policy()["zones"]]


def made(rig, **kw):
    """The directory as it is after a successful set-up."""
    conf = rig.make_conf(**kw)
    rig.d.apply_network(conf, ADM)
    job = rig.run_job("create", dc_pw=DC_PW)
    assert job["state"] == "done", job["error"]
    return job


# ---- the network, in the real firewall policy -----------------------------------------------------------------------------------------
def test_the_network_is_one_change_that_gives_the_directory_a_zone_rules_and_name_forwarding(rig):
    conf = rig.make_conf()
    ip = rig.d.apply_network(conf, ADM)
    pol = rig.core.fw.policy()
    z = next(z for z in pol["zones"] if z["id"] == "directory")
    assert z["subnet"].endswith("/28") and ip.startswith("10.247.") and not any(r["src_zone"] == "directory" and r["dst_zone"] == "wan" for r in pol["rules"])       # no Internet for it
    r = next(r for r in pol["rules"] if r["id"] == "sys-dir-machines")
    assert (r["src_zone"], r["dst_zone"], r["service"], r["action"], r["dst"]) == ("machines", "directory", "ad", "allow", f"machine:{DIR_VID}") and r["enabled"] is True
    assert [f for f in pol["names_forward"] if f["id"] == "directory"] == [{"id": "directory", "domain": "lab.local", "server": ip, "note": pol["names_forward"][-1]["note"]}]
    m = [m for m in rig.core.fw.machines() if m["vid"] == DIR_VID]
    assert len(m) == 1 and m[0]["name"] == "Directory server" and m[0]["ip"] == ip and m[0]["zone"] == "directory" and m[0]["pin"] and m[0]["fixed"]


def test_a_wrong_admin_password_changes_nothing(rig):
    conf = rig.make_conf()
    before = rig.core.fw.policy()
    with pytest.raises(Exception):
        rig.d.apply_network(conf, "not-the-admin-password")
    assert rig.core.fw.policy() == before and rig.core.index.kv_get(f"net:{DIR_VID}") is None
    assert [m for m in rig.core.fw.machines() if m["vid"] == DIR_VID] == []


def test_pausing_closes_the_rules_and_resuming_opens_them(rig):
    rig.d.apply_network(rig.make_conf(), ADM)
    rig.d.set_access(True, ADM)
    assert not next(r for r in rig.core.fw.policy()["rules"] if r["id"] == "sys-dir-machines")["enabled"]
    rig.d.set_access(False, ADM)
    assert next(r for r in rig.core.fw.policy()["rules"] if r["id"] == "sys-dir-machines")["enabled"]


def test_removing_the_network_leaves_the_firewall_as_it_was(rig):
    before = rig.core.fw.policy()
    conf = rig.make_conf()
    rig.d.apply_network(conf, ADM)
    rig.d.remove_network(conf, ADM)
    after = rig.core.fw.policy()
    assert after["zones"] == before["zones"] and after["rules"] == before["rules"] and after.get("names_forward", []) == before.get("names_forward", [])


def test_the_form_is_checked_in_words(rig):
    d = rig.d
    ok = d.clean_form({"domain": "Lab.Local", "clients": ["machines"]})
    assert ok["domain"] == "lab.local" and ok["zone"] == "directory" and ok["zone_new"] and ok["clients"] == ["machines"] and ok["mem"] == rig.core.cfg.dir_mem and ok["window"] == "03:30"
    for bad, word in (({"domain": "lab.local", "clients": []}, "at least one zone"), ({"domain": "lab.local", "zone_mode": "existing", "zone": "nope", "clients": ["machines"]}, "which of your zones"),
                      ({"domain": "lab.local", "clients": ["machines"], "mem": 100}, "Memory"), ({"domain": "lab.local", "clients": ["machines"], "window": "25:99"}, "clock time"),
                      ({"domain": "corp", "clients": ["machines"]}, "two parts")):
        with pytest.raises(DirError) as e:
            d.clean_form(bad)
        assert word in str(e.value)
    assert d.clean_form({"domain": "lab.local", "zone_mode": "existing", "zone": "machines", "clients": ["machines", "ghost"]})["clients"] == []                    # a zone is not its own client; unknown zones are dropped


def test_creating_needs_a_good_password_the_admin_password_and_a_ready_server(rig):
    form = {"domain": "lab.local", "clients": ["machines"]}
    rig.d.preflight = lambda: {"ok": True, "checks": []}
    with pytest.raises(DirError) as e:
        rig.d.create(form, ADM, "short")
    assert "Administrator password" in str(e.value) and rig.d.conf()["enabled"] is False
    with pytest.raises(Exception):
        rig.d.create(form, "wrong-admin-password", DC_PW)
    assert rig.d.conf()["enabled"] is False and "directory" not in zone_ids(rig.core)
    del rig.d.preflight
    with pytest.raises(DirError) as e:                                                              # this server has networking off (VMOS_NET=none)
        rig.d.create(form, ADM, DC_PW)
    assert "Networking is switched off" in str(e.value) and rig.d.conf()["enabled"] is False


def test_create_sets_up_the_network_then_runs_the_job_to_ready(rig):
    rig.d.preflight = lambda: {"ok": True, "checks": []}
    st = rig.d.create({"domain": "lab.local", "clients": ["machines"]}, ADM, DC_PW)
    assert st["phase"] == "working" and "directory" in zone_ids(rig.core)
    for _ in range(3000):
        if rig.d.job["state"] != "running":
            break
        time.sleep(0.01)
    assert rig.d.job["state"] == "done", rig.d.job["error"]
    st = rig.d.status()
    assert st["phase"] == "ready" and st["join"]["domain"] == "lab.local" and st["join"]["local"] is True and "Add-Computer" in st["join"]["windows_join"]
    assert [j["name"] for j in st["joined"]] == ["PC1"]                                            # the directory server itself is not a "joined computer"
    assert DC_PW not in json.dumps(st) and DC_PW not in json.dumps(rig.d.doc) and all(DC_PW.encode() not in (rig.d.vm_dir / f).read_bytes() for f in ("state.enc", "key.wrap"))      # the Administrator password is never kept
    prov = next(a for c, a in rig.g.calls if c == "provision")
    assert prov["realm"] == "lab.local" and prov["domain"] == "LAB" and prov["admin_password"] == DC_PW and prov["policy"]["min_len"] == 14
    cmd = rig.spawned[0][0]
    assert "-name" in cmd and "restrict=on" in " ".join(cmd) and any("vmosdir" in str(x) for x in cmd)          # user-net with no outside access in this rig; the data disk is the encrypted one
    assert rig.d._doc_get("base") == {"Domain Admins": ["Administrator"]}


def test_a_second_create_is_refused(rig):
    made(rig)
    rig.d.preflight = lambda: {"ok": True, "checks": []}
    with pytest.raises(DirError) as e:
        rig.d.create({"domain": "other.local", "clients": ["machines"]}, ADM, DC_PW)
    assert "already exists" in str(e.value)


# ---- when a step fails ---------------------------------------------------------------------------------------------------------------
def test_a_machine_that_cannot_start_is_an_error_in_words_and_try_again_works(rig):
    conf = rig.make_conf()
    rig.d.apply_network(conf, ADM)
    rig.spawn_error = "No such file or directory: 'qemu-system-x86_64'"
    job = rig.run_job("create", dc_pw=DC_PW)
    assert job["state"] == "failed" and "QEMU could not be started" in job["error"] and next(s for s in job["steps"] if s["id"] == "start")["state"] == "failed"
    assert rig.d.status()["phase"] == "error" and rig.d.conf()["ready"] is False
    rig.spawn_error = None
    with pytest.raises(Exception):
        rig.d.retry(DC_PW, "wrong-admin-password")
    with pytest.raises(DirError):
        rig.d.retry("short", ADM)
    rig.d.retry(DC_PW, ADM)
    for _ in range(3000):
        if rig.d.job["state"] != "running":
            break
        time.sleep(0.01)
    assert rig.d.job["state"] == "done" and rig.d.status()["phase"] == "ready"


def test_a_refused_provision_keeps_the_machine_and_says_why(rig):
    rig.d.apply_network(rig.make_conf(), ADM)
    rig.g.fail["provision"] = "The domain could not be created: the name is already in use on the network."
    job = rig.run_job("create", dc_pw=DC_PW)
    assert job["state"] == "failed" and "already in use" in job["error"] and rig.d.status()["phase"] == "error"


def test_a_failed_critical_selftest_stops_the_setup_but_a_warning_does_not(rig):
    rig.d.apply_network(rig.make_conf(), ADM)
    rig.g.selftest = [{"id": "anon", "title": "Anonymous reading is refused", "level": "critical", "ok": False, "detail": "it answered"}]
    job = rig.run_job("create", dc_pw=DC_PW)
    assert job["state"] == "failed" and "security test failed" in job["error"] and "Anonymous reading" in job["error"]
    assert rig.d.status()["phase"] == "error"
    rig.g.selftest = [{"id": "kerberos", "title": "ticket", "level": "critical", "ok": True}, {"id": "dbcheck", "title": "Database is healthy", "level": "warn", "ok": False, "detail": "slow"}]
    rig.d.stop_vm(graceful=False)
    job = rig.run_job("create", dc_pw=DC_PW)
    assert job["state"] == "done"
    assert any(a["id"] == "selftest:dbcheck" and a["level"] == "warn" for a in rig.d.all_alerts()) and rig.d.level() == "warn"


def test_a_retry_after_the_domain_exists_does_not_create_it_twice(rig):
    made(rig)
    n = sum(1 for c, _ in rig.g.calls if c == "provision")
    rig.d.update_conf(ready=False)
    rig.d.stop_vm(graceful=False)
    job = rig.run_job("create", dc_pw=DC_PW)
    assert job["state"] == "done" and sum(1 for c, _ in rig.g.calls if c == "provision") == n


def test_a_setup_interrupted_by_a_restart_is_shown_as_an_error_not_as_ready(rig):
    rig.make_conf()                                                                                # enabled, never became ready, and no job (VMOS was restarted)
    st = rig.d.status()
    assert st["phase"] == "error" and "job" not in st


def test_a_lock_never_waits_for_or_stops_a_setup_in_progress(rig):
    rig.make_conf()
    rig.d.job = {"state": "running"}
    rig.core.lock()                                                                                # nothing refuses it any more: the set-up carries on by itself while locked
    assert rig.d.job["state"] == "running"


# ---- phases: ready means the domain is really running ---------------------------------------------------------------------------------------
def test_the_page_says_starting_until_the_domain_has_come_up(rig):
    made(rig)
    assert rig.d.status()["phase"] == "ready"
    rig.d.guest["hello"] = {"phase": "starting", "detail": "Starting the domain."}
    rig.d.guest["at"] = rig.d.now()
    st = rig.d.status()
    assert st["phase"] == "starting" and st["vm"]["error"] == "Starting the domain."
    rig.d.guest["hello"] = {"phase": "error", "detail": "Samba would not start."}
    assert rig.d.status()["phase"] == "down"
    rig.d.guest["hello"] = {"phase": "running"}
    assert rig.d.status()["phase"] == "ready"
    rig.d.guest["at"] = rig.d.now() - 500                                                          # no word from it for a long time
    assert rig.d.status()["phase"] == "starting"
    rig.d.update_conf(paused=True)
    rig.d.guest["at"] = rig.d.now()
    assert rig.d.status()["phase"] == "paused"


# ---- the watch brings it back by itself ----------------------------------------------------------------------------------------------
def test_unlocking_brings_a_directory_that_was_up_back_by_itself(rig):
    made(rig)
    rig.d.stop()                                                                                   # VMOS locks: shut down cleanly
    assert not rig.d.alive() and rig.d.guest["hello"] == {}
    n = len(rig.spawned)
    rig.d._stop.clear()
    rig.d._tick()                                                                                  # one turn of the watch after unlocking
    for _ in range(300):
        if rig.d.alive() and not rig.d.starting:
            break
        time.sleep(0.02)
    assert rig.d.alive() and len(rig.spawned) == n + 1 and rig.d.guest["hello"]["phase"] == "running"


def test_a_directory_that_stopped_by_itself_is_restarted_and_the_administrator_is_told(rig):
    made(rig)
    rig.spawned[-1][1].rc = 1                                                                      # it died
    rig.d.next_try = 0
    rig.d._tick()
    for _ in range(300):
        if rig.d.alive() and not rig.d.starting:
            break
        time.sleep(0.02)
    assert rig.d.alive() and rig.d.restarts == 1 and any(a["id"] == "vm" for a in rig.d.all_alerts())


# ---- the system disc cannot be swapped ------------------------------------------------------------------------------------------------
def test_a_changed_system_disc_is_never_started_and_raises_a_critical_alert(rig):
    made(rig)
    rig.d.stop_vm(graceful=False)
    (rig.core.cfg.dir_dir / "images" / IMG1).write_bytes(b"something else entirely")
    with pytest.raises(DirError) as e:
        rig.d.boot()
    assert "does not match its fingerprint" in str(e.value) and not rig.d.alive()
    a = next(a for a in rig.d.all_alerts() if a["id"] == "image")
    assert a["level"] == "critical"


def test_the_image_check_also_catches_a_swap_when_the_build_record_is_missing(rig):
    conf = rig.make_conf()
    sha = rig.d.verify_image(IMG1, "")
    rig.d.update_conf(image=IMG1, image_sha=sha)
    (rig.core.cfg.dir_dir / "images" / (IMG1 + ".sha256")).unlink()
    (rig.core.cfg.dir_dir / "images" / IMG1).write_bytes(b"tampered")
    with pytest.raises(DirError):
        rig.d.verify_image(IMG1, rig.d.conf()["image_sha"])
    assert conf["enabled"]


def test_a_symlinked_or_oddly_named_image_is_ignored(rig):
    d = rig.core.cfg.dir_dir / "images"
    (d / "vmos-dir-20270101-000000.iso").symlink_to(d / IMG1)
    (d / "evil.iso").write_bytes(b"x")
    assert [i["name"] for i in rig.d.images()] == [IMG1]
    with pytest.raises(DirError):
        rig.d.verify_image("../evil", "")


# ---- updates -------------------------------------------------------------------------------------------------------------------------
def test_an_update_saves_a_restore_point_switches_tests_and_finishes(rig):
    made(rig)
    rig.add_image(IMG2)
    assert rig.d.status()["image"]["newer"] is True
    rig.d.update_now(ADM)
    for _ in range(3000):
        if rig.d.job["state"] != "running":
            break
        time.sleep(0.01)
    job = rig.d.job
    assert job["state"] == "done", job["error"]
    assert rig.d.conf()["image"] == IMG2 and rig.d.conf()["prev_image"] == IMG1 and rig.d.alive()
    assert any(s["kind"] == "pre-patch" for s in rig.d.snapshots())
    assert str(rig.core.cfg.dir_dir / "images" / IMG2) in " ".join(rig.spawned[-1][0])
    with pytest.raises(DirError):
        rig.d.update_now(ADM)                                                                       # nothing newer now


def test_an_update_that_fails_its_test_is_undone_with_the_old_system_and_the_old_data(rig):
    made(rig)
    rig.add_image(IMG2)
    rig.g.selftest = [{"id": "kerberos", "title": "ticket", "level": "critical", "ok": False, "detail": "no ticket"}]
    job = rig.run_job("update", target=IMG2)
    assert job["state"] == "failed" and "put back" in job["error"]
    assert rig.d.conf()["image"] == IMG1 and rig.d.alive()
    a = next(a for a in rig.d.all_alerts() if a["id"] == "update-failed")
    assert a["level"] == "warn"
    assert rig.d.status()["phase"] == "ready"                                                       # the dashboard stays: an undone update is an alert, not a broken directory
    assert str(rig.core.cfg.dir_dir / "images" / IMG1) in " ".join(rig.spawned[-1][0])


def test_an_update_that_fails_before_the_switch_does_not_touch_a_healthy_machine(rig):
    made(rig)
    rig.add_image(IMG2)
    proc = rig.spawned[-1][1]
    rig.d.rn.c_store_snapshot = lambda kind="auto", overflow=False: {"id": ""}                     # the restore point cannot be made
    job = rig.run_job("update", target=IMG2)
    assert job["state"] == "failed" and "restore point could not be made" in job["error"]
    assert proc.rc is None and rig.d.alive() and rig.d.conf()["image"] == IMG1


# ---- the automatic-update rules ------------------------------------------------------------------------------------------------------
class Mon:
    def __init__(self, **updates):
        self.updates = {"checked": 1, "count": 0, "urgent": [], **updates}


def started_jobs(rig):
    kinds = []
    rig.d._start_job = lambda kind, dc_pw=None, target="": kinds.append((kind, target))
    return kinds


def test_an_urgent_samba_fix_is_installed_at_once_and_an_ordinary_one_waits_for_the_window(rig, monkeypatch):
    made(rig)
    rig.add_image(IMG2)
    kinds = started_jobs(rig)
    monkeypatch.setattr(rig.d, "_in_window", lambda w: False)
    rig.d.mon = Mon()
    rig.d._maybe_update(rig.d.conf())
    assert kinds == []                                                                              # outside the window, nothing urgent
    rig.d.mon = Mon(urgent=[{"name": "samba"}])
    rig.d._maybe_update(rig.d.conf())
    assert kinds == [("update", IMG2)]                                                              # urgent: now
    rig.d.update["failed"] = {}
    kinds.clear()
    rig.d.mon = Mon()
    monkeypatch.setattr(rig.d, "_in_window", lambda w: True)
    rig.d._maybe_update(rig.d.conf())
    assert kinds == [("update", IMG2)]                                                              # inside the window: ordinary


def test_an_update_that_was_undone_is_not_tried_again_for_a_day_and_the_switch_can_be_off(rig, monkeypatch):
    made(rig)
    rig.add_image(IMG2)
    kinds = started_jobs(rig)
    monkeypatch.setattr(rig.d, "_in_window", lambda w: True)
    rig.d._maybe_update(rig.d.conf())
    rig.d._maybe_update(rig.d.conf())
    assert kinds == [("update", IMG2)]
    rig.d.update["failed"][IMG2] -= 90000                                                           # a day and more later
    rig.d._maybe_update(rig.d.conf())
    assert len(kinds) == 2
    kinds.clear()
    rig.d.update["failed"] = {}
    rig.d.update_conf(auto_update=False)
    rig.d.mon = Mon(urgent=[{"name": "samba"}])
    rig.d._maybe_update(rig.d.conf())
    assert kinds == []                                                                              # the administrator chose to press the button


def test_a_newer_disc_is_asked_for_when_the_updates_need_one_and_not_over_and_over(rig, monkeypatch):
    made(rig)
    asked = []
    monkeypatch.setattr(rig.d, "start_build", lambda: asked.append(1) or True)
    monkeypatch.setattr(rig.d, "_in_window", lambda w: False)
    rig.d.mon = Mon(urgent=[{"name": "samba"}], count=2)
    rig.d.last["build"] = 0
    rig.d._maybe_update(rig.d.conf())
    rig.d._maybe_update(rig.d.conf())
    assert asked == [1]                                                                             # once: the next try is hours away
    rig.d.last["build"] = rig.d.now() - 4 * 3600
    rig.d._maybe_update(rig.d.conf())
    assert asked == [1, 1]
    rig.d.mon = Mon(count=2)                                                                        # ordinary updates outside the window: no build
    rig.d.last["build"] = 0
    rig.d._maybe_update(rig.d.conf())
    assert asked == [1, 1]


def test_the_update_window_wraps_past_midnight(rig):
    rig.d.now = lambda: time.mktime((2026, 12, 17, 23, 40, 0, 0, 0, -1))
    assert rig.d._in_window("23:30") and rig.d._in_window("23:00") is True and not rig.d._in_window("03:30")
    rig.d.now = lambda: time.mktime((2026, 12, 18, 0, 20, 0, 0, 0, -1))
    assert rig.d._in_window("23:30") and not rig.d._in_window("00:30")


# ---- alerts: what the administrator has read -----------------------------------------------------------------------------------------
def test_a_read_alert_is_greyed_out_but_comes_back_if_it_gets_worse_or_a_week_passes(rig):
    made(rig)
    rig.d._set_alerts("exposure", [{"id": "cve:CVE-2026-110538", "level": "high", "title": "t", "detail": "", "fix": "", "cve": "CVE-2026-110538"}])
    assert rig.d.level() == "high"
    rig.d.ack("cve:CVE-2026-110538")
    assert [a["ack"] for a in rig.d.all_alerts() if a["id"] == "cve:CVE-2026-110538"] == [True] and rig.d.level() == "ok"
    rig.d._set_alerts("exposure", [{"id": "cve:CVE-2026-110538", "level": "critical", "title": "t", "detail": "", "fix": "", "cve": "CVE-2026-110538"}])
    assert [a["ack"] for a in rig.d.all_alerts() if a["id"] == "cve:CVE-2026-110538"] == [False] and rig.d.level() == "critical"
    rig.d._set_alerts("exposure", [{"id": "cve:CVE-2026-110538", "level": "high", "title": "t", "detail": "", "fix": "", "cve": "CVE-2026-110538"}])
    rig.d.ack("cve:CVE-2026-110538")
    rig.d.now = lambda: time.time() + 8 * 86400
    assert [a["ack"] for a in rig.d.all_alerts() if a["id"] == "cve:CVE-2026-110538"] == [False]


def test_a_directory_server_too_old_to_check_a_portal_password_says_so_and_how_to_fix_it(rig):
    made(rig)
    assert not any(a["id"] == "agent-old" for a in rig.d.all_alerts())                              # this one knows how
    rig.d.guest["hello"] = {"agent": 1, "phase": "running"}                                          # a system disc from before domain sign-in
    old = [a for a in rig.d.all_alerts() if a["id"] == "agent-old"]
    assert len(old) == 1 and old[0]["level"] == "warn" and "portal" in old[0]["title"] and "Build a newer system disc" in old[0]["fix"]
    assert rig.d.level() == "warn" and rig.d.status()["security"]["alerts"][0]["id"] == "agent-old"
    rig.d.ack("agent-old")                                                                           # it can be read like any other alert
    assert rig.d.level() == "ok"
    rig.d.guest["hello"] = {"phase": "starting"}                                                      # a server that has not said which version it is: nothing is claimed
    assert not any(a["id"] == "agent-old" for a in rig.d.all_alerts())
    rig.d.guest["hello"] = {"agent": 2, "phase": "running"}
    assert not any(a["id"] == "agent-old" for a in rig.d.all_alerts())


def test_a_new_powerful_group_member_not_added_from_the_page_is_critical_until_accepted(rig):
    made(rig)
    rig.g.groups = {"Domain Admins": ["Administrator", "mallory"]}
    rig.d._read_integrity()
    assert any(a["id"] == "priv:Domain Admins" and a["level"] == "critical" for a in rig.d.all_alerts())
    rig.d.accept_groups(ADM)
    assert not any(a["id"].startswith("priv:") for a in rig.d.all_alerts())


# ---- switching off and deleting ------------------------------------------------------------------------------------------------------
def test_switching_off_keeps_the_data_and_closes_the_network_and_switching_on_brings_it_back(rig):
    made(rig)
    st = rig.d.disable(ADM, delete_data=False)
    assert st["phase"] == "kept" and not rig.d.alive() and "directory" not in zone_ids(rig.core) and [m for m in rig.core.fw.machines() if m["vid"] == DIR_VID] == []
    assert (rig.d.vm_dir / DR.STORE).exists()
    with pytest.raises(Exception):
        rig.d.switch_on("wrong-admin-password")
    rig.d.preflight = lambda: {"ok": True, "checks": []}
    rig.d.switch_on(ADM)
    for _ in range(3000):
        if rig.d.job["state"] != "running":
            break
        time.sleep(0.01)
    assert rig.d.job["state"] == "done", rig.d.job["error"]
    assert rig.d.status()["phase"] == "ready" and "directory" in zone_ids(rig.core)


def test_deleting_needs_the_domain_typed_and_removes_everything(rig):
    made(rig)
    with pytest.raises(DirError) as e:
        rig.d.disable(ADM, delete_data=True, confirm="wrong.local")
    assert "type the domain name" in str(e.value) and rig.d.conf()["enabled"] and rig.d.alive()
    with pytest.raises(Exception):
        rig.d.disable("wrong-admin-password", delete_data=True, confirm="lab.local")
    assert rig.d.conf()["enabled"]
    st = rig.d.disable(ADM, delete_data=True, confirm="LAB.local")
    assert st["phase"] == "off" and not rig.d.vm_dir.exists() and "directory" not in zone_ids(rig.core)
    assert rig.d.doc is None and rig.d.key is None and rig.d.rn.key is None and rig.d.conf()["domain"] == ""      # the key is forgotten here and in the runner


def test_starting_over_after_a_failed_setup_needs_no_domain_typed(rig):
    rig.d.apply_network(rig.make_conf(), ADM)
    rig.spawn_error = "boom"
    assert rig.run_job("create", dc_pw=DC_PW)["state"] == "failed"
    st = rig.d.disable(ADM, delete_data=True, confirm="")
    assert st["phase"] == "off" and "directory" not in zone_ids(rig.core)


# ---- what the administrator can do inside the domain ---------------------------------------------------------------------------------
def test_changes_inside_the_domain_need_the_admin_password_and_go_to_the_guest(rig):
    made(rig)
    with pytest.raises(Exception):
        rig.d.user_create("wrong-admin-password", "alice", "Tr1cky-Passw0rd-Long!")
    assert not any(c == "users.create" for c, _ in rig.g.calls)
    rig.d.user_create(ADM, "alice", "Tr1cky-Passw0rd-Long!", "Alice", "A", True)
    c, a = next(x for x in rig.g.calls if x[0] == "users.create")
    assert a["name"] == "alice" and a["password"] == "Tr1cky-Passw0rd-Long!" and a["must_change"] is True
    rig.d.group_change(ADM, "Domain Admins", "alice", True)
    assert ("groups.change", {"group": "Domain Admins", "member": "alice", "add": True}) in rig.g.calls
    assert "Tr1cky-Passw0rd-Long!" not in json.dumps(rig.d.doc)


def test_the_administrator_password_reset_obeys_the_password_rules(rig):
    made(rig)
    with pytest.raises(DirError) as e:
        rig.d.reset_admin_password(ADM, "short")
    assert "at least" in str(e.value) and not any(c == "administrator.reset" for c, _ in rig.g.calls)
    rig.d.reset_admin_password(ADM, "An0ther-Long-Passw0rd!")


def test_options_are_checked(rig):
    made(rig)
    with pytest.raises(DirError):
        rig.d.set_options(ADM, window="7pm")
    with pytest.raises(DirError):
        rig.d.set_options(ADM, checks_hours=48)
    rig.d.set_options(ADM, auto_update=False, window="04:10", checks_hours=12)
    c = rig.d.conf()
    assert (c["auto_update"], c["window"], c["checks_hours"]) == (False, "04:10", 12)


def test_pausing_access_closes_the_firewall_and_is_remembered(rig):
    made(rig)
    assert rig.d.pause(True, ADM)["phase"] == "paused"
    assert not next(r for r in rig.core.fw.policy()["rules"] if r["id"] == "sys-dir-machines")["enabled"]
    assert rig.d.pause(False, ADM)["phase"] == "ready"
    assert next(r for r in rig.core.fw.policy()["rules"] if r["id"] == "sys-dir-machines")["enabled"]


# ---- the build, by the root helper ---------------------------------------------------------------------------------------------------
def test_the_build_status_is_read_from_the_helper_and_a_silent_helper_is_a_failure(rig):
    p = rig.core.cfg.devops_dir / "dirbuild"
    p.mkdir(parents=True)
    assert rig.d.build_status()["state"] == "idle"
    (p / "status.json").write_text(json.dumps({"state": "running", "step": "Installing packages", "started": rig.d.now() - 60, "updated": rig.d.now() - 3}))
    assert rig.d.build_status()["state"] == "running" and rig.d.build_status()["step"] == "Installing packages"
    (p / "status.json").write_text(json.dumps({"state": "running", "started": rig.d.now() - 900, "updated": rig.d.now() - 400}))
    st = rig.d.build_status()
    assert st["state"] == "failed" and "stopped answering" in st["message"]
    (p / "status.json").write_text("not json")
    assert rig.d.build_status()["state"] == "idle"


def test_asking_for_a_build_goes_through_the_helper_once(rig):
    asked = []

    class Dev:
        def _request(self, action, **kw):
            asked.append(action)
    rig.d._dev = Dev()
    assert rig.d.start_build() is True and asked == ["dir-build"]
    p = rig.core.cfg.devops_dir / "dirbuild"
    p.mkdir(parents=True)
    (p / "status.json").write_text(json.dumps({"state": "running", "started": rig.d.now(), "updated": rig.d.now()}))
    assert rig.d.start_build() is False and asked == ["dir-build"]


# ---- the preview (Hot Staging Zone): the whole flow with nothing real --------------------------------------------------------------------
@pytest.fixture
def preview(cfg, tmp_path):
    c = VMOS(dataclasses.replace(cfg, staging=True), runtime=FakeRuntime(cfg))
    c.init(VOL, ADM)
    d = DR.Directory(c, sleep=lambda s: time.sleep(0.001))
    yield c, d
    try:
        c.lock()
    except Exception:
        pass


def test_the_preview_walks_through_every_step_and_creates_nothing(preview):
    core, d = preview
    st = d.status()
    assert st["phase"] == "off" and st["preview"] is True and st["preflight"]["ok"] and any(c["id"] == "preview" for c in st["preflight"]["checks"])
    st = d.create({"domain": "lab.local", "clients": ["machines"]}, ADM, DC_PW)
    assert st["phase"] == "working"
    for _ in range(3000):
        if d.job["state"] != "running":
            break
        time.sleep(0.01)
    st = d.status()
    assert st["phase"] == "ready" and st["demo"] is True and st["join"]["domain"] == "lab.local" and "dc1.lab.local" in st["join"]["windows_check"]
    assert "directory" not in zone_ids(core) and core.index.kv_get(f"net:{DIR_VID}") is None and not d.alive()                  # nothing was really made
    assert [m for m in core.fw.machines() if m["vid"] == DIR_VID] == []
    for call in (lambda: d.user_create(ADM, "alice", "Tr1cky-Passw0rd-Long!"), lambda: d.pause(True, ADM), lambda: d.build_now(ADM), lambda: d.update_now(ADM)):
        with pytest.raises(DirError) as e:
            call()
        assert "preview" in str(e.value)
    assert d.disable(ADM, delete_data=True)["phase"] == "off"


def test_the_preview_does_not_start_a_machine_even_when_the_watch_turns(preview):
    core, d = preview
    d.create({"domain": "lab.local", "clients": ["machines"]}, ADM, DC_PW)
    for _ in range(3000):
        if d.job["state"] != "running":
            break
        time.sleep(0.01)
    d._tick()
    assert not d.alive()


# ---- the page's data never includes secrets ------------------------------------------------------------------------------------------
def test_the_status_never_carries_passwords_or_keys(rig):
    made(rig)
    text = json.dumps(rig.d.status())
    for secret in (DC_PW, ADM, VOL):
        assert secret not in text
    for k in ("admin_password", "dc_password", "image_sha"):
        assert f'"{k}"' not in text


def test_two_threads_talking_to_the_guest_take_turns(rig):
    made(rig)
    order = []
    orig = rig.g.handle

    def slow(cmd, args, on_event):
        if cmd == "users.list":
            order.append("in")
            time.sleep(0.15)
            order.append("out")
            return {"users": []}
        return orig(cmd, args, on_event)
    rig.g.handle = slow
    ts = [threading.Thread(target=rig.d.users) for _ in range(2)]
    [t.start() for t in ts]
    [t.join(10) for t in ts]
    assert order == ["in", "out", "in", "out"]


def test_a_job_waits_for_the_domain_to_come_up_not_just_the_machine(rig):
    made(rig)
    rig.d.stop_vm(graceful=False)
    seen = []
    orig = rig.g.handle

    def hello(cmd, args, on_event):
        if cmd == "hello":
            seen.append(1)
            return {"agent": 1, "phase": "starting" if len(seen) < 4 else "running", "detail": "Starting the domain.", "ip": "10.247.0.2", "uptime": 1}
        return orig(cmd, args, on_event)
    rig.g.handle = hello
    job = rig.run_job("resume")
    assert job["state"] == "done" and len(seen) >= 4
    assert next(i for i, (c, _) in enumerate(rig.g.calls) if c == "selftest") >= 0


def test_a_domain_that_will_not_start_is_an_error_with_its_reason_and_leaves_the_dashboard(rig):
    made(rig)
    rig.d.stop_vm(graceful=False)
    orig = rig.g.handle
    rig.g.handle = lambda cmd, args, ev: {"agent": 1, "phase": "error", "detail": "The database could not be opened.", "ip": "10.247.0.2", "uptime": 1} if cmd == "hello" else orig(cmd, args, ev)
    job = rig.run_job("resume")
    assert job["state"] == "failed" and "database could not be opened" in job["error"]
    assert any(a["id"] == "job-failed" for a in rig.d.all_alerts()) and rig.d.status()["phase"] != "error"


# ---- the Internet check on the first step ----------------------------------------------------------------------------------------------
def no_image(rig):
    for p in (rig.core.cfg.dir_dir / "images").iterdir():
        p.unlink()


def test_when_the_archive_cannot_be_reached_the_page_says_why_and_how_to_look_and_the_answer_is_not_asked_for_again_at_once(rig, monkeypatch):
    no_image(rig)
    asked = []

    def fake_reach():
        asked.append(1)
        return {"ok": False, "mirror": "http://ua.archive.ubuntu.com/ubuntu", "proxy": "http://proxy.corp:3128", "why": "ua.archive.ubuntu.com refused it (403).", "tried": []}
    monkeypatch.setattr(DR.aptnet, "reach", fake_reach)
    c = next(c for c in rig.d.preflight()["checks"] if c["id"] == "internet")
    assert c["level"] == "block" and "refused it (403)" in c["detail"] and "ua.archive.ubuntu.com" in c["detail"]
    assert "curl -sSI -x http://proxy.corp:3128 http://ua.archive.ubuntu.com/ubuntu/dists/noble/InRelease" in c["fix"]
    rig.d.preflight()
    assert len(asked) == 1


def test_a_reachable_archive_adds_no_problem(rig, monkeypatch):
    no_image(rig)
    monkeypatch.setattr(DR.aptnet, "reach", lambda: {"ok": True, "mirror": DR.aptnet.DEFAULT, "proxy": "", "why": "", "tried": []})
    assert not any(c["id"] == "internet" for c in rig.d.preflight()["checks"])
