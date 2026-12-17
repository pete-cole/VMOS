"""The directory server's runner (vmos/dirrun.py): the program that holds the disk key, the data disk, the disk server and the machine, apart from the rest of VMOS. The same Runner is
called directly in the tests of the directory manager and over its socket here, so both ways are covered. The machine is a fake process; the data disk is the real encrypted store."""
import base64
import dataclasses
import json
import os
import socket
import threading
import time

import pytest

from vmos import dirrun as R
from vmos.config import Config
from vmos.dirmodel import DIR_VID
from vmos.fw import compile as C

ISO = "vmos-dir-20261217-000000.iso"
MAC = "52:54:00:aa:bb:01"
KEY = base64.b64encode(bytes(range(32))).decode()


class Proc:
    pid = 777

    def __init__(self, ignores_powerdown=False):
        self.rc, self.ignores = None, ignores_powerdown
        self.killed = False

    def poll(self):
        return self.rc

    @property
    def returncode(self):
        return self.rc

    def kill(self):
        self.killed, self.rc = True, -9

    def wait(self, timeout=None):
        return self.rc


class Qmp:
    def __init__(self, proc):
        self.proc, self.cmds = proc, []

    def cmd(self, name, **kw):
        self.cmds.append(name)
        if name == "system_powerdown" and not self.proc.ignores:
            self.proc.rc = 0

    def close(self):
        pass


@pytest.fixture
def cfg(tmp_path):
    base = Config()
    c = dataclasses.replace(base, vault_dir=tmp_path / "vault", dir_dir=tmp_path / "dir", dir_runner="local", dir_run_env=str(tmp_path / "run"), qemu_bin="sh")
    (c.dir_dir / "images").mkdir(parents=True)
    (c.dir_dir / "images" / ISO).write_bytes(b"x" * 100)
    (tmp_path / "run").mkdir()
    return c


@pytest.fixture
def rn(cfg):
    box = {}

    def spawn(cmd, **kw):
        box["cmd"] = cmd
        box["proc"] = Proc(box.get("ignores", False))
        open(box["qmp_path"], "w").close()                                                         # the machine makes its control socket
        return box["proc"]

    def qmp(path, timeout=0):
        box["q"] = Qmp(box["proc"])
        return box["q"]
    r = R.Runner(cfg, spawn=spawn, qmp=qmp, sleep=lambda s: time.sleep(0.001))
    r.box = box
    box["qmp_path"] = r.p("qmp")
    yield r
    try:
        r.call("vm.stop", {"graceful": False})
    except Exception:
        pass


def start_args(**kw):
    return {"mem": 1536, "cpus": 2, "iso": ISO, "ifname": C.tap_name(DIR_VID), "mac": MAC, **kw}


def ready(rn):
    rn.call("key.set", {"key": KEY, "admin_pub": "ab" * 32})
    rn.call("store.create", {"size_gb": 1})


def err(rn, cmd, args=None):
    with pytest.raises(R.RunnerError) as e:
        rn.call(cmd, args)
    return e.value


# ---- the request itself is checked, whatever sent it ---------------------------------------------------------------------------------------
def test_unknown_or_odd_commands_are_refused_and_never_run_anything(rn):
    for cmd in ("", "vm", "vm.start.extra", "../etc", "vm.__class__", "VM.START", None, 5):
        assert err(rn, cmd).code == "bad", cmd
    assert err(rn, "vm.status", {"nope": 1}).code == "bad"                                         # an argument it does not know


def test_a_failure_inside_a_handler_comes_back_as_an_error_and_the_runner_goes_on(rn):
    rn.c_vm_status = lambda: 1 / 0
    e = err(rn, "vm.status")
    assert e.code == "error" and "ZeroDivisionError" in str(e)
    del rn.c_vm_status
    assert rn.call("vm.status")["alive"] is False


# ---- the key ------------------------------------------------------------------------------------------------------------------------------------------
def test_the_key_is_checked_held_in_memory_and_given_back_only_on_request(rn):
    assert err(rn, "key.get").code == "nokey"
    for bad in ("", "not base64!!", base64.b64encode(b"short").decode(), base64.b64encode(bytes(33)).decode()):
        assert err(rn, "key.set", {"key": bad}).code == "bad"
    rn.call("key.set", {"key": KEY, "admin_pub": "ab" * 32})
    assert rn.call("key.get") == {"key": KEY, "admin_pub": "ab" * 32} and rn.call("vm.status")["key"] is True
    rn.call("key.drop")
    assert rn.key is None and rn.call("vm.status")["key"] is False


def test_the_key_cannot_be_changed_or_dropped_under_a_running_machine(rn):
    ready(rn)
    rn.call("vm.start", start_args())
    assert err(rn, "key.drop").code == "busy"
    assert err(rn, "key.set", {"key": base64.b64encode(bytes(32)).decode()}).code == "busy"
    rn.call("key.set", {"key": KEY})                                                               # the same key again is fine (VMOS unlocking hands it over every time)
    assert rn.call("vm.status")["alive"] is True


# ---- starting the machine ---------------------------------------------------------------------------------------------------------------------
def test_only_the_directorys_own_names_and_sane_numbers_start_a_machine(rn):
    ready(rn)
    for bad, code in ((start_args(iso="../../etc/passwd"), "bad"), (start_args(iso="vmos-dir-nothere.iso"), "bad"), (start_args(iso="other.iso"), "bad"), (start_args(ifname="vtd1ec7000ab"), "bad"),
                      (start_args(ifname="eth0"), "bad"), (start_args(mac="zz"), "bad"), (start_args(mac="52:54:00:aa:bb:01; rm -rf /"), "bad"), (start_args(mem=1), "bad"),
                      (start_args(mem=10 ** 9), "bad"), (start_args(cpus=0), "bad"), (start_args(cpus=99), "bad")):
        assert err(rn, "vm.start", bad).code == code, bad
    assert "cmd" not in rn.box


def test_a_machine_needs_the_key_and_the_data_disk(rn):
    assert err(rn, "vm.start", start_args()).code == "nokey"
    rn.call("key.set", {"key": KEY})
    assert err(rn, "vm.start", start_args()).code == "nostore"


def test_the_machine_is_started_with_the_encrypted_disk_the_read_only_disc_and_its_port(rn, cfg):
    ready(rn)
    assert rn.call("vm.start", start_args())["pid"] == 777
    cmd = " ".join(rn.box["cmd"])
    assert f"filename={cfg.dir_dir / 'images' / ISO},read-only=on" in cmd and "driver=nbd" in cmd and f"ifname={C.tap_name(DIR_VID)}" in cmd and f"mac={MAC}" in cmd
    assert str(cfg.dir_run_dir / "dir.ctl") in cmd and str(cfg.dir_run_dir / "dir.pid") in cmd and os.path.exists(cfg.dir_run_dir / "dir.nbd")
    st = rn.call("vm.status")
    assert st["alive"] and st["pid"] == 777 and st["since"] > 0 and st["store"] is True and st["proto"] == R.PROTO
    assert rn.call("vm.start", start_args())["already"] is True                                    # asked twice: still one machine


def test_a_second_start_after_the_machine_ended_by_itself_cleans_up_first(rn):
    ready(rn)
    rn.call("vm.start", start_args())
    rn.box["proc"].rc = 1
    assert rn.call("vm.status")["alive"] is False and rn.call("vm.status")["exit"] == 1
    rn.call("vm.start", start_args())
    assert rn.call("vm.status")["alive"] is True


# ---- stopping ----------------------------------------------------------------------------------------------------------------------------------------------
def test_stop_asks_nicely_first_and_only_then_forces(rn):
    ready(rn)
    rn.call("vm.start", start_args())
    rn.call("vm.stop", {"graceful": True, "timeout": 1})
    assert rn.box["q"].cmds == ["system_powerdown"] and not rn.box["proc"].killed
    assert rn.call("vm.status")["alive"] is False and rn.call("vm.status")["store"] is False and not os.path.exists(rn.p("nbd"))
    rn.box["ignores"] = True                                                                       # a machine that ignores the power button is killed in the end
    rn.powerdown_wait = 0.1
    rn.call("vm.start", start_args())
    rn.call("vm.stop", {"graceful": True, "timeout": 1})
    assert rn.box["proc"].killed


def test_stop_after_the_agent_was_asked_waits_for_it_before_the_power_button(rn):
    ready(rn)
    rn.call("vm.start", start_args())
    proc = rn.box["proc"]
    threading.Timer(0.05, lambda: setattr(proc, "rc", 0)).start()                                  # the agent shuts the machine down by itself
    rn.call("vm.stop", {"graceful": True, "timeout": 5, "asked": True})
    assert "q" not in rn.box and not proc.killed


def test_shutting_the_runner_down_powers_the_machine_off_cleanly(rn):
    ready(rn)
    rn.call("vm.start", start_args())
    rn.shutdown()
    assert rn.box["q"].cmds == ["system_powerdown"] and rn.call("vm.status")["alive"] is False


def test_once_the_server_is_shutting_down_nothing_can_start_the_machine_again(rn):
    ready(rn)
    rn.call("vm.start", start_args())
    rn.shutdown()
    e = err(rn, "vm.start", start_args())
    assert e.code == "busy" and "shutting down" in str(e) and rn.call("vm.status")["alive"] is False


# ---- the data disk -----------------------------------------------------------------------------------------------------------------------------------
def test_the_data_disk_is_made_once_with_the_directorys_own_key_and_restore_points_work(rn, cfg):
    assert err(rn, "store.create", {"size_gb": 1}).code == "nokey"
    rn.call("key.set", {"key": KEY, "admin_pub": "ab" * 32})
    assert err(rn, "store.create", {"size_gb": 0}).code == "bad"
    assert rn.call("store.create", {"size_gb": 1}) == {"created": True} and rn.call("store.create", {"size_gb": 1}) == {"created": False}
    assert oct((cfg.vault_dir / "directory").stat().st_mode & 0o777) == "0o700"
    rn.call("vm.start", start_args())
    assert rn.call("store.snaps")["snaps"] == []
    sid = rn.call("store.snapshot", {"kind": "manual"})["id"]
    assert sid and [s["id"] for s in rn.call("store.snaps")["snaps"]] == [sid] and err(rn, "store.snapshot", {"kind": "weird"}).code == "bad"
    assert err(rn, "store.restore", {"id": sid}).code == "busy"                                    # not under a running machine
    rn.call("vm.stop", {"graceful": False})
    assert rn.call("store.restore", {"id": sid}) == {"started": True}
    for _ in range(500):
        if rn.call("vm.status")["op"]["state"] != "running":
            break
        time.sleep(0.02)
    assert rn.call("vm.status")["op"]["state"] == "done" and rn.call("vm.status")["store"] is False
    assert rn.call("store.restore", {"id": "nope"}) == {"started": True}
    for _ in range(500):
        if rn.call("vm.status")["op"]["state"] != "running":
            break
        time.sleep(0.02)
    assert rn.call("vm.status")["op"]["state"] == "failed" and rn.call("vm.status")["op"]["error"]


def test_a_different_key_cannot_open_the_data_disk(rn):
    ready(rn)
    rn.call("key.drop")
    rn.call("key.set", {"key": base64.b64encode(bytes(range(1, 33))).decode(), "admin_pub": "ab" * 32})
    e = err(rn, "vm.start", start_args())
    assert e.code == "error" and not rn.call("vm.status")["alive"]


# ---- the socket -------------------------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def served(rn, cfg):
    path = cfg.dir_run_dir / "runner.sock"
    srv = R.Server(rn, path)
    srv.start()
    yield rn, srv, R.RunnerClient(path)
    srv.stop()


def test_the_socket_is_private_and_answers_the_same_as_a_direct_call(served):
    rn, srv, cl = served
    assert oct(os.stat(srv.path).st_mode & 0o777) == "0o600" and oct(os.stat(os.path.dirname(srv.path)).st_mode & 0o777) in ("0o700", "0o755", "0o775")
    assert cl.call("vm.status") == rn.call("vm.status")
    cl.call("key.set", {"key": KEY, "admin_pub": "ab" * 32})
    assert cl.call("key.get")["key"] == KEY and rn.key == bytes(range(32))
    cl.call("store.create", {"size_gb": 1})
    assert cl.call("vm.start", start_args())["pid"] == 777 and cl.call("vm.status")["alive"]
    cl.call("vm.stop", {"graceful": True, "timeout": 1})
    assert not cl.call("vm.status")["alive"]


def test_refusals_cross_the_socket_with_their_code_and_the_service_survives_garbage(served):
    rn, srv, cl = served
    with pytest.raises(R.RunnerError) as e:
        cl.call("vm.start", start_args(iso="../x"))
    assert e.value.code == "bad"
    for junk in (b"not json\n", b"[]\n", b"{}\n", b'{"cmd": 5}\n', b"\x00\xff\n", b"{" * 1000 + b"\n"):
        s = socket.socket(socket.AF_UNIX)
        s.connect(srv.path)
        s.sendall(junk)
        out = json.loads(s.recv(65536).split(b"\n")[0])
        s.close()
        assert out["ok"] is False and out["code"] == "bad", junk
    assert cl.call("vm.status")["proto"] == R.PROTO                                                # still there


def test_a_runner_that_is_not_running_is_reported_as_down(cfg):
    e = None
    try:
        R.RunnerClient(cfg.dir_run_dir / "nothing.sock").call("vm.status")
    except R.RunnerError as x:
        e = x
    assert e is not None and e.code == "down" and "not running" in str(e)


def test_only_the_service_user_and_root_may_talk_to_the_runner(served):
    _, srv, _ = served
    a, b = socket.socketpair(socket.AF_UNIX)
    assert srv._allowed(a) is True
    a.close()
    b.close()
    real = os.geteuid
    os.geteuid = lambda: 12345                                                                      # pretend the service runs as someone else: this process is then a stranger to it
    try:
        a, b = socket.socketpair(socket.AF_UNIX)
        assert srv._allowed(a) is (real() == 0)
    finally:
        os.geteuid = real
