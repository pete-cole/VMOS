"""The directory keeps running: through a lock of VMOS, through a restart of VMOS, and (because it has its own key) it comes back after the whole server restarts by itself as
soon as VMOS is unlocked once. The machine and its agent are fakes (as in test_directory.py); the vault, the records, the key wrapping and the firewall are real."""
import os
import time

import pytest

from conftest import VOL
from test_directory import ADM, DC_PW, DIR_VID, Chan, DR, DirError, core, made, rig  # noqa: F401  (fixtures)
from vmos import dirstate as S


def second(rig, **kw):
    """A second Directory object on the same core: what a restarted VMOS has."""
    return DR.Directory(rig.core, channel=lambda path: Chan(rig.g), sleep=lambda s: time.sleep(0.001), **({"spawn": rig.spawn, "qmp": lambda *a, **k: None} if "runner" not in kw else {}), **kw)


def wait_alive(d, n=300):
    for _ in range(n):
        if d.alive() and not d.starting:
            return True
        time.sleep(0.02)
    return False


def fw_port(rig):
    rig.core.fw.attach = lambda vid: ({"ifname": "", "mac": "52:54:00:aa:bb:01"}, "")             # a new firewall object after every unlock: the rig's pretend port again


def test_a_lock_leaves_the_machine_running_and_the_key_where_it_is(rig):
    made(rig)
    proc, n = rig.spawned[-1][1], len(rig.spawned)
    rig.core.lock()
    assert not rig.d.vault_up() and rig.d.alive() and proc.rc is None and rig.d.key is not None and rig.d.rn.key == rig.d.key
    rig.d._tick()
    rig.d._tick()
    assert rig.d.alive() and len(rig.spawned) == n and rig.d.guest["hello"]["phase"] == "running"      # the watch carries on: ping, clock, health


def test_audit_events_made_while_locked_are_kept_encrypted_and_written_at_the_next_unlock(rig):
    made(rig)
    rig.core.lock()
    rig.d.audit("probe", note="made while locked")
    assert rig.d._doc_get("aq")[0]["e"] == "probe"
    assert b"made while locked" not in (rig.d.vm_dir / "state.enc").read_bytes()
    rig.core.unlock(VOL)
    assert not rig.d._doc_get("aq")
    ev = [e for e in rig.core.audit.read(500) if e.get("event") == "directory.probe"]
    assert ev and ev[-1]["note"] == "made while locked" and ev[-1]["queued_at"] > 0


def test_a_machine_that_stops_while_locked_is_started_again_on_the_port_it_had(rig):
    made(rig)
    rig.spawned[-1][1].rc = 1
    n = len(rig.spawned)
    rig.core.lock()
    rig.d.next_try = 0
    rig.d._tick()
    assert wait_alive(rig.d) and len(rig.spawned) == n + 1 and not rig.d.vault_up()


def test_without_its_port_a_locked_directory_waits_for_the_unlock_and_then_starts(rig):
    made(rig)
    rig.d._doc_set("net", {"ifname": "vtd1ec7000ad", "mac": "52:54:00:aa:bb:01"})
    rig.d._port_exists = lambda name: False
    rig.spawned[-1][1].rc = 1
    n = len(rig.spawned)
    rig.core.lock()
    rig.d.next_try = 0
    rig.d._tick()
    assert not rig.d.alive() and len(rig.spawned) == n and "Yado One is locked" in rig.d.all_alerts()[0]["detail"]
    rig.core.unlock(VOL)
    fw_port(rig)
    rig.d.next_try = 0
    rig.d._tick()
    assert wait_alive(rig.d) and len(rig.spawned) == n + 1


def test_after_the_whole_server_restarts_the_first_unlock_brings_the_key_back_and_the_directory_up(rig):
    made(rig)
    rig.d.stop()                                                                                   # (the old program, its runner and its key are gone)
    fresh = second(rig)
    rig.core.lock()
    rig.core.directory = fresh
    assert fresh.sealed and fresh.key is None and fresh.conf()["enabled"] is False                 # nothing can be read without the key
    n = len(rig.spawned)
    fresh._tick()
    assert not fresh.alive() and len(rig.spawned) == n                                             # and nothing is started
    rig.core.unlock(VOL)
    fw_port(rig)
    assert not fresh.sealed and fresh.conf()["domain"] == "lab.local" and fresh.rn.key == fresh.key
    fresh._tick()
    assert wait_alive(fresh) and len(rig.spawned) == n + 1 and fresh.guest["hello"]["phase"] == "running"
    fresh.stop()


def test_a_restart_of_vmos_picks_up_a_directory_that_is_running_even_while_locked(rig):
    made(rig)
    n = len(rig.spawned)
    rig.core.lock()
    fresh = second(rig, runner=rig.d.rn)                                                           # the runner (a service of its own) kept running
    fresh._try_adopt()
    assert fresh.key == rig.d.key and fresh.conf()["domain"] == "lab.local"
    fresh._tick()
    assert fresh.alive() and len(rig.spawned) == n and fresh.chan is not None and fresh.guest["hello"]["phase"] == "running"
    fresh._set_alerts("x", [])
    assert not fresh.sealed


def test_the_key_is_only_ever_on_disk_wrapped_and_the_records_cannot_be_read_without_it(rig):
    made(rig)
    key = rig.d.key
    for root, _, files in os.walk(rig.d.vm_dir):
        for f in files:
            path = os.path.join(root, f)
            if os.path.getsize(path) > (1 << 20):                                                  # the data disk's own (encrypted, sparse) files are checked in test_blockstore
                continue
            raw = open(path, "rb").read()
            assert key not in raw and DC_PW.encode() not in raw, f
    for f in ("key.wrap", "state.enc"):
        assert oct((rig.d.vm_dir / f).stat().st_mode & 0o777) == "0o600"
    with pytest.raises(S.StateError):
        S.unwrap_key(rig.d.vm_dir, os.urandom(32))                                                 # not with another vault's key
    with pytest.raises(S.StateError):
        S.load_state(rig.d.vm_dir, os.urandom(32))
    assert S.unwrap_key(rig.d.vm_dir, rig.d._wrap_key()) == key


def test_a_key_file_that_cannot_be_opened_is_a_critical_alert_and_never_a_reason_to_make_a_new_directory(rig):
    made(rig)
    rig.d.stop()
    raw = bytearray((rig.d.vm_dir / "key.wrap").read_bytes())
    raw[20] ^= 0xFF
    (rig.d.vm_dir / "key.wrap").write_bytes(bytes(raw))
    fresh = second(rig)
    rig.core.lock()
    rig.core.directory = fresh
    rig.core.unlock(VOL)
    al = fresh.all_alerts()
    assert fresh.sealed and al[0]["level"] == "critical" and "key" in al[0]["title"].lower()
    assert DIR_VID in fresh.service_machines()                                                     # the firewall still knows the machine: its rules are not thrown away
    rig.d.preflight = fresh.preflight = lambda: {"ok": True, "checks": []}
    with pytest.raises(DirError) as e:
        fresh.create({"domain": "other.local", "clients": ["machines"]}, ADM, DC_PW)
    assert "already exists" in str(e.value) and (rig.d.vm_dir / "key.wrap").exists()


def test_switching_off_with_the_data_kept_lets_the_runner_forget_the_key_and_switching_on_gives_it_again(rig):
    made(rig)
    rig.d.disable(ADM)
    assert rig.d.rn.key is None and rig.d.key is not None and rig.d.conf()["kept"] is True        # nothing runs, so nothing holds the key but the records' owner
    rig.d.preflight = lambda: {"ok": True, "checks": []}
    rig.d.switch_on(ADM)
    for _ in range(3000):
        if rig.d.job["state"] != "running":
            break
        time.sleep(0.01)
    assert rig.d.job["state"] == "done", rig.d.job["error"]
    assert rig.d.alive() and rig.d.rn.key == rig.d.key


def test_the_directory_cannot_be_switched_off_without_the_admin_password_even_when_vmos_is_unlocked(rig):
    made(rig)
    with pytest.raises(Exception):
        rig.d.disable("wrong-admin-password")
    with pytest.raises(Exception):
        rig.d.disable("")
    assert rig.d.alive() and rig.d.conf()["enabled"]
