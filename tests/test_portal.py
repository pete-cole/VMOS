"""Several people on one machine: private keys per machine, the portal, and who gets the one awake slot."""
import shutil

import pytest

from conftest import ADM, VOL
from vmos.accounts import LoginError
from vmos.blockstore import DiskStore
from vmos.core import VMOS, VMLocked, VMOSError
from vmos.crypto import StreamEnc
from vmos.portal import Portal, PortalAuth, PortalLocked

ALICE, BOB, OPS = "Alice-Pass-2026!x", "Bobby-Pass-2026!x", "Ops-Pass-2026!xy"


class FakeRuntime:
    """Stands in for QEMU: one machine at a time, same interface."""
    def __init__(self, cfg): self.cfg, self.vm = cfg, None
    @property
    def active(self): return self.vm
    def start(self, vm, sock, ram_state=None, key=None, vnc_display=0):
        (self.cfg.ram_dir / vm["id"] / "outbox").mkdir(parents=True, exist_ok=True)
        self.vm = vm["id"]
        return {"vnc": "127.0.0.1:5900", "vnc_password": "x", "resumed": bool(ram_state)}
    def freeze(self, out, key):
        out.write_bytes(b"VMOSRAM1" + StreamEnc(key).seal(b"ram")); self.stop()
    def stop(self):
        shutil.rmtree(self.cfg.ram_dir / self.vm, ignore_errors=True); self.vm = None


class Clock:
    def __init__(self): self.t = 1_000_000.0
    def __call__(self): return self.t


@pytest.fixture
def world(cfg):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    core.init(VOL, ADM)
    clock = Clock()
    portal = Portal(core, clock=clock)
    users = {n: core.create_user(n, pw, "user", ADM) for n, pw in (("alice", ALICE), ("bob", BOB))}
    vms = {n: core.create_vm(f"{n}'s desk", 0.01, 256, 1, owner=users[n]["id"], recovery=(n == "bob")) for n in users}
    yield core, portal, clock, users, vms
    portal.stop()
    if core.vault.unlocked:
        core.lock()


def test_a_private_machine_is_sealed_from_the_person_running_the_server(world):
    core, portal, clock, users, vms = world
    vid = vms["alice"]["id"]
    assert "recovery_code" not in vms["alice"] and vms["bob"]["recovery_code"].count("-") >= 3
    with pytest.raises(VMLocked):
        core._store(vid)
    with pytest.raises(VMLocked):
        core.open_vm(vid)                                              # the operator console has no way in
    with pytest.raises(VMLocked):
        core.snapshots(vid)
    assert core.thumbnail(vid) is None and core.vmkeys == {}
    v = core.vault                                                       # and the vault's master key is not the key to it
    with pytest.raises(Exception):
        DiskStore.open(core._vmdir(vid), vid, v.subkey(f"disk:{vid}:disk0", 64), v.subkey(f"mac:{vid}"), v.subkey(f"meta:{vid}"), v.admin_pub, name="disk0")
    assert core.backup()["skipped"] == [vms["alice"]["name"], vms["bob"]["name"]]
    assert core.reindex(vid) == 0 and not core.index.q("SELECT 1 FROM files WHERE vm_id=?", vid)


def test_signing_in_wakes_your_machine_and_locking_freezes_it(world):
    core, portal, clock, users, vms = world
    s = portal.login("Alice", ALICE)                                    # names are not case sensitive
    st = portal.enter(s, vms["alice"]["id"])
    assert st["awake"] == vms["alice"]["id"] and core.runtime.active == vms["alice"]["id"] and vms["alice"]["id"] in core.vmkeys
    assert core.console_info() is None                                  # the operator's console cannot show it ...
    assert core.console_info(actor=users["alice"]["id"])["vm"] == vms["alice"]["id"]    # ... Alice's can
    portal.lock(s)
    assert core.runtime.active is None and core.vmkeys == {} and s.priv is None
    assert (core._vmdir(vms["alice"]["id"]) / "ram.state.enc").exists()
    with pytest.raises(PortalLocked):
        portal.session(s.token)
    portal.unlock(s.token, ALICE)
    assert portal.enter(portal.session(s.token), vms["alice"]["id"])["awake"] == vms["alice"]["id"]
    assert not (core._vmdir(vms["alice"]["id"]) / "ram.state.enc").exists()          # resumed: the frozen state is single use


def test_a_wrong_password_never_gets_in_and_is_logged_without_the_password(world):
    core, portal, clock, users, vms = world
    with pytest.raises(LoginError):
        portal.login("alice", "Wrong-Pass-2026!x")
    with pytest.raises(LoginError):
        portal.login("nobody", ALICE)
    events = core.audit.read(50)
    assert [e["event"] for e in events].count("portal.login_failed") == 1          # a burst of guesses writes one line, not a flood
    assert "Wrong-Pass" not in str(events) and ALICE not in str(events)


def test_nobody_can_wake_a_machine_that_is_not_theirs(world):
    core, portal, clock, users, vms = world
    s = portal.login("alice", ALICE)
    with pytest.raises(VMLocked):
        portal.enter(s, vms["bob"]["id"])
    assert core.runtime.active is None
    assert [m["name"] for m in portal.state(s)["machines"]] == ["alice's desk"]           # and Bob's machine is not even listed


def test_the_second_person_waits_in_line_and_is_handed_the_slot_when_the_first_locks(world):
    core, portal, clock, users, vms = world
    a, b = portal.login("alice", ALICE), portal.login("bob", BOB)
    portal.enter(a, vms["alice"]["id"])
    st = portal.enter(b, vms["bob"]["id"])
    assert st["awake"] is None and st["waiting"] == {"vm": vms["bob"]["id"], "position": 1, "ahead": 0}
    assert core.runtime.active == vms["alice"]["id"] and vms["bob"]["id"] not in core.vmkeys     # waiting never opens Bob's key
    portal.lock(a)                                                       # Alice steps away: her machine freezes, Bob's wakes
    assert core.runtime.active == vms["bob"]["id"] and portal.state(b)["awake"] == vms["bob"]["id"] and portal.state(b)["waiting"] is None
    assert core.index.vm(vms["alice"]["id"])["state"] == "suspended" and list(core.vmkeys) == [vms["bob"]["id"]]
    portal.logout(b.token)                                               # Bob leaves: nothing is awake and no key is left in memory
    assert core.runtime.active is None and core.vmkeys == {}
    portal.unlock(a.token, ALICE)
    assert portal.enter(a, vms["alice"]["id"])["awake"] == vms["alice"]["id"]


def test_someone_who_walks_away_loses_the_slot(world):
    core, portal, clock, users, vms = world
    a, b = portal.login("alice", ALICE), portal.login("bob", BOB)
    portal.enter(a, vms["alice"]["id"])
    clock.t += portal.idle_s - 5
    portal.touch(b)
    assert portal.enter(b, vms["bob"]["id"])["awake"] is None            # Alice is still within her idle time
    clock.t += 10
    portal.sweep()                                                        # now she is not: she is locked, Bob is in
    assert a.locked and a.priv is None and portal.state(b)["awake"] == vms["bob"]["id"]
    assert core.index.vm(vms["alice"]["id"])["state"] == "suspended"


def test_disabling_a_person_ends_their_session_and_freezes_their_machine(world):
    core, portal, clock, users, vms = world
    a = portal.login("alice", ALICE)
    portal.enter(a, vms["alice"]["id"])
    core.set_user(users["alice"]["id"], ADM, disabled=True)
    with pytest.raises(PortalAuth):
        portal.session(a.token)
    assert core.runtime.active is None and core.vmkeys == {}
    with pytest.raises(LoginError):
        portal.login("alice", ALICE)


def test_a_person_can_take_the_slot_from_the_operators_own_machine(world):
    core, portal, clock, users, vms = world
    mine = core.create_vm("Operator box", 0.01, 256, 1)
    core.open_vm(mine["id"])
    a = portal.login("alice", ALICE)
    assert portal.enter(a, vms["alice"]["id"])["awake"] == vms["alice"]["id"]
    assert core.index.vm(mine["id"])["state"] == "suspended"
    core.open_vm(mine["id"])                                              # the operator may take it back; Alice's machine is frozen, not lost
    assert core.index.vm(vms["alice"]["id"])["state"] == "suspended" and core.vmkeys == {}
    assert portal.state(a)["awake"] is None
    assert portal.enter(a, vms["alice"]["id"])["awake"] == vms["alice"]["id"]


def test_operator_actions_that_would_reach_into_a_private_machine_are_refused(world):
    core, portal, clock, users, vms = world
    a = portal.login("alice", ALICE)
    portal.enter(a, vms["alice"]["id"])
    for call in (lambda: core.snapshot(vms["alice"]["id"]), lambda: core.snapshots(vms["alice"]["id"]), lambda: core.open_vm(vms["alice"]["id"]),
                 lambda: core.restore(vms["alice"]["id"], "x"), lambda: core.transfer(vms["alice"]["id"], "a.txt", vms["bob"]["id"], ADM)):
        with pytest.raises(VMOSError):
            call()
    assert core.thumbnail(vms["alice"]["id"]) is None
    assert core.snapshot(vms["alice"]["id"], actor=users["alice"]["id"])["kind"] == "manual"      # her own session can


def test_cycling_and_restore_skip_private_machines(world):
    core, portal, clock, users, vms = world
    a = core.create_vm("A", 0.01, 256, 1)
    b = core.create_vm("B", 0.01, 256, 1)
    core.open_vm(a["id"])
    assert core.cycle()["vm"] == b["id"] and core.cycle()["vm"] == a["id"]


def test_deleting_a_person_cannot_strand_their_machines(world):
    core, portal, clock, users, vms = world
    with pytest.raises(VMOSError, match="unreadable"):
        core.delete_user(users["alice"]["id"], ADM)                      # Alice alone holds hers and there is no recovery code
    core.delete_user(users["bob"]["id"], ADM)                            # Bob's has a recovery code, so it can still be rescued
    with pytest.raises(VMOSError):
        core.recover_vm(vms["bob"]["id"], "AAAAAAAA-AAAAAAAA", users["alice"]["id"], ADM)
    core.recover_vm(vms["bob"]["id"], vms["bob"]["recovery_code"], users["alice"]["id"], ADM)
    s = portal.login("alice", ALICE)
    assert {m["name"] for m in portal.state(s)["machines"]} == {"alice's desk", "bob's desk"}
    assert portal.enter(s, vms["bob"]["id"])["awake"] == vms["bob"]["id"]
    events = core.audit.read(80)
    assert "vm.recovered" in [e["event"] for e in events] and vms["bob"]["recovery_code"] not in str(events)


def test_the_same_person_on_a_second_device_takes_their_machine_with_them(world):
    core, portal, clock, users, vms = world
    va = vms["alice"]["id"]
    phone, laptop = portal.login("alice", ALICE), portal.login("alice", ALICE)
    assert portal.enter(phone, va)["awake"] == va
    assert portal.enter(laptop, va)["awake"] == va and portal.state(phone)["awake"] is None       # it moved; no waiting behind herself
    portal.lock(phone)                                                                          # the old device locking must not freeze it
    assert core.runtime.active == va and va in core.vmkeys
    portal.logout(laptop.token)
    assert core.runtime.active is None and core.vmkeys == {}


def test_a_machine_that_fails_to_be_made_leaves_nothing_behind(world, monkeypatch):
    core, portal, clock, users, vms = world
    before = {v["id"] for v in core.index.vms()}
    monkeypatch.setattr(core, "_make_nvram", lambda vid: (_ for _ in ()).throw(VMOSError("boom")))
    monkeypatch.setattr("vmos.fetcher.firmware_for", lambda p: "uefi")
    monkeypatch.setattr("vmos.core.find_ovmf", lambda *a: ("x", "y"))
    iso = core.cfg.images_dir; iso.mkdir(parents=True, exist_ok=True)
    f = iso / "x.iso"; f.write_bytes(b"\0" * 32768 + b"\x01CD001\x01" + b"\0" * 4096)
    with pytest.raises(VMOSError, match="boom"):
        core.create_vm("Doomed", 0.01, 256, 1, iso_path=str(f), owner=users["alice"]["id"], recovery=True)
    assert {v["id"] for v in core.index.vms()} == before and core.vmkeys == {}
    assert not core.index.q("SELECT 1 FROM keywraps WHERE vm_id NOT IN (?,?)", *before)
    assert sorted(p.name for p in core.cfg.vault_dir.glob("vms/*")) == sorted(before)


def test_a_person_can_back_up_their_own_private_machine(world):
    core, portal, clock, users, vms = world
    va = vms["alice"]["id"]
    assert core.backup()["sectors"] == 0                                            # the operator's backup cannot read it
    a = portal.login("alice", ALICE)
    r = portal.backup(a, va)                                                         # asleep: her key is borrowed for the copy, then let go
    assert core.vmkeys == {}
    d = core.cfg.backup_dir / r["dir"]
    assert (d / f"{va}.disk0.diff").exists() and (d / f"{va}.meta").exists() and not (d / f"{vms['bob']['id']}.disk0.diff").exists()
    assert b"alice" not in (d / f"{va}.disk0.diff").read_bytes()
    with pytest.raises(VMLocked):
        portal.backup(a, vms["bob"]["id"])                                           # and only her own
    portal.enter(a, va)
    assert portal.backup(a, va)["dir"] != r["dir"] and list(core.vmkeys) == [va]    # awake: the key she already has stays loaded
    assert [e for e in core.audit.read(80) if e["event"] == "backup.done"][-1]["actor"] == users["alice"]["id"]


def test_locking_the_platform_ends_every_session_and_forgets_every_key(world):
    core, portal, clock, users, vms = world
    a = portal.login("alice", ALICE)
    portal.enter(a, vms["alice"]["id"])
    portal.clear()
    core.lock()
    assert portal.sessions == {} and core.vmkeys == {}
    with pytest.raises(PortalAuth):
        portal.login("alice", ALICE)                                      # sealed: nobody can sign in until the operator unlocks it
