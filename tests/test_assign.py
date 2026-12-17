"""Handing an existing machine to a person: the operator builds and configures it as an ordinary machine, then seals it under that person's own key.

Everything here uses real stores and keys; only the hypervisor is pretended. What is checked is the promise: the contents, the restore points and the
waiting files all arrive intact under the new key, the operator can no longer reach them, and no interruption leaves a machine half done."""
import os
import threading
import time

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from test_portal import ALICE, BOB, FakeRuntime
from vmos import blockstore
from vmos.api import create_app
from vmos.blockstore import SECTOR, DiskStore, IntegrityError
from vmos.core import VMOS, VMLocked, VMOSError
from vmos.portal import Portal

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
H = {"X-VMOS": "1"}
post = lambda c, u, **j: c.post(u, json=j, headers=H)


def wait(cond, t=60):
    end = time.time() + t
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def finished(core, vid, t=60):
    assert wait(lambda: core.assign_status(vid)["status"] != "copying", t), "the hand-over never finished"
    return core.assign_status(vid)


PATTERN = {0: b"MBR-and-boot" * 40, 5 * SECTOR: b"Quarterly numbers, not for the operator" * 20, 300 * SECTOR + 17: b"unaligned\x00tail" * 9, (2 << 20) + SECTOR: bytes(range(256)) * 16}


@pytest.fixture
def world(cfg):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    core.init(VOL, ADM)
    users = {n: core.create_user(n, pw, "user", ADM) for n, pw in (("alice", ALICE), ("bob", BOB))}
    vm = core.create_vm("Staged desk", 0.01, 256, 1)                       # an ordinary machine: nobody owns it yet
    vid = vm["id"]
    st = core._store(vid)
    for off, data in PATTERN.items():
        st.write(off, data)
    st.flush()
    yield core, users, vid
    if core.vault.unlocked:
        for j in core._assigning.values():
            if j["status"] == "copying":
                wait(lambda: j["status"] != "copying", 10)
        try:
            core.lock()
        except Exception:
            pass


def contents(st):
    return {off: st.read(off, len(data)) for off, data in PATTERN.items()}


def sign_in(core, name, pw):
    portal = Portal(core)
    s = portal.login(name, pw)
    return portal, s


def assign(core, vid, uid, recovery=False, pw=ADM):
    core.assign_vm(vid, uid, recovery, pw)
    return finished(core, vid)


# ---- the promise ----------------------------------------------------------------------------------------------------------------
def test_a_staged_machine_becomes_the_persons_and_the_operator_loses_it(world):
    core, users, vid = world
    st = core._store(vid)
    snap = st.take_snapshot("manual")                                     # a restore point made while it was being staged
    st.write(0, b"changed after the restore point")
    st.flush()
    assert core.accounts.keyed(vid) is False
    r = assign(core, vid, users["alice"]["id"])
    assert r["status"] == "done" and r["pct"] == 100 and r["to_name"] == "alice" and r["error"] == ""
    assert core.accounts.keyed(vid) and core.accounts.holders(vid) == [users["alice"]["id"]] and not core.accounts.has_recovery(vid)
    with pytest.raises(VMLocked):
        core._store(vid)                                                  # the operator's console has no way in
    with pytest.raises(VMLocked):
        core.open_vm(vid)
    with pytest.raises(VMLocked):
        core.snapshots(vid)
    v = core.vault                                                        # and the vault's master key no longer opens it
    with pytest.raises(Exception):
        DiskStore.open(core._vmdir(vid), vid, v.subkey(f"disk:{vid}:disk0", 64), v.subkey(f"mac:{vid}"), v.subkey(f"meta:{vid}"), v.admin_pub, name="disk0")
    assert core.backup()["skipped"] == ["Staged desk"]
    names = sorted(p.name for p in (core._vmdir(vid).parent).iterdir())
    assert names == [vid], "no half-made copy or old folder may be left behind"
    assert not (core._vmdir(vid) / "READY").exists()
    ev = [e["event"] for e in core.audit.read(80)]
    assert "vm.assigned" in ev and "admin.ok" in ev
    assert [e for e in core.audit.read(80) if e["event"] == "vm.assigned"][-1]["owner"] == users["alice"]["id"]
    portal, s = sign_in(core, "alice", ALICE)                             # she signs in: everything is there, unchanged
    portal.enter(s, vid)
    st = core._store(vid)
    assert st.read(5 * SECTOR, len(PATTERN[5 * SECTOR])) == PATTERN[5 * SECTOR]
    assert st.read(300 * SECTOR + 17, len(PATTERN[300 * SECTOR + 17])) == PATTERN[300 * SECTOR + 17]
    assert st.read((2 << 20) + SECTOR, 4096) == PATTERN[(2 << 20) + SECTOR]
    assert st.read(0, 31) == b"changed after the restore point"[:31]
    assert [x["id"] for x in st.snaps] == [snap["id"]]                    # the restore point came with it ...
    st.restore(snap["id"])
    assert st.read(0, 12) == b"MBR-and-boot"                              # ... and still takes the machine back to how it was
    assert st.read(5 * SECTOR, 9) == b"Quarterly"
    portal.stop()


def test_nothing_of_the_machine_stays_readable_under_the_old_key(world):
    core, users, vid = world
    needle = b"Quarterly numbers, not for the operator"
    assert needle not in (core._vmdir(vid) / "disk0" / "disk.xts").read_bytes()          # it was always ciphertext ...
    before = (core._vmdir(vid) / "disk0" / "disk.xts").read_bytes()
    assign(core, vid, users["alice"]["id"])
    after = (core._vmdir(vid) / "disk0" / "disk.xts").read_bytes()
    assert after != before and needle not in after                        # ... and now it is different ciphertext
    # reading the new files with the old keys yields nothing but noise
    v = core.vault
    from vmos.crypto import xts
    old = xts(v.subkey(f"disk:{vid}:disk0", 64), 5, after[5 * SECTOR:6 * SECTOR], False)
    assert not old.startswith(b"Quarterly")


def test_the_machines_search_entries_favourites_thumbnail_and_scan_results_are_dropped(world):
    core, users, vid = world
    core.index.replace_files(vid, [("/docs/secret.txt", 10, 1.0, "0:1", "the secret plan")])
    core.index.x("INSERT INTO favorites(kind,vm_id,path,label) VALUES('file',?,?,?)", vid, "/docs/secret.txt", "secret")
    core._vmdir(vid).joinpath("thumb.enc").write_bytes(b"old screenshot")
    core.vuln.store.save("m-" + vid, {"report": {"at": 1}})
    core.vuln.docs["m-" + vid] = {"report": {"at": 1}}
    assert core.index.q("SELECT 1 FROM files WHERE vm_id=?", vid)
    assign(core, vid, users["alice"]["id"])
    assert not core.index.q("SELECT 1 FROM files WHERE vm_id=?", vid) and not core.index.q("SELECT 1 FROM fts WHERE vm_id=?", vid)
    assert not core.index.q("SELECT 1 FROM favorites WHERE vm_id=?", vid)
    assert not (core._vmdir(vid) / "thumb.enc").exists()
    assert "m-" + vid not in core.vuln.store.names("m-") and "m-" + vid not in core.vuln.docs


def test_files_waiting_for_the_machine_are_not_lost_but_the_hand_over_waits_for_them(world):
    core, users, vid = world
    ver, rowid = core._put_overlay(vid, "/docs/waiting.txt", b"for the machine", kind="upload", rel="docs/waiting.txt")
    with pytest.raises(VMOSError, match="waiting"):
        core.assign_vm(vid, users["alice"]["id"], False, ADM)
    core.index.overlay_status(rowid, "applied")                           # once it has been written into the disk, it is history ...
    r = assign(core, vid, users["alice"]["id"])
    assert r["status"] == "done"
    portal, s = sign_in(core, "alice", ALICE)                             # ... and its saved copy still opens, under the new key
    portal.enter(s, vid)
    o = core.index.overlay_latest(vid)[0]
    assert core._read_overlay(vid, o) == b"for the machine"
    portal.stop()


def test_a_recovery_code_is_made_and_given_out_once_and_it_really_opens_the_machine(world):
    core, users, vid = world
    r = assign(core, vid, users["alice"]["id"], recovery=True)
    assert r["has_code"] is True and "recovery_code" not in r
    got = core.assign_status(vid, take_code=True)
    code = got["recovery_code"]
    assert code.count("-") >= 3
    assert "recovery_code" not in core.assign_status(vid, take_code=True) and core.assign_status(vid)["has_code"] is False      # shown once
    assert core.accounts.has_recovery(vid)
    core.recover_vm(vid, code, users["bob"]["id"], ADM)                   # the operator can hand it on, with the code and the admin password
    assert sorted(core.accounts.holders(vid)) == sorted([users["alice"]["id"], users["bob"]["id"]])
    portal, s = sign_in(core, "bob", BOB)
    portal.enter(s, vid)
    assert core._store(vid).read(5 * SECTOR, 9) == b"Quarterly"
    portal.stop()


def test_without_a_recovery_code_none_is_kept(world):
    core, users, vid = world
    assign(core, vid, users["alice"]["id"], recovery=False)
    assert not core.accounts.has_recovery(vid)
    assert "recovery_code" not in core.assign_status(vid, take_code=True)


# ---- refusals ---------------------------------------------------------------------------------------------------------------------------
def test_it_needs_the_admin_password_and_a_real_person(world):
    core, users, vid = world
    with pytest.raises(Exception):
        core.assign_vm(vid, users["alice"]["id"], False, "not the password")
    with pytest.raises(Exception):
        core.assign_vm(vid, "nobody", False, ADM)
    assert not core.accounts.keyed(vid) and core.assign_status(vid) is None
    assert contents(core._store(vid)) == PATTERN                         # nothing happened


def test_it_refuses_a_machine_that_is_awake_frozen_a_template_or_already_private(world):
    core, users, vid = world
    core.open_vm(vid)
    with pytest.raises(VMOSError, match="Switch the machine off"):
        core.assign_vm(vid, users["alice"]["id"], False, ADM)
    core.suspend_active()
    assert (core._vmdir(vid) / "ram.state.enc").exists()
    with pytest.raises(VMOSError, match="Switch the machine off"):
        core.assign_vm(vid, users["alice"]["id"], False, ADM)
    (core._vmdir(vid) / "ram.state.enc").unlink()
    core.index.set_state(vid, "dormant")
    core.index.x("INSERT INTO templates(vm_id,label,note,created) VALUES(?,?,?,?)", vid, "Staged", "", 1.0)      # an older template: an ordinary machine that was flagged in place
    with pytest.raises(VMOSError, match="template"):
        core.assign_vm(vid, users["alice"]["id"], False, ADM)
    core.drop_template(vid, ADM)
    assert core.index.vm(vid)                                                                             # taking an older template away leaves the machine itself
    assign(core, vid, users["alice"]["id"])
    with pytest.raises(VMOSError, match="already belongs"):
        core.assign_vm(vid, users["bob"]["id"], False, ADM)               # and it cannot be taken from its owner by the operator
    assert core.accounts.holders(vid) == [users["alice"]["id"]]


def test_while_it_is_being_sealed_the_machine_cannot_be_started_deleted_changed_or_the_vault_locked(world, monkeypatch):
    core, users, vid = world
    gate, inside = threading.Event(), threading.Event()
    real = blockstore.DiskStore.rekey_into

    def slow(self, *a, **k):
        inside.set()
        assert gate.wait(30)
        return real(self, *a, **k)
    monkeypatch.setattr(blockstore.DiskStore, "rekey_into", slow)
    core.assign_vm(vid, users["alice"]["id"], False, ADM)
    assert inside.wait(10)
    for fn in (lambda: core.open_vm(vid), lambda: core.delete_vm(vid, ADM), lambda: core.make_template(vid, "x", "", ADM),
               lambda: core._put_overlay(vid, "/x", b"x"), lambda: core.lock()):
        with pytest.raises(VMOSError, match="handed over"):
            fn()
    with pytest.raises(VMOSError, match="Another machine|handed over|being"):
        other = core.create_vm("Other", 0.01, 256, 1)["id"]
        core.assign_vm(other, users["bob"]["id"], False, ADM)
    gate.set()
    assert finished(core, vid)["status"] == "done"


# ---- things going wrong ---------------------------------------------------------------------------------------------------------------
def test_a_failure_while_sealing_leaves_the_machine_exactly_as_it_was(world, monkeypatch):
    core, users, vid = world

    def boom(self, *a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(blockstore.DiskStore, "rekey_into", boom)
    core.assign_vm(vid, users["alice"]["id"], True, ADM)
    r = finished(core, vid)
    assert r["status"] == "error" and "Nothing was changed" in r["error"] and "recovery_code" not in r
    assert not core.accounts.keyed(vid) and not core.accounts.has_recovery(vid)
    assert [p.name for p in core._vmdir(vid).parent.iterdir()] == [vid]
    assert contents(core._store(vid)) == PATTERN
    monkeypatch.undo()
    assert assign(core, vid, users["alice"]["id"])["status"] == "done"    # and it can simply be tried again


def test_a_damaged_restore_point_stops_the_hand_over_instead_of_being_carried_over(world):
    core, users, vid = world
    st = core._store(vid)
    snap = st.take_snapshot("manual")
    st.write(0, b"x" * 5000)
    st.flush()
    log = st._lp(snap["id"])
    raw = bytearray(log.read_bytes())
    raw[20] ^= 0xFF
    log.write_bytes(bytes(raw))
    core.assign_vm(vid, users["alice"]["id"], False, ADM)
    r = finished(core, vid)
    assert r["status"] == "error" and not core.accounts.keyed(vid)
    assert [p.name for p in core._vmdir(vid).parent.iterdir()] == [vid]


def test_the_machine_started_while_sealing_is_not_swapped_under_it(world, monkeypatch):
    core, users, vid = world
    gate, inside = threading.Event(), threading.Event()
    real = blockstore.DiskStore.rekey_into

    def slow(self, *a, **k):
        r = real(self, *a, **k)
        inside.set()
        assert gate.wait(30)
        return r
    monkeypatch.setattr(blockstore.DiskStore, "rekey_into", slow)
    core.assign_vm(vid, users["alice"]["id"], False, ADM)
    assert inside.wait(10)
    core.runtime.vm = vid                                                 # something started it behind our back
    gate.set()
    r = finished(core, vid)
    core.runtime.vm = None
    assert r["status"] == "error" and "started while" in r["error"] and not core.accounts.keyed(vid)


# ---- power cuts ----------------------------------------------------------------------------------------------------------------------
def power_cut(core, vid, uid, monkeypatch, where):
    """Run a hand-over and stop the whole process at one point, as if the power went."""
    class Cut(BaseException):
        pass

    def cut(*a, **k):
        raise Cut()
    if where == "before the key is saved":
        monkeypatch.setattr(core.accounts, "give", cut)
    elif where == "after the key, before any rename":
        monkeypatch.setattr(core, "_swap_in", cut)
    elif where == "between the two renames":
        real = os.replace
        n = {"i": 0}

        def two(a, b):
            n["i"] += 1
            if n["i"] == 1:
                return real(a, b)
            raise Cut()
        monkeypatch.setattr("vmos.core.os.replace", two)
    core.assign_vm(vid, uid, False, ADM)
    d = core._vmdir(vid)
    assert wait(lambda: not any(t.name == "vmos-assign" and t.is_alive() for t in threading.enumerate()), 30)
    monkeypatch.undo()
    core._assigning.clear()
    core.lock()
    return d


def reopen(cfg):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    core.unlock(VOL)
    return core


@pytest.mark.parametrize("where", ["after the key, before any rename", "between the two renames"])
def test_a_power_cut_after_the_key_was_saved_is_finished_when_the_vault_opens(world, cfg, monkeypatch, where):
    core, users, vid = world
    power_cut(core, vid, users["alice"]["id"], monkeypatch, where)
    core2 = reopen(cfg)
    try:
        assert core2.accounts.keyed(vid)
        assert sorted(p.name for p in core2._vmdir(vid).parent.iterdir()) == [vid]
        assert "vm.assign_finished_after_restart" in [e["event"] for e in core2.audit.read(50)]
        portal, s = sign_in(core2, "alice", ALICE)
        portal.enter(s, vid)
        assert contents(core2._store(vid)) == PATTERN                    # all of it, under her key
        portal.stop()
    finally:
        core2.lock()


def test_a_power_cut_before_the_key_was_saved_leaves_the_machine_as_it_was(world, cfg, monkeypatch):
    core, users, vid = world
    power_cut(core, vid, users["alice"]["id"], monkeypatch, "before the key is saved")
    leftovers = [p.name for p in core._vmdir(vid).parent.iterdir()]
    assert vid + ".rekey" in leftovers                                     # the half-built copy is still there ...
    core2 = reopen(cfg)
    try:
        assert not core2.accounts.keyed(vid)
        assert [p.name for p in core2._vmdir(vid).parent.iterdir()] == [vid]       # ... and is cleared away when the vault opens
        assert contents(core2._store(vid)) == PATTERN
    finally:
        core2.lock()


def test_an_old_folder_that_was_parked_but_never_replaced_is_put_back_when_nothing_was_recorded(world, cfg):
    core, users, vid = world
    d = core._vmdir(vid)
    core.lock()
    os.replace(d, d.with_name(vid + ".old"))
    core2 = reopen(cfg)
    try:
        assert contents(core2._store(vid)) == PATTERN
    finally:
        core2.lock()


# ---- the disk store itself ----------------------------------------------------------------------------------------------------------
def test_rekeying_a_store_keeps_sectors_restore_points_and_signatures(tmp_path, vault):
    keys = lambda tag: (vault.subkey(f"disk:{tag}", 64), vault.subkey(f"mac:{tag}"), vault.subkey(f"meta:{tag}"))
    src = DiskStore.create(tmp_path / "a", "vm1", 256 * SECTOR, *keys("old"), vault.admin_pub)
    src.write(0, b"first" * 1000)
    s1 = src.take_snapshot("manual")
    src.write(SECTOR, b"second" * 100)
    s2 = src.take_snapshot("auto")
    src.write(0, b"third" * 1000)
    src.write(200 * SECTOR, b"\x00" * SECTOR)                              # an explicit run of zeros stays zeros
    src.flush()
    seen = []
    src.rekey_into(tmp_path / "b", *keys("new"), progress=seen.append)
    assert seen and seen[-1] == 1.0 and all(0 <= x <= 1 for x in seen)
    dst = DiskStore.open(tmp_path / "b", "vm1", *keys("new"), vault.admin_pub)
    assert dst.read(0, SECTOR * 4) == src.read(0, SECTOR * 4) and dst.read(0, 5000)[:15] == b"thirdthirdthird"
    assert [s["id"] for s in dst.snaps] == [s1["id"], s2["id"]] and dst.size == src.size
    dst.restore(s1["id"])
    assert dst.read(0, 10) == b"firstfirst" and dst.read(SECTOR, 6) == (b"first" * 1000)[SECTOR:SECTOR + 6]       # how it was when the restore point was made
    with pytest.raises(Exception):
        DiskStore.open(tmp_path / "b", "vm1", *keys("old"), vault.admin_pub)          # the old keys do not open the copy
    assert src.read(0, 15) == b"thirdthirdthird"                                       # the source is untouched
    assert all(dst.dirty[n >> 3] >> (n & 7) & 1 for n in (0, 1))                      # the next backup contains everything, under the new keys


def test_a_restore_point_that_fails_its_check_is_refused_while_rekeying(tmp_path, vault):
    keys = lambda tag: (vault.subkey(f"disk:{tag}", 64), vault.subkey(f"mac:{tag}"), vault.subkey(f"meta:{tag}"))
    src = DiskStore.create(tmp_path / "a", "vm1", 64 * SECTOR, *keys("old"), vault.admin_pub)
    src.write(0, b"a" * 9000)
    s = src.take_snapshot("manual")
    src.write(0, b"b" * 9000)
    src.flush()
    raw = bytearray(src._lp(s["id"]).read_bytes())
    raw[100] ^= 1
    src._lp(s["id"]).write_bytes(bytes(raw))
    with pytest.raises(IntegrityError):
        src.rekey_into(tmp_path / "b", *keys("new"))


# ---- the API ---------------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def api(cfg):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    cl = TestClient(create_app(cfg, core))
    assert post(cl, "/api/init", volume_password=VOL, admin_password=ADM).status_code == 200
    users = {n: post(cl, "/api/users", name=n, password=pw, role="user", admin_password=ADM).json() for n, pw in (("alice", ALICE), ("bob", BOB))}
    vid = post(cl, "/api/vms", name="Staged desk", size_gb=0.01, mem_mb=256, cpus=1).json()["id"]
    st = core._store(vid)
    for off, data in PATTERN.items():
        st.write(off, data)
    st.flush()
    yield cl, core, users, vid
    for j in core._assigning.values():
        wait(lambda: j["status"] != "copying", 10)
    try:
        core.lock()
    except Exception:
        pass


def test_the_api_starts_a_hand_over_shows_it_on_the_machine_and_gives_the_code_once(api, monkeypatch):
    cl, core, users, vid = api
    gate = threading.Event()
    real = blockstore.DiskStore.rekey_into

    def slow(self, *a, **k):
        assert gate.wait(30)
        return real(self, *a, **k)
    monkeypatch.setattr(blockstore.DiskStore, "rekey_into", slow)
    assert post(cl, f"/api/vms/{vid}/assign", user=users["alice"]["id"], recovery=True, admin_password="wrong").status_code >= 400
    r = post(cl, f"/api/vms/{vid}/assign", user=users["alice"]["id"], recovery=True, admin_password=ADM)
    assert r.status_code == 200 and r.json()["status"] == "copying" and "recovery_code" not in r.json()
    row = next(v for v in cl.get("/api/vms").json()["vms"] if v["id"] == vid)
    assert row["assigning"]["to"] == "alice" and 0 <= row["assigning"]["pct"] <= 100 and row["private"] is False
    assert cl.get(f"/api/vms/{vid}/assign").json()["status"] == "copying"
    gate.set()
    assert wait(lambda: cl.get(f"/api/vms/{vid}/assign").json()["status"] != "copying")
    j = cl.get(f"/api/vms/{vid}/assign").json()
    assert j["status"] == "done" and j["pct"] == 100
    if "recovery_code" not in j:                                          # (the poll above may have been the one that took it)
        j = {}
    again = cl.get(f"/api/vms/{vid}/assign").json()
    assert "recovery_code" not in again
    row = next(v for v in cl.get("/api/vms").json()["vms"] if v["id"] == vid)
    assert row["private"] is True and row["owners"] == ["alice"] and row["recovery"] is True and "assigning" not in row
    assert cl.delete(f"/api/vms/{vid}/assign", headers=H).status_code == 200
    assert cl.get(f"/api/vms/{vid}/assign").status_code == 404


def test_the_recovery_code_reaches_the_person_who_polls_first(api):
    cl, core, users, vid = api
    post(cl, f"/api/vms/{vid}/assign", user=users["alice"]["id"], recovery=True, admin_password=ADM)
    assert wait(lambda: core.assign_status(vid)["status"] != "copying")
    j = cl.get(f"/api/vms/{vid}/assign").json()
    assert j["status"] == "done" and j["recovery_code"].count("-") >= 3
    assert "recovery_code" not in cl.get(f"/api/vms/{vid}/assign").json()


def test_the_api_says_why_when_it_cannot(api):
    cl, core, users, vid = api
    post(cl, "/api/vms/" + vid + "/open")
    r = post(cl, f"/api/vms/{vid}/assign", user=users["alice"]["id"], recovery=False, admin_password=ADM)
    assert r.status_code >= 400 and "Switch the machine off" in r.json()["error"]
    assert cl.get("/api/vms/nonexistent/assign").status_code == 404


# ---- one person, several machines --------------------------------------------------------------------------------------------------------
def test_one_person_can_be_given_several_machines_and_chooses_between_them(world):
    core, users, vid = world
    second = core.create_vm("Second desk", 0.01, 256, 1)["id"]
    core._store(second).write(0, b"second machine data")
    core._store(second).flush()
    assign(core, vid, users["alice"]["id"])
    assign(core, second, users["alice"]["id"], recovery=True)
    assert core.accounts.holders(vid) == core.accounts.holders(second) == [users["alice"]["id"]]
    assert core.accounts.sole_machines(users["alice"]["id"]) == [vid]            # only the one without a recovery code would be lost with her
    portal, s = sign_in(core, "alice", ALICE)
    assert sorted(m["name"] for m in portal.state(s)["machines"]) == ["Second desk", "Staged desk"]
    portal.enter(s, vid)
    assert core._store(vid).read(5 * SECTOR, 9) == b"Quarterly" and second not in core.vmkeys     # each has its own key: opening one never opens the other
    portal.enter(s, second)
    assert core._store(second).read(0, 19) == b"second machine data" and vid not in core.vmkeys
    portal.stop()
