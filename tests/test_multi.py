"""Several machines awake at once: the pool of running machines, the room check (memory and processors), the lab switch, the portal, and the real command lines."""
import json
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from vmos import capacity as cap
from vmos.api import create_app
from vmos.core import VMOS, NoRoom, VMOSError
from vmos.crypto import StreamEnc
from vmos.portal import Portal
from vmos.runtime import Pool, Runtime

H = {"X-VMOS": "1"}
GB = 1 << 30
ALICE, BOB, OPS = "Alice-Pass-2026!x", "Bobby-Pass-2026!x", "Ops-Pass-2026!xy"


class Rt:
    """One machine's QEMU, pretended: what the pool makes for each machine it starts."""
    count = 0

    def __init__(self, cfg):
        self.cfg, self.vm_id, self.proc, self.last_exit, self.args, self.gone = cfg, None, None, None, None, False

    @property
    def active(self):
        return self.vm_id if self.vm_id and not self.gone else None

    def start(self, vm, sock, ram_state=None, key=None, export_prefix="", **kw):
        Rt.count += 1
        (self.cfg.ram_dir / vm["id"]).mkdir(parents=True, exist_ok=True)
        self.vm_id, self.args = vm["id"], {"prefix": export_prefix, "resumed": bool(ram_state), "mem": vm["mem"]}
        return {"vnc": f"127.0.0.1:{5900 + Rt.count}", "port": 5900 + Rt.count, "vnc_password": f"pw{Rt.count}", "resumed": bool(ram_state)}

    def freeze(self, out, key):
        Path(out).write_bytes(b"VMOSRAM1" + StreamEnc(key).seal(b"ram"))
        self.stop()

    def stop(self):
        shutil.rmtree(self.cfg.ram_dir / (self.vm_id or "none"), ignore_errors=True)
        self.vm_id = None

    kill = stop

    def request_powerdown(self):
        self.gone = True                                       # the guest shuts itself down

    def exited(self):
        if self.gone and self.vm_id:
            self.last_exit = {"vm": self.vm_id, "code": self.code if hasattr(self, "code") else 0}
            return self.vm_id
        return None

    def screendump_png(self):
        return b"\x89PNG-" + (self.vm_id or "").encode()


BIG = {"meminfo": (64 * GB, 60 * GB), "cores": 16, "load": 0.2, "pressure": 0.0, "rss": {}}      # a roomy server


@pytest.fixture
def world(cfg):
    core = VMOS(cfg, runtime=Pool(cfg, make=Rt))
    core.init(VOL, ADM)
    core._cap_probe = dict(BIG)
    vms = {n: core.create_vm(n, 0.01, mem, cpus) for n, mem, cpus in (("alpha", 1024, 2), ("beta", 2048, 2), ("gamma", 4096, 4))}
    yield core, vms
    if core.vault.unlocked:
        core.lock()


# ---- the room check, on its own ---------------------------------------------------------------------------------------------------------

def awake(*rows):
    return [{"vid": f"v{i}", "name": n, "mem": m, "cpus": c, "pid": None} for i, (n, m, c) in enumerate(rows)]


def test_the_first_machine_is_never_refused_however_little_is_left():
    r = cap.check([], 8192, 8, "Big", {"meminfo": (4 * GB, GB // 2), "cores": 1, "load": 9.0, "pressure": 80.0})
    assert r["ok"] and r["why"] == ""


def test_not_enough_memory_says_what_is_needed_what_is_free_and_what_to_turn_off():
    p = {"meminfo": (16 * GB, 7 * GB), "cores": 8, "load": 0.1, "pressure": 0.0, "rss": {}}
    r = cap.check(awake(("Payroll", 4096, 2)), 4096, 2, "Lab", p)
    assert not r["ok"]
    assert "not enough memory" in r["why"] and "“Lab”" in r["why"] and "Payroll" in r["why"] and "Turn one of the machines that are on off" in r["why"]
    n = r["numbers"]
    assert n["promised"] == cap.need_bytes(4096)                              # nothing of it is used yet, so all of it is still promised
    assert n["mem_free"] == max(0, 7 * GB - cap.need_bytes(4096) - cap.reserve_bytes(16 * GB))


def test_memory_a_machine_already_holds_is_not_counted_twice():
    p = {"meminfo": (16 * GB, 7 * GB), "cores": 8, "load": 0.1, "pressure": 0.0, "rss": {4242: cap.need_bytes(4096)}}
    rows = awake(("Payroll", 4096, 2))
    rows[0]["pid"] = 4242                                                      # it has taken all it will take: the 7 GB left is all there is
    r = cap.check(rows, 2048, 2, "Small", p)
    assert r["numbers"]["promised"] == 0 and r["ok"]


def test_the_server_keeps_a_reserve_for_itself():
    p = {"meminfo": (8 * GB, 3 * GB), "cores": 8, "load": 0.1, "pressure": 0.0, "rss": {}}
    r = cap.check(awake(("A", 512, 1)), 1024, 1, "B", p)
    assert not r["ok"] and r["numbers"]["reserve"] == cap.reserve_bytes(8 * GB) >= int(1.5 * GB)
    assert cap.check(awake(("A", 512, 1)), 256, 1, "B", {**p, "meminfo": (8 * GB, 4 * GB)})["ok"]


def test_processors_are_handed_out_two_for_every_core_at_most():
    p = {**BIG, "cores": 4}
    assert cap.check(awake(("A", 512, 4), ("B", 512, 2)), 512, 2, "C", p)["ok"]                    # 8 of 8
    r = cap.check(awake(("A", 512, 4), ("B", 512, 3)), 512, 2, "C", p)                              # 9 of 8
    assert not r["ok"] and "not enough processors" in r["why"] and "at most 8" in r["why"]


def test_a_busy_or_starved_server_is_given_no_more_machines_until_it_calms_down():
    busy = cap.check(awake(("A", 512, 1)), 512, 1, "B", {**BIG, "cores": 4, "load": 7.0})
    assert not busy["ok"] and "very busy" in busy["why"]
    starved = cap.check(awake(("A", 512, 1)), 512, 1, "B", {**BIG, "pressure": 35.0})
    assert not starved["ok"] and "short of memory" in starved["why"]


def test_the_status_says_how_big_a_machine_would_still_fit():
    s = cap.status(awake(("A", 4096, 2)), True, True, {**BIG, "meminfo": (16 * GB, 10 * GB)})
    assert s["enabled"] and s["awake"] == 1 and s["room_cpus"] == 30 and 0 < s["room_mb"] < 10 * 1024
    again = cap.check([], s["room_mb"], 1, "x", {**BIG, "meminfo": (16 * GB, 10 * GB)})
    assert cap.need_bytes(s["room_mb"]) <= s["mem_free"] or again["ok"]


# ---- several machines in the pool ------------------------------------------------------------------------------------------------------

def test_two_machines_are_awake_together_each_with_its_own_disks_and_screen(world):
    core, vms = world
    a, b = vms["alpha"]["id"], vms["beta"]["id"]
    core.open_vm(a)
    core.open_vm(b)
    assert core.running_ids() == [a, b] and core.runtime.active == b                        # beta is in front, alpha keeps running behind it
    assert core.index.vm(a)["state"] == "active" and core.index.vm(b)["state"] == "active"
    assert {f"{a}-disk0", f"{b}-disk0"} <= set(core.nbd.exports) and "disk0" not in core.nbd.exports
    assert core.console_info(vid=a)["vm"] == a and core.console_info()["vm"] == b and core.console_info(vid=a)["port"] != core.console_info(vid=b)["port"]
    assert core.open_vm(a) == {"already": True} and core.runtime.active == a                  # opening one that is awake brings it to the front
    assert core.thumbnail(b).endswith(b.encode()) and core.thumbnail(a).endswith(a.encode())
    assert core.overview()["awake"] == [a, b]


def test_suspending_one_leaves_the_other_running_and_takes_only_its_own_disks_away(world):
    core, vms = world
    a, b = vms["alpha"]["id"], vms["beta"]["id"]
    core.open_vm(a)
    core.open_vm(b)
    assert core.suspend_active(a) == a
    assert core.running_ids() == [b] and core.index.vm(a)["state"] == "suspended" and (core._vmdir(a) / "ram.state.enc").exists()
    assert f"{b}-disk0" in core.nbd.exports and f"{a}-disk0" not in core.nbd.exports
    assert core.consoles.keys() == {b} and core.runtime.active == b
    core.open_vm(a)                                                                          # resumes next to it
    assert core.running_ids() == [b, a] and not (core._vmdir(a) / "ram.state.enc").exists()
    assert core.stop_active(b) == b and core.running_ids() == [a] and core.index.vm(b)["state"] == "dormant"
    assert core.suspend_active() == a and core.running_ids() == []                           # no name given: the one in front


def test_a_machine_that_switches_itself_off_is_noticed_while_the_other_keeps_running(world):
    core, vms = world
    a, b = vms["alpha"]["id"], vms["beta"]["id"]
    core.open_vm(a)
    core.open_vm(b)
    core.runtime.rts[a].code = -9                                                            # killed from outside (the usual cause: the server ran out of memory)
    core.runtime.rts[a].gone = True
    assert core.reap() == a
    assert core.running_ids() == [b] and core.index.vm(a)["state"] == "dormant"
    assert any(e["event"] == "vm.killed" and e["vm"] == a for e in core.audit.read(80))
    assert core.shutdown_active(b, timeout=2) == b and core.running_ids() == []


def test_when_there_is_no_room_the_machine_is_not_started_and_nothing_else_is_touched(world):
    core, vms = world
    a, g = vms["alpha"]["id"], vms["gamma"]["id"]
    core._cap_probe = {**BIG, "meminfo": (8 * GB, 4 * GB)}
    core.open_vm(a)
    with pytest.raises(NoRoom) as e:
        core.open_vm(g)                                                                      # 4 GB more on a server with 8 GB
    assert "not enough memory" in str(e.value) and "alpha" in str(e.value)
    assert core.running_ids() == [a] and core.index.vm(g)["state"] == "dormant" and not any(k.startswith(f"{g}-") for k in core.nbd.exports)
    assert isinstance(e.value, VMOSError)                                                    # the web page shows it like any other message
    core.suspend_active(a)
    core.open_vm(g)                                                                          # with nothing else awake it starts, as machines always have
    assert core.running_ids() == [g]


def test_the_server_is_asked_again_each_time_not_told_once(world):
    core, vms = world
    a, b = vms["alpha"]["id"], vms["beta"]["id"]
    core.open_vm(a)
    core._cap_probe = {**BIG, "load": 40.0, "cores": 4}                                      # the server gets busy
    with pytest.raises(NoRoom):
        core.open_vm(b)
    core._cap_probe = dict(BIG)                                                              # and calms down
    core.open_vm(b)
    assert core.running_ids() == [a, b]


def test_the_lab_switch_puts_back_one_machine_at_a_time_and_cannot_be_flipped_with_several_awake(world):
    core, vms = world
    a, b = vms["alpha"]["id"], vms["beta"]["id"]
    assert core.multi_on() and core.capacity()["enabled"] and core.capacity()["available"]
    core.open_vm(a)
    core.open_vm(b)
    with pytest.raises(VMOSError, match="2 machines are awake"):
        core.set_multi(False, ADM)
    assert core.multi_on()
    with pytest.raises(Exception):
        core.set_multi(False, "Wrong-Admin-1!zz")
    core.suspend_active(a)
    assert core.set_multi(False, ADM)["enabled"] is False and not core.multi_on()
    core.open_vm(a)                                                                          # one at a time again: beta goes to sleep for it
    assert core.running_ids() == [a] and core.index.vm(b)["state"] == "suspended"
    core.set_multi(True, ADM)
    core.open_vm(b)
    assert core.running_ids() == [a, b]
    assert [e.get("enabled") for e in core.audit.read(200) if e["event"] == "admin.ok" and e.get("action") == "multi.set"][-2:] == [False, True]      # both changes are in the audit log


def test_locking_the_system_freezes_every_machine_that_is_awake(world):
    core, vms = world
    a, b = vms["alpha"]["id"], vms["beta"]["id"]
    core.open_vm(a)
    core.open_vm(b)
    core.lock()
    assert not core.vault.unlocked and core.runtime.running() == [] and core.consoles == {}
    core.unlock(VOL)
    assert (core._vmdir(a) / "ram.state.enc").exists() and (core._vmdir(b) / "ram.state.enc").exists()


def test_alt_shift_tab_flips_between_the_machines_that_are_awake(world):
    core, vms = world
    a, b = vms["alpha"]["id"], vms["beta"]["id"]
    core.open_vm(a)
    core.open_vm(b)
    assert core.cycle()["vm"] == a and core.running_ids() == [a, b] and core.runtime.active == a
    assert core.cycle()["vm"] == b


def test_a_machine_that_is_awake_behind_another_cannot_be_changed_and_deleting_it_stops_only_it(world):
    core, vms = world
    a, b = vms["alpha"]["id"], vms["beta"]["id"]
    core.open_vm(a)
    core.open_vm(b)                                                                          # alpha is not in front, but it is awake
    with pytest.raises(VMOSError, match="Shut down or suspend"):
        core.update_vm(a, mem_mb=512)
    core.delete_vm(a, ADM)
    assert core.running_ids() == [b] and not any(k.startswith(f"{a}-") for k in core.nbd.exports) and f"{b}-disk0" in core.nbd.exports
    assert a not in core.consoles and all(v["id"] != a for v in core.index.vms())


def test_the_older_one_at_a_time_runtime_still_works_and_says_it_cannot_do_several(cfg):
    class One:
        vm = None
        def __init__(self, cfg): self.cfg = cfg
        active = property(lambda s: s.vm)
        def start(self, vm, sock, ram_state=None, key=None, **kw): self.vm = vm["id"]; return {"vnc": "127.0.0.1:5900", "vnc_password": "x", "resumed": False}
        def freeze(self, out, key): Path(out).write_bytes(b"VMOSRAM1" + StreamEnc(key).seal(b"ram")); self.vm = None
        def stop(self): self.vm = None
    core = VMOS(cfg, runtime=One(cfg))
    core.init(VOL, ADM)
    x, y = core.create_vm("x", 0.01, 256, 1)["id"], core.create_vm("y", 0.01, 256, 1)["id"]
    core.open_vm(x)
    core.open_vm(y)
    assert core.running_ids() == [y] and core.index.vm(x)["state"] == "suspended" and not core.multi_on() and core.capacity()["available"] is False
    with pytest.raises(VMOSError, match="cannot keep several"):
        core.set_multi(True, ADM)
    core.lock()


# ---- the portal -----------------------------------------------------------------------------------------------------------------------

class Clock:
    def __init__(self): self.t = 1_000_000.0
    def __call__(self): return self.t


@pytest.fixture
def people(cfg):
    core = VMOS(cfg, runtime=Pool(cfg, make=Rt))
    core.init(VOL, ADM)
    core._cap_probe = dict(BIG)
    clock = Clock()
    portal = Portal(core, clock=clock)
    users = {n: core.create_user(n, pw, "user", ADM) for n, pw in (("alice", ALICE), ("bob", BOB))}
    vms = {n: core.create_vm(f"{n}'s desk", 0.01, 2048, 2, owner=users[n]["id"]) for n in users}
    core.portal = portal
    yield core, portal, clock, users, vms
    portal.stop()
    if core.vault.unlocked:
        core.lock()


def test_two_people_have_their_machines_awake_at_the_same_time(people):
    core, portal, clock, users, vms = people
    sa, sb = portal.login("alice", ALICE), portal.login("bob", BOB)
    ra = portal.enter(sa, vms["alice"]["id"])
    rb = portal.enter(sb, vms["bob"]["id"])
    assert ra["awake"] == vms["alice"]["id"] and rb["awake"] == vms["bob"]["id"] and ra["pool"]["several"]
    assert core.running_ids() == [vms["alice"]["id"], vms["bob"]["id"]] and rb["waiting"] is None
    assert core.console_info(actor=users["alice"]["id"], vid=vms["alice"]["id"])["vm"] == vms["alice"]["id"]
    assert core.console_info(actor=users["alice"]["id"], vid=vms["bob"]["id"]) is None           # nobody sees another person's screen
    assert core.console_info(vid=vms["alice"]["id"]) is None                                       # not even the operator
    portal.lock(sa)                                                                                # Alice walks away: only her machine freezes
    assert core.running_ids() == [vms["bob"]["id"]] and portal.state(sb)["awake"] == vms["bob"]["id"]
    assert [o["awake"] for o in portal.overview()] == [None, vms["bob"]["name"]]


def test_a_person_who_is_told_there_is_no_room_waits_and_is_woken_when_there_is(people):
    core, portal, clock, users, vms = people
    core._cap_probe = {**BIG, "meminfo": (8 * GB, 5 * GB)}                                          # room for one 2 GB machine, not two
    sa, sb = portal.login("alice", ALICE), portal.login("bob", BOB)
    portal.enter(sa, vms["alice"]["id"])
    st = portal.enter(sb, vms["bob"]["id"])
    assert st["awake"] is None and st["waiting"]["ahead"] == 0 and st["waiting"]["room"] is True
    assert "not enough memory" in portal.overview()[1]["room"] and "alice" in portal.overview()[1]["room"]               # the operator is told why; the person is not told whose machines are awake
    assert not st.get("note") and core.running_ids() == [vms["alice"]["id"]] and vms["bob"]["id"] not in core.vmkeys     # a wait, not an error; and Bob's key is not kept while he waits
    portal.lock(sa)                                                                                # Alice is done: the room is free
    st = portal.state(sb)
    assert st["awake"] == vms["bob"]["id"] and st["waiting"] is None and core.running_ids() == [vms["bob"]["id"]]


def test_a_person_who_walked_away_gives_up_their_machine_to_make_room(people):
    core, portal, clock, users, vms = people
    core._cap_probe = {**BIG, "meminfo": (8 * GB, 5 * GB)}
    sa, sb = portal.login("alice", ALICE), portal.login("bob", BOB)
    portal.enter(sa, vms["alice"]["id"])
    clock.t += portal.idle_for(sa) + 5
    portal.touch(sb)
    st = portal.enter(sb, vms["bob"]["id"])
    assert st["awake"] == vms["bob"]["id"] and core.running_ids() == [vms["bob"]["id"]] and core.index.vm(vms["alice"]["id"])["state"] == "suspended"


def test_with_the_switch_off_the_portal_keeps_to_one_awake_machine(people):
    core, portal, clock, users, vms = people
    core.set_multi(False, ADM)
    sa, sb = portal.login("alice", ALICE), portal.login("bob", BOB)
    portal.enter(sa, vms["alice"]["id"])
    st = portal.enter(sb, vms["bob"]["id"])
    assert st["awake"] is None and st["waiting"] and not st["pool"]["several"] and core.running_ids() == [vms["alice"]["id"]]
    portal.shutdown(sa, force=True)
    assert portal.state(sb)["awake"] == vms["bob"]["id"]


# ---- the web page ----------------------------------------------------------------------------------------------------------------------

def test_the_web_routes_name_the_machine_to_suspend_and_report_who_is_awake(cfg):
    core = VMOS(cfg, runtime=Pool(cfg, make=Rt))
    cl = TestClient(create_app(cfg, core))
    assert cl.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    core._cap_probe = dict(BIG)
    a = cl.post("/api/vms", json={"name": "A", "size_gb": 0.01, "mem_mb": 512, "cpus": 1}, headers=H).json()["id"]
    b = cl.post("/api/vms", json={"name": "B", "size_gb": 0.01, "mem_mb": 512, "cpus": 1}, headers=H).json()["id"]
    cl.post(f"/api/vms/{a}/open", headers=H)
    cl.post(f"/api/vms/{b}/open", headers=H)
    r = cl.get("/api/vms").json()
    assert r["awake"] == [a, b] and r["active"] == b and r["several"] is True and {v["id"]: v["awake"] for v in r["vms"]} == {a: True, b: True}
    assert cl.get(f"/api/console?vm={a}").json()["vm"] == a and cl.get("/api/console").json()["vm"] == b
    assert cl.post(f"/api/workspace/suspend?vm={a}", headers=H).json() == {"vm": a}
    assert cl.get("/api/vms").json()["awake"] == [b]
    cap_ = cl.get("/api/multi").json()
    assert cap_["enabled"] and cap_["awake"] == 1 and cap_["machines"][0]["name"] == "B"
    assert cl.post("/api/multi", json={"enabled": False, "admin_password": "Wrong-Admin-1!zz"}, headers=H).status_code == 401
    assert cl.post("/api/multi", json={"enabled": False, "admin_password": ADM}, headers=H).json()["enabled"] is False
    assert cl.get("/api/vms").json()["several"] is False
    core._cap_probe = {**BIG, "meminfo": (4 * GB, 2 * GB)}
    core.set_multi(True, ADM)
    r = cl.post(f"/api/vms/{a}/open", headers=H)
    assert r.status_code == 400 and "not enough memory" in r.json()["error"]
    core.lock()


# ---- real QEMU command lines, one QEMU each --------------------------------------------------------------------------------------------

def test_the_pool_starts_one_real_runtime_for_each_machine_with_its_own_disk_names(cfg, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_RAM", str(tmp_path / "ram.bin"))
    monkeypatch.setenv("FAKE_RECEIVED", str(tmp_path / "received.bin"))
    monkeypatch.setenv("FAKE_ARGS", str(tmp_path / "args-{name}.json"))
    cfg.qemu_bin = str(Path(__file__).with_name("fake_qemu.py"))
    cfg.run_dir.mkdir(parents=True)
    cfg.ram_dir.mkdir(parents=True)
    pool = Pool(cfg)
    va, vb = {"id": "va", "mem": 256, "cpus": 1, "has_cdrom": 1}, {"id": "vb", "mem": 256, "cpus": 1}
    try:
        pool.start(va, "/run/vmos/nbd.sock")
        pool.start(vb, "/run/vmos/nbd.sock")
        assert pool.running() == ["va", "vb"] and pool.active == "vb"
        pool.show("va")
        assert pool.active == "va"
        args_a = json.loads((tmp_path / "args-va.json").read_text())
        args_b = json.loads((tmp_path / "args-vb.json").read_text())
        assert any("export=va-disk0" in x for x in args_a) and any("export=va-cdrom,read-only=on" in x for x in args_a)
        assert any("export=vb-disk0" in x for x in args_b) and not any("export=disk0" in x for x in args_a + args_b)
        pool.get("va").stop()
        assert pool.running() == ["vb"] and pool.active == "vb"                                    # the one in front went: the other takes its place
        with pytest.raises(Exception):
            pool.show("va")
    finally:
        for vid in list(pool.rts):
            pool.rts[vid].stop()
    alone = Runtime(cfg)
    try:
        alone.start({"id": "vc", "mem": 256, "cpus": 1}, "/run/vmos/nbd.sock")
        assert any("export=disk0" in x for x in json.loads((tmp_path / "args-vc.json").read_text()))   # on its own, the old names
    finally:
        alone.stop()
