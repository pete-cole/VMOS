"""Storage: what the page says about the server's drives, making pools, volumes and giving them to machines. A made-up server (DemoHost) stands in for the real drives."""
import os

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from vmos import previewgate
from vmos.api import create_app
from vmos.core import VMOS, VMOSError
from vmos.crypto import PolicyError
from vmos.runtime import build_cmd
from vmos.stor import cmds as C, model as M
from vmos.stor.host import DemoHost
from vmos.stor.manager import MAX_PER_VM, StorageManager

H = {"X-VMOS": "1"}
GB = 1 << 30


class Rec:
    """Stands in for QEMU, and remembers what each machine was started with."""
    def __init__(self, cfg): self.cfg, self.vm, self.started = cfg, None, {}
    @property
    def active(self): return self.vm
    def start(self, vm, sock, ram_state=None, key=None, **kw):
        (self.cfg.ram_dir / vm["id"]).mkdir(parents=True, exist_ok=True)
        self.vm, self.started[vm["id"]] = vm["id"], vm
        return {"vnc": "127.0.0.1:5900", "vnc_password": "x", "resumed": bool(ram_state)}
    def freeze(self, out, key): out.write_bytes(b"VMOSRAM1"); self.stop()
    def stop(self): self.vm = None


@pytest.fixture
def world(cfg, tmp_path):
    rt = Rec(cfg)
    core = VMOS(cfg, runtime=rt)
    core.init(VOL, ADM)
    host = DemoHost(cfg, tmp_path / "pools", step_s=0)
    core.stor = StorageManager(core, host)
    a = core.create_vm("Alpha", 0.01, 256, 1)["id"]
    b = core.create_vm("Beta", 0.01, 256, 1)["id"]
    yield core, core.stor, host, a, b, rt
    if core.vault.unlocked:
        core.lock()


def disk(st, name):
    return next(d for d in st.overview()["disks"] if d["name"] == name)


def make_pool(st, names=("sdb", "sdc", "sdd"), level="raid5", name="Tank", **kw):
    keys = [disk(st, n)["key"] for n in names]
    st.create_pool(ADM, {"name": name, "disks": keys, "level": level, "fs": "ext4", **kw})
    return next(p for p in st.overview()["pools"] if p["name"] == name)


# ---- what the page says about drives -----------------------------------------------------------------------------------------------------
def test_every_drive_says_what_it_is_for(world):
    _, st, *_ = world
    o = st.overview()
    by = {d["name"]: d for d in o["disks"]}
    assert by["sda"]["state"] == "system" and not by["sda"]["usable"] and "server's own system" in by["sda"]["why"]
    assert by["sdb"]["state"] == "free" and by["sdb"]["usable"] and by["sdb"]["kind"] == "Hard disk" and by["nvme0n1"]["kind"] == "NVMe SSD"
    assert by["sde"]["state"] == "data" and by["sde"]["usable"] and "Old PC Backup" in by["sde"]["why"]
    assert by["sdf"]["state"] == "raid" and by["sdf"]["array"] == "md0" and not by["sdf"]["usable"]
    assert [a["what"] for a in o["adoptable"]] == ["RAID array md0 (RAID 1, healthy): ext4 “archive”, 2.0 TB"]


def test_layouts_say_what_they_give_and_what_they_cost(world):
    _, st, *_ = world
    ds = [disk(st, n) for n in ("sdb", "sdc", "sdd")]
    o = {x["level"]: x for x in M.options(ds)}
    assert set(o) == {"linear", "raid0", "raid1", "raid5"}                   # three drives: no RAID 6 or 10
    assert o["raid5"]["tolerance"] == 1 and o["raid1"]["tolerance"] == 2 and o["raid0"]["tolerance"] == 0
    assert o["raid5"]["best_for"] == ["safe", "balanced"] and o["raid0"]["best_for"] == ["space", "fast"]
    size = C.member_size(4 << 40, True)
    assert o["raid5"]["usable"] == C.fs_overhead(2 * size) and o["raid1"]["usable"] == C.fs_overhead(size)
    assert any("No protection" in w for w in o["raid0"]["warnings"])
    mixed = {x["level"]: x for x in M.options([disk(st, "sdb"), disk(st, "sde")])}
    assert any("different sizes" in w for w in mixed["raid1"]["warnings"]) and any("Mixing" in w for w in mixed["raid1"]["warnings"])
    assert [x["level"] for x in M.options([disk(st, "sdb")])] == ["single"]


def test_a_plan_shows_the_exact_commands_and_what_is_erased(world):
    _, st, *_ = world
    keys = [disk(st, "sde")["key"], disk(st, "sdb")["key"]]
    plan = st.plan_pool({"name": "Mixed", "disks": keys, "level": "raid1", "fs": "xfs"})
    assert plan["ok"] and plan["needs_confirm"] and plan["fs"] == "xfs"
    assert [e["name"] for e in plan["erase"]] == ["sde", "sdb"] and plan["erase"][0]["has_data"] and not plan["erase"][1]["has_data"]
    assert any(c.startswith("mdadm --create /dev/md/yado-") for c in plan["commands"]) and any(c.startswith("mkfs.xfs") for c in plan["commands"])
    assert len(plan["steps"]) == len(plan["commands"])
    bad = st.plan_pool({"name": "x", "disks": [disk(st, "sda")["key"], disk(st, "sdf")["key"]], "level": "raid1"})
    assert not bad["ok"] and any("server's own system" in e for e in bad["errors"]) and any("RAID array md0" in e for e in bad["errors"])
    assert not st.plan_pool({"name": "x", "disks": [disk(st, "sdb")["key"]], "level": "raid5"})["ok"]
    assert not st.plan_pool({"name": "", "disks": keys, "level": "raid1"})["ok"]


# ---- pools ---------------------------------------------------------------------------------------------------------------------------------
def test_a_pool_is_made_remembered_and_its_drives_are_taken(world):
    core, st, host, *_ = world
    with pytest.raises(Exception):
        st.create_pool("wrong", {"name": "Tank", "disks": [disk(st, "sdb")["key"]], "level": "single", "fs": "ext4"})
    p = make_pool(st)
    assert p["kind"] == "raid" and p["level"] == "raid5" and p["available"] and p["array"].startswith("md") and len(p["members"]) == 3
    assert p["status"] in ("rebuilding", "ok") and p["total"] > 7 * (1 << 40) * 0.99 and p["room_gb"] > 7000
    o = st.overview()
    assert {disk(st, n)["state"] for n in ("sdb", "sdc", "sdd")} == {"pool"} and disk(st, "sdb")["pool"] == p["id"]
    assert o["job"]["state"] == "done" and all(s["state"] == "done" for s in o["job"]["steps"])
    assert any(a["level"] == "info" and "rebuilding" in a["text"] for a in o["alerts"])
    with pytest.raises(PolicyError, match="can't be used"):
        st.create_pool(ADM, {"name": "Again", "disks": [disk(st, "sdb")["key"]], "level": "single", "fs": "ext4"})
    with pytest.raises(PolicyError, match="already a pool called"):
        st.create_pool(ADM, {"name": "tank", "disks": [disk(st, "nvme0n1")["key"]], "level": "single", "fs": "ext4"})
    st.rescan()                                                               # the pool is still there afterwards (it is in the vault, not in memory)
    core.lock()
    core.unlock(VOL)
    core.stor.host = host                                                     # (unlocking makes a new manager; the made-up server is the same one)
    assert [x["name"] for x in core.stor.overview()["pools"]] == ["This server's main drive", "Tank"]


def test_data_on_a_drive_is_only_erased_when_confirmed(world):
    _, st, *_ = world
    spec = {"name": "Old", "disks": [disk(st, "sde")["key"]], "level": "single", "fs": "ext4"}
    with pytest.raises(PolicyError, match="Confirm that it may be erased"):
        st.create_pool(ADM, spec)
    st.create_pool(ADM, {**spec, "confirm_erase": True})
    assert st.overview()["pools"][-1]["name"] == "Old"


def test_an_existing_array_is_used_as_it_is(world):
    _, st, *_ = world
    src = st.overview()["adoptable"][0]["id"]
    assert src == "array:md0"
    st.adopt_pool(ADM, "Archive", src)
    p = st.overview()["pools"][-1]
    assert p["kind"] == "adopted" and p["array"] == "md0" and p["fs"] == "ext4" and p["available"] and [m["name"] for m in p["members"]] == ["sdf", "sdg"]
    assert disk(st, "sdf")["state"] == "pool" and st.overview()["adoptable"] == []


def test_a_pool_is_taken_out_only_when_nothing_lives_on_it(world):
    _, st, *_ = world
    p = make_pool(st, ("sdb",), "single", "Solo")
    vid = st.create_volume(ADM, "Data", p["id"], 10)
    with pytest.raises(PolicyError, match="Delete the volumes"):
        st.remove_pool(ADM, p["id"])
    st.delete_volume(ADM, vid, "data")
    with pytest.raises(PolicyError, match="Type the pool's name"):
        st.remove_pool(ADM, p["id"], wipe=True, confirm="nope")
    st.remove_pool(ADM, p["id"], wipe=True, confirm="solo")
    o = st.overview()
    assert [x["name"] for x in o["pools"]] == ["This server's main drive"] and disk(st, "sdb")["state"] == "free"
    with pytest.raises(PolicyError, match="no such pool"):
        st.remove_pool(ADM, "system")


def test_drives_that_hold_old_data_can_be_erased_and_new_ones_found(world):
    _, st, *_ = world
    with pytest.raises(PolicyError, match="can't be erased"):
        st.wipe_disks(ADM, [disk(st, "sda")["key"]], True)
    with pytest.raises(PolicyError, match="Confirm"):
        st.wipe_disks(ADM, [disk(st, "sde")["key"]], False)
    st.wipe_disks(ADM, [disk(st, "sde")["key"]], True)
    assert disk(st, "sde")["state"] == "free"
    n = len(st.overview()["disks"])
    st.rescan()
    assert len(st.overview()["disks"]) == n + 1
    st.check_health()
    assert [a["level"] for a in st.overview()["alerts"] if "bad sectors" in a["text"]] == ["warn"]


# ---- volumes -------------------------------------------------------------------------------------------------------------------------------
def test_the_servers_own_drive_is_ready_even_before_its_folder_exists(cfg, tmp_path):
    """The real server keeps volumes in <vault>/volumes, which nothing else makes: the first look must make it, not report "Its folder is missing"."""
    from vmos.stor.host import RealHost
    host = RealHost(cfg, base=tmp_path / "helper")
    system = {"id": "system"}
    assert not (cfg.vault_dir / "volumes").exists()
    assert host.available(system) == (True, "")
    assert (cfg.vault_dir / "volumes").is_dir()
    (cfg.vault_dir / "volumes").rmdir()
    cfg.vault_dir.chmod(0o500)                                               # a folder it cannot make: the reason is given, not a vague "missing"
    try:
        if os.geteuid() != 0:
            ok, why = host.available(system)
            assert not ok and "could not be made" in why
    finally:
        cfg.vault_dir.chmod(0o700)


def test_a_pool_that_is_down_is_described_once_and_cleanly(world):
    core, st, host, a, b, rt = world
    host.available = lambda p: (False, "Its folder is missing.") if p["id"] == "system" else (True, "")
    text = next(x["text"] for x in st.overview()["alerts"] if "main drive" in x["text"])
    assert text == "The pool “This server's main drive” is not available. Its folder is missing. Machines that use its volumes will not start."


def test_a_volume_is_an_encrypted_disk_on_a_pool(world):
    core, st, host, a, b, rt = world
    p = make_pool(st, ("sdb", "sdc"), "raid1")
    vid = st.create_volume(ADM, "Photos", p["id"], 5, [{"vm": a, "ro": False}])
    v = next(x for x in st.overview()["volumes"] if x["id"] == vid)
    assert v["size"] == 5 * GB and v["serial"] == "YADO-" + vid and v["pool_name"] == "Tank" and [x["name"] for x in v["attach"]] == ["Alpha"]
    root = host.pool_dir({"id": p["id"]}) / vid / "data"
    assert (root / "disk.xts").stat().st_size == 5 * GB and (root / "disk.xts").stat().st_blocks * 512 < 10 << 20        # thin: nothing is written until the machine writes
    store = core.stores[(f"vol-{vid}", "data")]
    store.write(0, b"SECRET-PHOTOS" * 100)
    store.flush()
    assert b"SECRET-PHOTOS" not in open(root / "disk.xts", "rb").read(1 << 20)
    core.lock()
    core.unlock(VOL)
    core.stor.host = host
    again = core.stor.store_of(core.stor.volume(vid))
    assert again.read(0, 13) == b"SECRET-PHOTOS"
    with pytest.raises(PolicyError, match="already a volume called"):
        core.stor.create_volume(ADM, "photos", p["id"], 1)


def test_a_pool_cannot_promise_more_than_it_holds(world):
    _, st, *_ = world
    p = make_pool(st, ("nvme0n1",), "single", "Fast")
    room = p["room_gb"]
    assert 400 < room < 500
    with pytest.raises(PolicyError, match=f"room for {room} GB"):
        st.create_volume(ADM, "Big", p["id"], room + 1)
    st.create_volume(ADM, "Fits", p["id"], room - 100)
    with pytest.raises(PolicyError, match="room for"):
        st.create_volume(ADM, "Second", p["id"], 101)
    with pytest.raises(PolicyError, match="at least"):
        st.create_volume(ADM, "Zero", p["id"], 0)


def test_one_writer_or_many_readers(world):
    core, st, host, a, b, rt = world
    vid = st.create_volume(ADM, "Shared", "system", 1)
    st.attach(ADM, vid, a, False)
    with pytest.raises(PolicyError, match="one machine at a time"):
        st.attach(ADM, vid, b, False)
    with pytest.raises(PolicyError, match="is changing this volume"):
        st.attach(ADM, vid, b, True)
    with pytest.raises(PolicyError, match="already has this volume"):
        st.attach(ADM, vid, a, True)
    st.detach(ADM, vid, a)
    st.attach(ADM, vid, a, True)
    st.attach(ADM, vid, b, True)
    with pytest.raises(PolicyError, match="one machine at a time"):
        st.attach(ADM, vid, core.create_vm("Gamma", 0.01, 256, 1)["id"], False)
    assert [x["ro"] for x in st.overview()["volumes"][0]["attach"]] == [True, True]


def test_a_machine_that_is_awake_or_frozen_or_owned_gets_no_change(world):
    core, st, host, a, b, rt = world
    vid = st.create_volume(ADM, "V", "system", 1)
    core.open_vm(a)
    with pytest.raises(PolicyError, match="Shut it down first"):
        st.attach(ADM, vid, a)
    ms = {m["name"]: m for m in st.overview()["machines"]}
    assert ms["Alpha"]["running"] and not ms["Alpha"]["can_change"] and ms["Beta"]["can_change"]
    user = core.create_user("alice", "Alice-Pass-2026!x", "user", ADM)
    mine = core.create_vm("Hers", 0.01, 256, 1, owner=user["id"])["id"]
    with pytest.raises(PolicyError, match="belongs to a person"):
        st.attach(ADM, vid, mine)
    for i in range(MAX_PER_VM):
        st.attach(ADM, st.create_volume(ADM, f"M{i}", "system", 1), b)
    with pytest.raises(PolicyError, match="the most one machine can have"):
        st.attach(ADM, vid, b)


def test_a_volume_is_deleted_only_when_alone_and_named(world):
    core, st, host, a, b, rt = world
    vid = st.create_volume(ADM, "Scratch", "system", 1, [{"vm": a}])
    with pytest.raises(PolicyError, match="Detach"):
        st.delete_volume(ADM, vid, "scratch")
    st.detach(ADM, vid, a)
    with pytest.raises(PolicyError, match="Type the volume's name"):
        st.delete_volume(ADM, vid, "")
    root = host.pool_dir({"id": "system"}) / vid
    assert root.is_dir()
    st.delete_volume(ADM, vid, "SCRATCH")
    assert not root.exists() and st.overview()["volumes"] == [] and (f"vol-{vid}", "data") not in core.stores


def test_deleting_a_machine_keeps_its_volumes(world):
    core, st, host, a, b, rt = world
    vid = st.create_volume(ADM, "Keep", "system", 1, [{"vm": b}])
    core.delete_vm(b, ADM)
    v = st.overview()["volumes"][0]
    assert v["id"] == vid and v["attach"] == []


# ---- the machine gets it ------------------------------------------------------------------------------------------------------------------------
def test_a_starting_machine_is_given_its_volumes_on_the_disk_server(world):
    core, st, host, a, b, rt = world
    v1 = st.create_volume(ADM, "Rw", "system", 1, [{"vm": a, "ro": False}])
    v2 = st.create_volume(ADM, "Ro", "system", 1, [{"vm": a, "ro": True}])
    core.open_vm(a)
    vm = rt.started[a]
    assert [(x["export"], x["ro"]) for x in vm["volumes"]] == [(f"vol-{v1}", False), (f"vol-{v2}", True)]
    assert core.nbd.exports[f"vol-{v1}"].ro is False and core.nbd.exports[f"vol-{v2}"].ro is True
    assert core.nbd.exports[f"vol-{v1}"].store is core.stores[(f"vol-{v1}", "data")]


def test_the_machines_command_line_carries_the_volumes(cfg):
    vols = [{"export": "vol-aa", "serial": "YADO-aa", "ro": False}, {"export": "vol-bb", "serial": "YADO-bb", "ro": True}]
    lin = build_cmd(cfg, {"id": "m", "mem": 512, "cpus": 1, "volumes": vols}, "/s", "/q", 0, "/r", export_prefix="m-")
    s = " ".join(lin)
    assert "export=m-vol-aa" in s and "export=m-vol-bb,read-only=on" in s and "virtio-blk-pci,drive=v0,serial=YADO-aa" in s and "virtio-blk-pci,drive=v1,serial=YADO-bb" in s
    win = " ".join(build_cmd(cfg, {"id": "m", "mem": 512, "cpus": 1, "profile": "compat", "has_cdrom": 1, "volumes": vols}, "/s", "/q", 0, "/r"))
    assert "-device ahci,id=ahci1" in win and win.count("ahci,id=ahci1") == 1 and "ide-hd,drive=v0,bus=ahci1.0,serial=YADO-aa" in win and "ide-hd,drive=v1,bus=ahci1.1,serial=YADO-bb" in win
    assert "ide-hd,drive=d0,bus=ide.0" in win                                  # its own disk is where it always was
    assert "volumes" not in " ".join(build_cmd(cfg, {"id": "m", "mem": 512, "cpus": 1}, "/s", "/q", 0, "/r")) and "YADO" not in " ".join(build_cmd(cfg, {"id": "m", "mem": 512, "cpus": 1}, "/s", "/q", 0, "/r"))


def test_a_machine_does_not_start_when_its_pool_is_gone(world):
    core, st, host, a, b, rt = world
    p = make_pool(st, ("sdb",), "single", "Solo")
    st.create_volume(ADM, "Data", p["id"], 5, [{"vm": a}])
    for d in host.nodes:                                                       # the drive is unplugged: what it was mounted at is gone
        for n, _ in C.walk(d):
            if C.mount_of(p["id"]) in C.mounts_of(n):
                n["mountpoints"] = [None]
    with pytest.raises(VMOSError, match="“Data”.*“Solo”.*not available"):
        core.open_vm(a)
    assert a not in rt.started and not core.nbd.exports
    assert any("not available" in x["text"] for x in st.overview()["alerts"])


# ---- using it inside the machine ----------------------------------------------------------------------------------------------------------------
def test_instructions_name_the_volume_by_its_serial_for_every_system(world):
    core, st, host, a, b, rt = world
    vid = st.create_volume(ADM, "My Photos!", "system", 3)
    ser = "YADO-" + vid
    lin, win = st.guide(vid, "linux"), st.guide(vid, "windows")
    code = "\n".join(b.get("code", "") for b in lin["blocks"])
    assert f"$2==\"{ser}\"" in code and "mkfs.ext4 -L my-photos" in code and "/etc/fstab" in code and "parted -s" in code
    wcode = "\n".join(b.get("code", "") for b in win["blocks"])
    assert f"*{ser}*" in wcode and "Initialize-Disk" in wcode and f"Size -eq {3 * GB}" in wcode and "Format-Volume" in wcode
    assert ser in "\n".join(b.get("code", "") for b in st.guide(vid, "freebsd")["blocks"]) and "diskutil" in "\n".join(b.get("code", "") for b in st.guide(vid, "macos")["blocks"])
    ro = st.guide(vid, "linux", True)
    assert "mkfs" not in "\n".join(b.get("code", "") for b in ro["blocks"]) and "-o ro" in "\n".join(b.get("code", "") for b in ro["blocks"]) and "read-only" in ro["intro"]


# ---- over HTTP ------------------------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def site(cfg, tmp_path):
    core = VMOS(cfg, runtime=Rec(cfg))
    app = create_app(cfg, core)
    op = TestClient(app)
    assert op.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    core.stor = StorageManager(core, DemoHost(cfg, tmp_path / "pools", step_s=0))
    yield op, core
    app.state.portal.stop()
    if core.vault.unlocked:
        core.lock()


def test_the_page_reads_and_changes_through_the_api(site):
    op, core = site
    o = op.get("/api/stor").json()
    assert o["demo"] and o["helper"]["ok"] and {g["id"] for g in o["goals"]} == {"safe", "balanced", "space", "fast"} and o["levels"]["raid6"]["min"] == 4
    keys = [d["key"] for d in o["disks"] if d["name"] in ("sdb", "sdc")]
    opts = op.post("/api/stor/options", json={"disks": keys}, headers=H).json()
    assert [x["level"] for x in opts["options"]] == ["linear", "raid0", "raid1"] and C.valid_id(opts["pool_id"])
    plan = op.post("/api/stor/plan", json={"name": "Web", "disks": keys, "level": "raid1", "pool_id": opts["pool_id"]}, headers=H).json()
    assert plan["ok"] and plan["pool_id"] == opts["pool_id"] and plan["commands"]
    r = op.post("/api/stor/pools", json={"name": "Web", "disks": keys, "level": "raid1", "pool_id": opts["pool_id"], "admin_password": "no"}, headers=H)
    assert r.status_code == 401
    r = op.post("/api/stor/pools", json={"name": "Web", "disks": keys, "level": "raid1", "pool_id": opts["pool_id"], "admin_password": ADM}, headers=H)
    assert r.status_code == 200 and op.get("/api/stor/job").json()["job"]["state"] == "done"
    pool = next(p for p in op.get("/api/stor").json()["pools"] if p["name"] == "Web")
    vm = core.create_vm("Web box", 0.01, 256, 1)["id"]
    r = op.post("/api/stor/volumes", json={"name": "Site", "pool": pool["id"], "size_gb": 20, "attach": [{"vm": vm}], "admin_password": ADM}, headers=H)
    vid = r.json()["id"]
    assert op.get(f"/api/stor/volumes/{vid}/guide?os=windows", headers=H).json()["title"] == "Windows"
    assert op.get(f"/api/stor/volumes/{vid}/guide?os=beos", headers=H).status_code == 422
    assert op.post(f"/api/stor/volumes/{vid}/delete", json={"confirm": "Site", "admin_password": ADM}, headers=H).status_code == 400
    assert op.post(f"/api/stor/volumes/{vid}/detach", json={"vm": vm, "admin_password": ADM}, headers=H).status_code == 200
    assert op.post(f"/api/stor/volumes/{vid}/rename", json={"name": "Site 2", "admin_password": ADM}, headers=H).status_code == 200
    assert op.post(f"/api/stor/volumes/{vid}/delete", json={"confirm": "site 2", "admin_password": ADM}, headers=H).status_code == 200


def test_the_public_preview_gets_none_of_it():
    class Pv:
        def owns(self, v): return True
    for m, p in (("GET", "/api/stor"), ("POST", "/api/stor/pools"), ("POST", "/api/stor/volumes/ab12/attach"), ("POST", "/api/stor/disks/wipe"), ("GET", "/api/stor/volumes/ab12/guide")):
        assert not previewgate.decide(m, p, {}, Pv())
