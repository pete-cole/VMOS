"""The storage helper (deploy/storhelper.py): what it refuses, and the order of what it does. Nothing real is touched: commands are recorded, not run."""
import importlib.util
import json
import os
import pwd
from pathlib import Path

import pytest


GB = 1 << 30
SPEC = importlib.util.spec_from_file_location("storhelper", Path(__file__).resolve().parent.parent / "deploy" / "storhelper.py")
H = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(H)


def disk(name, size=100 * GB, serial=None, children=(), **kw):
    return {"name": name, "type": "disk", "size": size, "serial": serial or "SN-" + name, "wwn": "", "ro": False, "mountpoints": [None], "fstype": None, "children": list(children), **kw}


def part(name, fs=None, mounts=(), children=()):
    return {"name": name, "type": "part", "size": 1 << 30, "fstype": fs, "mountpoints": list(mounts) or [None], "children": list(children)}


class Sys:
    """A fake root: records every command, answers lsblk, blkid and mdadm, and can be told to fail one."""
    def __init__(self, bds):
        self.bds, self.calls, self.fail = bds, [], None

    def __call__(self, argv, timeout=0):
        self.calls.append(list(argv))
        if argv[0] == "lsblk":
            return 0, json.dumps({"blockdevices": self.bds}), ""
        if argv[0] == "blkid":
            return 0, "1234-ABCD\n", ""
        if argv[:3] == ["mdadm", "--detail", "--brief"]:
            return 0, f"ARRAY {argv[3]} metadata=1.2 name=h:{os.path.basename(argv[3])} UUID=aaaa:bbbb:cccc:dddd\n", ""
        if self.fail and self.fail in argv[0]:
            return 1, "", "boom: it did not work"
        return 0, "", ""

    def ran(self, *words):
        return [c for c in self.calls if all(w in c for w in words)]


@pytest.fixture
def box(tmp_path, monkeypatch):
    sysm = Sys([disk("sda", children=[part("sda1", "ext4", ["/"])]), disk("sdb"), disk("sdc"), disk("sdd", children=[part("sdd1", "ntfs")]), disk("sde", children=[part("sde1", "ext4", ["/mnt/usb"])])])
    monkeypatch.setattr(H, "BASE", tmp_path / "stor")
    monkeypatch.setattr(H, "FSTAB", tmp_path / "fstab")
    monkeypatch.setattr(H, "MDCONF", tmp_path / "mdadm.conf")
    monkeypatch.setattr(H, "OWNER", pwd.getpwuid(os.getuid()).pw_name)
    monkeypatch.setattr(H.C, "POOLS", str(tmp_path / "pools"))
    monkeypatch.setattr(H, "run", sysm)
    (tmp_path / "stor" / "request").mkdir(parents=True)
    (tmp_path / "fstab").write_text("UUID=root / ext4 defaults 0 1\n")
    return sysm, tmp_path


def ask(box_, op, args, jid="abcdef0123456789"):
    sysm, tmp = box_
    (tmp / "stor" / "request" / "req.json").write_text(json.dumps({"id": jid, "op": op, "args": args}))
    H.main_run()
    return json.loads((tmp / "stor" / "status" / "job.json").read_text())


def dev(bds, name):
    b = next(x for x in bds if x["name"] == name)
    return {"path": "/dev/" + name, "size": b["size"], "serial": b["serial"], "wwn": ""}


def create(bx, level="raid1", names=("sdb", "sdc"), **kw):
    sysm, _ = bx
    return ask(bx, "pool.create", {"pool_id": "abc123", "level": level, "fs": "ext4", "devices": [dev(sysm.bds, n) for n in names], **kw})


def test_a_mirror_is_made_in_order_and_remembered(box):
    sysm, tmp = box
    j = create(box)
    assert j["state"] == "done", j
    argvs = [" ".join(c) for c in sysm.calls if c[0] != "lsblk"]
    assert argvs.index("sgdisk --zap-all /dev/sdb") < argvs.index("sgdisk -n 1:0:-100M -t 1:fd00 -c 1:yado-abc123 /dev/sdb")
    mk = next(i for i, a in enumerate(argvs) if a.startswith("mdadm --create /dev/md/yado-abc123"))
    assert "--level=raid1" in argvs[mk] and "--raid-devices=2" in argvs[mk] and argvs[mk].endswith("/dev/sdb1 /dev/sdc1")
    assert mk < next(i for i, a in enumerate(argvs) if a.startswith("mkfs.ext4")) < argvs.index(f"mount {tmp}/pools/abc123")
    fstab = (tmp / "fstab").read_text()
    assert f"UUID=1234-ABCD {tmp}/pools/abc123 ext4 noatime,nofail" in fstab and "UUID=root / ext4" in fstab
    assert (tmp / "fstab.yado-bak").read_text() == "UUID=root / ext4 defaults 0 1\n"           # the original is kept once
    assert "UUID=aaaa:bbbb:cccc:dddd" in (tmp / "mdadm.conf").read_text()
    assert (tmp / "pools" / "abc123" / "yado").is_dir()
    assert j["result"]["mount"].endswith("/pools/abc123") and j["result"]["fs"] == "ext4"
    assert all(s["state"] == "done" for s in j["steps"])


def test_a_single_drive_gets_no_array_and_no_spare_room(box):
    sysm, _ = box
    j = create(box, "single", ("sdb",))
    assert j["state"] == "done", j
    assert not sysm.ran("mdadm") and sysm.ran("sgdisk", "1:0:0") and sysm.ran("mkfs.ext4", "/dev/sdb1")


def test_the_system_drive_and_mounted_drives_are_never_touched(box):
    sysm, _ = box
    j = create(box, "raid1", ("sda", "sdb"))
    assert j["state"] == "failed" and "server needs" in j["error"]
    j = create(box, "raid1", ("sde", "sdb"))
    assert j["state"] == "failed" and "mounted at /mnt/usb" in j["error"]
    assert not sysm.ran("sgdisk") and not sysm.ran("wipefs")


def test_a_drive_that_is_not_the_one_the_page_meant_is_refused(box):
    sysm, _ = box
    d = dev(sysm.bds, "sdb")
    d["serial"] = "SOMETHING-ELSE"
    j = ask(box, "pool.create", {"pool_id": "abc123", "level": "single", "fs": "ext4", "devices": [d]})
    assert j["state"] == "failed" and "not the drive that was chosen" in j["error"] and not sysm.ran("sgdisk")
    d = dev(sysm.bds, "sdb")
    d["size"] += 4096
    assert "size is different" in ask(box, "pool.create", {"pool_id": "abc123", "level": "single", "fs": "ext4", "devices": [d]})["error"]


def test_old_data_is_erased_only_when_that_was_confirmed(box):
    sysm, _ = box
    assert "hold data" in create(box, "single", ("sdd",))["error"] and not sysm.ran("sgdisk")
    assert create(box, "single", ("sdd",), erase_ok=True)["state"] == "done"


def test_a_failure_takes_everything_apart_again(box):
    sysm, tmp = box
    sysm.fail = "mkfs"
    j = create(box)
    assert j["state"] == "failed" and "boom" in j["error"] and "Format it" in j["error"]
    assert sysm.ran("mdadm", "--stop", "/dev/md/yado-abc123") and sysm.ran("mdadm", "--zero-superblock", "/dev/sdb1")
    assert (tmp / "fstab").read_text() == "UUID=root / ext4 defaults 0 1\n"
    assert "yado" not in (tmp / "mdadm.conf").read_text() if (tmp / "mdadm.conf").exists() else True


def test_nonsense_requests_are_refused(box):
    assert ask(box, "pool.create", {"pool_id": "../etc", "level": "raid1", "fs": "ext4", "devices": []})["state"] == "failed"
    assert ask(box, "rm.everything", {}, jid="abcdef0123456780")["state"] == "failed"
    assert ask(box, "pool.create", {"pool_id": "abc123", "level": "raid5", "fs": "ext4", "devices": [dev(box[0].bds, "sdb"), dev(box[0].bds, "sdc")]}, jid="abcdef0123456781")["state"] == "failed"
    bad = ask(box, "disk.wipe", {"devices": [{"path": "/dev/../sda", "size": 1}]}, jid="abcdef0123456782")
    assert bad["state"] == "failed" and not box[0].ran("wipefs")


def test_a_pool_that_still_has_volumes_is_not_taken_apart(box, monkeypatch):
    sysm, tmp = box
    mp = tmp / "pools" / "abc123"
    (mp / "yado" / "deadbeef").mkdir(parents=True)
    monkeypatch.setattr(os.path, "ismount", lambda p: str(p) == str(mp))
    j = ask(box, "pool.release", {"pool_id": "abc123", "wipe": False})
    assert j["state"] == "failed" and "volumes" in j["error"] and not sysm.ran("umount")


def test_removing_a_pool_can_leave_or_blank_its_drives(box, monkeypatch):
    sysm, tmp = box
    create(box)
    (tmp / "fstab").write_text((tmp / "fstab").read_text())
    j = ask(box, "pool.release", {"pool_id": "abc123", "wipe": False}, jid="abcdef0123456790")
    assert j["state"] == "done" and sysm.ran("umount") and "abc123" not in (tmp / "fstab").read_text() and not sysm.ran("mdadm", "--stop")
    sysm.calls.clear()
    j = ask(box, "pool.release", {"pool_id": "abc123", "wipe": True, "array": "md127", "members": ["/dev/sdb1", "/dev/sdc1"], "devices": [dev(sysm.bds, "sdb"), dev(sysm.bds, "sdc")]}, jid="abcdef0123456791")
    assert j["state"] == "done", j
    assert sysm.ran("mdadm", "--stop", "/dev/md127") and sysm.ran("mdadm", "--zero-superblock", "/dev/sdb1") and sysm.ran("sgdisk", "--zap-all", "/dev/sdc")
    assert "yado" not in (tmp / "mdadm.conf").read_text()


def test_wiping_a_drive_that_is_in_use_is_refused(box):
    sysm, _ = box
    assert ask(box, "disk.wipe", {"devices": [dev(sysm.bds, "sde")]})["state"] == "failed"
    j = ask(box, "disk.wipe", {"devices": [dev(sysm.bds, "sdd")]}, jid="abcdef0123456792")
    assert j["state"] == "done" and sysm.ran("sgdisk", "--zap-all", "/dev/sdd")


def test_health_is_read_for_every_drive(box):
    sysm, tmp = box
    j = ask(box, "smart", {})
    assert j["state"] == "done"
    h = json.loads((tmp / "stor" / "status" / "health.json").read_text())
    assert set(h) == {"sda", "sdb", "sdc", "sdd", "sde"}
