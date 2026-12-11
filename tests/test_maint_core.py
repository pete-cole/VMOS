"""Edits and transferred files reach a machine's disk with NO helper inside it: written from the host while the machine is switched off, with real libguestfs
(skipped where it is not installed). The machines here are real ext4 disks that VMOS indexes, edits and reads back with its own reader."""
import hashlib
import json
import os
import shutil
import subprocess
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from vmos import prefetch
from vmos.api import create_app
from vmos.core import VMOS, VMOSError
from vmos.maint import Maintenance, MaintError
from vmos.vuln import offline

H = {"X-VMOS": "1"}
post = lambda c, u, **j: c.post(u, json=j, headers=H)
NEEDS = "needs libguestfs (libguestfs-tools, python3-guestfs), pytsk3, mke2fs and a static busybox"


def wait(cond, t=120):
    end = time.time() + t
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


class OffRuntime:
    """A machine that starts and stops instantly. What the disk held at the moment of 'start' is recorded: it is what the guest would have booted."""

    def __init__(self, core_ref):
        self.vm, self.down, self.seen, self.core_ref = None, False, [], core_ref

    @property
    def active(self):
        return self.vm

    def start(self, vm, sock, ram_state=None, key=None, **kw):
        fs = offline.filesystems(self.core_ref().stores[(vm["id"], "disk0")])[0]
        self.seen.append(fs.read("/docs/Q3.txt") if fs.exists("/docs/Q3.txt") else None)
        self.vm, self.down = vm["id"], False
        return {"vnc": "127.0.0.1:5900", "vnc_password": "x", "resumed": False}

    def freeze(self, out, key):
        out.write_bytes(b"VMOSRAM1x")
        self.vm = None

    def stop(self):
        self.vm = None

    def kill(self):
        self.vm = None

    def request_powerdown(self):
        self.down = True

    def exited(self):
        return self.vm if (self.vm and self.down) else None


def make_root(tmp, name):
    root = tmp / f"root-{name}"
    for d in ("docs", "etc", "bin", "usr/lib", "var/lib/dpkg", "sbin", "lib", "root"):
        (root / d).mkdir(parents=True)
    shutil.copy("/bin/busybox", root / "bin" / "busybox")
    (root / "bin" / "sh").symlink_to("busybox")
    (root / "docs" / "Q3.txt").write_text("Q3 net revenue increased by 14%")
    (root / "usr/lib/os-release").write_text('ID=ubuntu\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04"\n')
    (root / "etc/os-release").symlink_to("../usr/lib/os-release")
    (root / "etc/fstab").write_text("/dev/sda / ext4 defaults 0 1\n")
    (root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\n")
    return root


@pytest.fixture
def env(cfg, tmp_path):
    if not (prefetch.available() and shutil.which("mke2fs") and os.path.exists("/bin/busybox")) or Maintenance(SimpleNamespace(cfg=SimpleNamespace(qemu_bin=cfg.qemu_bin))).problem():
        pytest.skip(NEEDS)
    cfg.maint = True
    holder = {}
    rt = OffRuntime(lambda: holder["core"])
    core = holder["core"] = VMOS(cfg, runtime=rt)
    cl = TestClient(create_app(cfg, core))
    post(cl, "/api/init", volume_password=VOL, admin_password=ADM)
    cfg.images_dir.mkdir(exist_ok=True)
    ids = {}
    for name, uuid in (("Finance", "11111111-2222-3333-4444-555555555555"), ("Legal", "99999999-2222-3333-4444-555555555555")):
        img = tmp_path / f"{name}.img"
        subprocess.run(["truncate", "-s", "64M", img], check=True)
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-U", uuid, "-d", str(make_root(tmp_path, name)), str(img)], check=True)
        shutil.copy(img, cfg.images_dir / f"{name}.img")
        ids[name] = post(cl, "/api/vms/import", image=f"{name}.img", name=name).json()["id"]
    e = SimpleNamespace(cl=cl, core=core, rt=rt, cfg=cfg, fin=ids["Finance"], leg=ids["Legal"], tmp=tmp_path)

    def edit(text, vid=None):
        vid = vid or e.fin
        pv = cl.get("/api/preview", params={"vm": vid, "path": "/docs/Q3.txt"}).json()
        post(cl, f"/api/buffers/{pv['buffer']}/stage", text=text)
        return post(cl, f"/api/buffers/{pv['buffer']}/commit", admin_password=ADM).json()

    e.edit = edit
    e.status = lambda vid=None, path="/docs/Q3.txt": [x for x in cl.get("/api/pending").json()["items"] if x["path"] == path and x["vm_id"] == (vid or e.fin)][0]
    e.disk = lambda vid, path: offline.filesystems(core._store(vid))[0].read(path)
    yield e
    core.maint.busy.clear()


def test_an_edit_to_a_switched_off_machine_is_written_into_its_disk_with_no_helper(env):
    r = env.edit("Q3 net revenue increased by 99%")
    assert r["delivery"].startswith("being written into the machine's disk now")
    assert wait(lambda: env.status()["status"] == "applied"), env.status()
    assert env.disk(env.fin, "/docs/Q3.txt") == b"Q3 net revenue increased by 99%"                        # read back by VMOS's own reader from the encrypted disk
    assert env.core.index.vm(env.fin)["state"] == "dormant" and not env.core.maint.busy
    events = [x["event"] for x in env.core.audit.read(80)]
    assert "maint.apply" in events
    post(env.cl, f"/api/vms/{env.fin}/open")                                                                 # and the machine simply starts with the new file
    assert env.rt.seen[-1] == b"Q3 net revenue increased by 99%"


def test_an_edit_made_while_the_machine_is_running_is_written_when_it_is_switched_off(env):
    post(env.cl, f"/api/vms/{env.fin}/open")
    r = env.edit("edited while it runs")
    assert r["delivery"].startswith("saved: it is written into the machine's disk when the machine is switched off")
    assert env.status()["status"] == "pending" and env.disk(env.fin, "/docs/Q3.txt") == b"Q3 net revenue increased by 14%"     # nothing touched under a running machine
    env.rt.down = True
    env.core.reap()                                                                                           # the guest has powered itself off
    assert wait(lambda: env.status()["status"] == "applied"), env.status()
    assert env.disk(env.fin, "/docs/Q3.txt") == b"edited while it runs"


def test_a_file_sent_from_another_machine_lands_in_its_vmos_transfers_folder(env):
    r = env.core.transfer(env.leg, "", env.fin, ADM, from_path="/docs/Q3.txt")
    assert r["path"] == f"/vmos-transfers/{env.leg}/Q3.txt" and r["delivery"].startswith("being written")
    assert wait(lambda: env.status(env.fin, r["path"])["status"] == "applied"), env.status(env.fin, r["path"])
    assert env.disk(env.fin, r["path"]) == b"Q3 net revenue increased by 14%"


def test_what_could_not_be_written_before_waits_and_goes_in_just_before_the_machine_starts(env):
    env.cfg.maint = False                                                                                     # the tool is off when the edit is made
    r = env.edit("made while the tool was off")
    assert r["delivery"].startswith("queued") and env.status()["status"] == "pending"
    env.cfg.maint = True
    assert post(env.cl, f"/api/vms/{env.fin}/open").status_code == 200
    assert env.rt.seen[-1] == b"made while the tool was off"                                                  # already on the disk at the moment the machine booted
    assert env.status()["status"] == "applied"


def test_a_machine_cannot_be_started_restored_or_deleted_while_files_are_being_written_into_it(env):
    env.core.maint.busy.add(env.fin)
    with pytest.raises(VMOSError, match="being written into this machine's disk"):
        env.core.open_vm(env.fin)
    with pytest.raises(VMOSError, match="being written into this machine's disk"):
        env.core.restore(env.fin, "x")
    with pytest.raises(VMOSError, match="being written into this machine's disk"):
        env.core.delete_vm(env.fin, ADM)
    with pytest.raises(VMOSError, match="Locking now could leave one half written"):
        env.core.lock()
    env.core.maint.busy.clear()
    assert post(env.cl, f"/api/vms/{env.fin}/open").status_code == 200


def test_a_failed_write_leaves_the_file_waiting_with_the_reason_and_retry_now_tries_again(env, monkeypatch):
    real = env.core.maint.write_files
    monkeypatch.setattr(env.core.maint, "write_files", lambda *a, **k: (_ for _ in ()).throw(MaintError("the disk tool ran out of time")))
    env.edit("will fail first")
    assert wait(lambda: "not written yet" in env.status()["detail"]), env.status()
    assert env.status()["status"] == "pending"
    monkeypatch.setattr(env.core.maint, "write_files", real)
    out = post(env.cl, "/api/pending/retry").json()
    assert out["sent"] == 1 and env.status()["status"] == "applied" and env.disk(env.fin, "/docs/Q3.txt") == b"will fail first"


def test_starting_or_stopping_another_machine_does_not_take_a_maintenance_disk_off_the_server(env):
    """Patching a switched-off machine while the person has another one open: that machine starting or stopping must not pull the disk out from under the job."""
    env.core.nbd.exports["m-abc"] = object()                                                                  # a disk lent to a job that is changing the Legal machine
    post(env.cl, f"/api/vms/{env.fin}/open")                                                                  # the Finance machine starts ...
    assert "m-abc" in env.core.nbd.exports and "disk0" in env.core.nbd.exports
    env.core.stop_active()                                                                                    # ... and stops
    assert "m-abc" in env.core.nbd.exports and "disk0" not in env.core.nbd.exports
    env.core.nbd.exports.pop("m-abc")
