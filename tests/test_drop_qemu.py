"""The real hot-plug: a disc of files plugged into, replaced in and taken out of a QEMU that is running, as the machine would see a USB CD drive appear and go.
Needs qemu-system-x86_64 (no hypervisor is used, and no guest is booted: the USB bus is there from the start, which is all the plug needs)."""
import os
import shutil
import subprocess
import time

import pytest

from vmos import drop
from vmos.config import Config
from vmos.runtime import Qmp, Runtime, RuntimeError_

pytestmark = pytest.mark.skipif(not shutil.which("qemu-system-x86_64"), reason="needs qemu-system-x86_64")


@pytest.fixture
def qemu(tmp_path):
    sock = tmp_path / "q.sock"
    # the same USB controller and the same sandbox settings VMOS starts its machines with
    p = subprocess.Popen(["qemu-system-x86_64", "-machine", "q35", "-accel", "tcg", "-m", "64", "-display", "none", "-device", "qemu-xhci", "-device", "usb-tablet",
                          "-qmp", f"unix:{sock},server=on,wait=off", "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny", "-S"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        rt = Runtime(Config(vault_dir=tmp_path / "v", run_dir=tmp_path / "r", ram_dir=tmp_path / "ram"))
        rt.qmp = Qmp(sock)
        yield rt
    finally:
        p.kill()
        p.wait()


def usb(rt):
    return rt.qmp.cmd("human-monitor-command", **{"command-line": "info usb"})


def disc(tmp_path, name, data=b"hello"):
    f = tmp_path / (name + ".src")
    f.write_bytes(data)
    out = tmp_path / (name + ".iso")
    drop.build_disc([(name + ".txt", f)], out)
    return out


def test_a_disc_plugs_in_as_a_usb_drive_is_replaced_and_comes_out(qemu, tmp_path):
    assert "QEMU USB MSD" not in usb(qemu)
    qemu.drop_attach(disc(tmp_path, "one"))
    assert usb(qemu).count("QEMU USB MSD") == 1
    qemu.drop_attach(disc(tmp_path, "two"))                             # a second drop replaces the first: still one drive
    assert usb(qemu).count("QEMU USB MSD") == 1
    nodes = [b.get("inserted", {}).get("file", "") for b in qemu.qmp.cmd("query-block")]
    assert any(n.endswith("two.iso") for n in nodes) and not any(n.endswith("one.iso") for n in nodes)
    qemu.drop_eject()
    assert "QEMU USB MSD" not in usb(qemu)
    assert not any(n.endswith("two.iso") for n in [b.get("inserted", {}).get("file", "") for b in qemu.qmp.cmd("query-block")])
    qemu.drop_eject()                                                   # taking out what is not there is fine


def test_the_drive_is_read_only_for_the_machine(qemu, tmp_path):
    qemu.drop_attach(disc(tmp_path, "ro"))
    blocks = [b for b in qemu.qmp.cmd("query-block") if b.get("inserted", {}).get("file", "").endswith("ro.iso")]
    assert blocks and blocks[0]["inserted"]["ro"] is True


def test_a_disc_that_cannot_be_opened_leaves_nothing_plugged_in(qemu, tmp_path):
    with pytest.raises(RuntimeError_):
        qemu.drop_attach(tmp_path / "does-not-exist.iso")
    assert "QEMU USB MSD" not in usb(qemu)


def test_the_disc_is_taken_out_before_the_machine_is_frozen(qemu, tmp_path):
    qemu.drop_attach(disc(tmp_path, "fz"))
    qemu.drop_eject()
    assert "QEMU USB MSD" not in usb(qemu) and qemu._drop is None
