"""The drop drive as a machine really sees it: a small Linux machine is booted under QEMU with the same USB controller and sandbox settings VMOS uses, a disc is
plugged in while it runs, and the machine itself reports what it found.

This test exists because the first version only checked what QEMU listed: it said the drive was plugged in, while no operating system ever noticed it
(the device it used runs at the old full USB speed, which the USB 3 controller never reports). A machine that mounts the disc and reads the file names back
is the only proof that matters. Needs qemu, a Linux kernel in /boot, a static busybox, zstd, cpio and modprobe; skipped when any is missing."""
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from vmos import drop
from vmos.config import Config
from vmos.runtime import Qmp, Runtime

KERNEL = Path("/boot/vmlinuz").resolve()
RELEASE = KERNEL.name.removeprefix("vmlinuz-")
NEEDED = ("qemu-system-x86_64", "busybox", "zstd", "cpio", "modprobe", "gzip")

INIT = r"""#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
for f in /mods/*.ko; do insmod $f; done
echo GUEST-READY
last=""
while true; do
  if [ -b /dev/sr0 ]; then
    if mount -t iso9660 -o ro,iocharset=utf8 /dev/sr0 /mnt 2>/dev/null; then
      names=""; for f in /mnt/*; do names="$names${f##*/}|"; done          # not ls: it would show every accented letter as a ?
      now="$(cat /sys/block/sr0/device/model | tr -s ' ') $names"
      umount /mnt
      [ "$now" != "$last" ] && echo "DISC: $now" && last="$now"
    fi
  elif [ -n "$last" ]; then
    echo "NODISC"; last=""
  fi
  sleep 0.2
done
"""


def usable():
    if not all(shutil.which(c) for c in NEEDED):
        return "needs " + ", ".join(c for c in NEEDED if not shutil.which(c))
    if not KERNEL.is_file() or not os.access(KERNEL, os.R_OK):
        return "needs a readable Linux kernel in /boot"
    if not Path("/lib/modules", RELEASE).is_dir():
        return f"needs the modules of kernel {RELEASE}"
    return ""


pytestmark = pytest.mark.skipif(bool(usable()), reason=usable() or "ok")


def initramfs(dest):
    root = dest / "rd"
    for d in ("bin", "mods", "proc", "sys", "dev", "mnt"):
        (root / d).mkdir(parents=True)
    shutil.copy(shutil.which("busybox"), root / "bin" / "busybox")
    mods = []
    for m in ("xhci_pci", "usb_storage", "isofs", "nls_utf8"):
        out = subprocess.run(["modprobe", "--show-depends", "-S", RELEASE, m], capture_output=True, text=True).stdout
        mods += [l.split()[1] for l in out.splitlines() if l.startswith("insmod")]
    for i, m in enumerate(dict.fromkeys(mods)):
        (root / "mods" / f"{i:02d}.ko").write_bytes(subprocess.run(["zstd", "-dqc", m], capture_output=True, check=True).stdout)
    (root / "init").write_text(INIT)
    (root / "init").chmod(0o755)
    files = subprocess.run("find . | cpio -o -H newc --quiet | gzip -1", shell=True, cwd=root, capture_output=True, check=True).stdout
    (dest / "rd.img").write_bytes(files)
    return dest / "rd.img"


@pytest.fixture(scope="module")
def guest(tmp_path_factory):
    d = tmp_path_factory.mktemp("guest")
    sock, serial = d / "q.sock", d / "serial.log"
    img = initramfs(d)
    p = subprocess.Popen(["qemu-system-x86_64", "-machine", "q35", "-accel", "tcg", "-cpu", "max", "-m", "256", "-display", "none",
                          "-kernel", str(KERNEL), "-initrd", str(img), "-append", "console=ttyS0 quiet",
                          "-device", "qemu-xhci", "-device", "usb-tablet", "-serial", f"file:{serial}",     # the controller and tablet VMOS starts every machine with
                          "-qmp", f"unix:{sock},server=on,wait=off", "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        end = time.time() + 20
        while not sock.exists() and time.time() < end:
            time.sleep(0.1)
        rt = Runtime(Config(vault_dir=d / "v", run_dir=d / "r", ram_dir=d / "ram"))
        rt.qmp = Qmp(sock)

        def log():
            return serial.read_bytes().decode(errors="replace") if serial.exists() else ""

        def wait_for(text, since=0, secs=60):
            end = time.time() + secs
            while time.time() < end:
                if text in log()[since:]:
                    return True
                time.sleep(0.25)
            return False

        assert wait_for("GUEST-READY", secs=90), "the test machine did not start:\n" + log()[-800:]
        time.sleep(2)
        yield rt, d, log, wait_for
    finally:
        p.kill()
        p.wait()


def disc(d, name, files):
    items = []
    for n, data in files:
        f = d / ("src-" + re.sub(r"\W", "", n))
        f.write_bytes(data)
        items.append((n, f))
    iso = d / (name + ".iso")
    drop.build_disc(items, iso)
    return iso


def test_the_machine_finds_the_drive_as_a_cd_and_can_read_the_files_names_and_all(guest):
    rt, d, log, wait_for = guest
    at = len(log())
    rt.drop_attach(disc(d, "one", [("VMOS Notes.txt", b"hello" * 600), ("résumé.pdf", b"%PDF")]))
    assert wait_for("DISC: ", since=at), "the machine never found the drive:\n" + log()[at:][-1200:]
    line = [l for l in log()[at:].splitlines() if l.startswith("DISC: ")][-1]
    assert "CD-ROM" in line                                              # a CD drive, not a flash drive: Windows cannot read this kind of disc on a flash drive
    assert "VMOS Notes.txt" in line and "résumé.pdf" in line


def test_a_second_drop_replaces_the_first_in_the_running_machine(guest):
    rt, d, log, wait_for = guest
    at = len(log())
    rt.drop_attach(disc(d, "two", [("second.txt", b"2")]))
    assert wait_for("second.txt", since=at), "the machine did not see the new disc:\n" + log()[at:][-1200:]
    assert "VMOS Notes.txt" not in log()[at:]


def test_taking_the_drive_out_makes_it_disappear_from_the_machine(guest):
    rt, d, log, wait_for = guest
    at = len(log())
    rt.drop_eject()
    assert wait_for("NODISC", since=at), "the machine still has the drive:\n" + log()[at:][-1200:]
    assert re.search(r"QEMU USB MSD", rt.qmp.cmd("human-monitor-command", **{"command-line": "info usb"})) is None
