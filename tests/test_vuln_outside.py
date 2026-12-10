"""Patching a machine with NO helper inside it: its disk is read to find what is weak, then its own package manager runs on that disk from the outside while it is switched off,
and the disk is read again to prove the fix. Real libguestfs, real ext4 disks (skipped where it is not installed); the 'package manager' is a small script that changes
the machine's package list the way apt would, because there is no Internet here."""
import os
import shutil
import subprocess

import pytest

import vulnkit as K
from conftest import ADM
from vmos import prefetch
from vmos.vuln import patching

STATUS = """Package: openssl
Status: install ok installed
Architecture: amd64
Version: 3.0.2-0ubuntu1.10

Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.0.2-0ubuntu1.10

Package: curl
Status: install ok installed
Architecture: amd64
Version: 7.81.0-1ubuntu1.10

Package: bash
Status: install ok installed
Architecture: amd64
Version: 5.1-6ubuntu1.1
"""
FAKE_APT = """#!/bin/sh
echo "apt-get $*" >> /var/log/fake-apt.log
if [ -e /etc/fake-apt-fail ]; then
  cat /etc/fake-apt-fail
  exit 100
fi
case "$*" in
  *update*) echo "Hit:1 http://archive.example jammy InRelease" ;;
  *) for p in "$@"; do case "$p" in openssl|libssl3) sed -i 's/3.0.2-0ubuntu1.10/3.0.2-0ubuntu1.18/g' /var/lib/dpkg/status; echo "Setting up $p (3.0.2-0ubuntu1.18) ...";; esac; done ;;
esac
"""


def machine_root(tmp):
    root = tmp / "root"
    for d in ("bin", "usr/bin", "usr/lib", "etc", "var/lib/dpkg", "var/log", "sbin", "lib", "root"):
        (root / d).mkdir(parents=True)
    shutil.copy("/bin/busybox", root / "bin" / "busybox")
    for a in ("sh", "cat", "sed", "echo", "grep", "ls", "rm"):
        (root / "bin" / a).symlink_to("busybox")
    (root / "usr/lib/os-release").write_text('ID=ubuntu\nVERSION_ID="22.04"\nVERSION_CODENAME=jammy\nPRETTY_NAME="Ubuntu 22.04.3 LTS"\n')
    (root / "etc/os-release").symlink_to("../usr/lib/os-release")
    (root / "etc/fstab").write_text("/dev/sda / ext4 defaults 0 1\n")
    (root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\n")
    (root / "etc/resolv.conf").write_text("")
    (root / "var/lib/dpkg/status").write_text(STATUS)
    (root / "usr/bin/apt-get").write_text(FAKE_APT)
    (root / "usr/bin/apt-get").chmod(0o755)
    return root


@pytest.fixture
def box(lab, cfg, tmp_path):
    cfg.maint = True
    if lab.core.maint.problem():
        pytest.skip("needs libguestfs (libguestfs-tools, python3-guestfs), pytsk3, mke2fs and a static busybox: " + lab.core.maint.problem())
    if not (prefetch.available() and shutil.which("mke2fs") and os.path.exists("/bin/busybox")):
        pytest.skip("needs pytsk3, mke2fs and a static busybox")
    lab.svc.wait["patch"] = 300
    cfg.images_dir.mkdir(exist_ok=True)
    img = tmp_path / "d.img"
    subprocess.run(["truncate", "-s", "64M", img], check=True)
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", str(machine_root(tmp_path)), str(img)], check=True)

    def new(name):
        shutil.copy(img, cfg.images_dir / f"{name}.img")
        return lab.cl.post("/api/vms/import", json={"image": f"{name}.img", "name": name}, headers=K.H).json()["id"]
    lab.new = new
    lab.disk = lambda vid, path: __import__("vmos.vuln.offline", fromlist=["x"]).filesystems(lab.core._store(vid))[0].read(path)
    return lab


def nz(tally):
    return {k: v for k, v in tally.items() if v}


def versions(box, vid):
    return {i["n"]: i["v"] for i in box.svc._mdoc(vid)["report"]["items"]}


def test_a_switched_off_linux_is_read_patched_from_outside_and_proved_fixed_without_ever_starting_it(box):
    a = box.new("Alpha")
    j = box.run(lambda: box.svc.check("awake"))
    assert j["state"] == "done", j
    assert box.svc._mdoc(a)["report"]["source"] == "disk" and versions(box, a)["openssl"] == "3.0.2-0ubuntu1.10"
    prev = box.svc.plan_preview([a])
    row = prev["machines"][0]
    assert row["how"] == "disk" and row["how_note"] == "" and row["plan"]["debs"] == ["libssl3", "openssl"] and prev["work"] == 1 and prev["wakes"] == 0 and prev["shutdowns"] == 0
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=240)
    assert j["state"] == "done", j
    r = j["result"]["machines"][0]
    assert r["ok"] and r["how"] == "disk" and nz(r["tally"]) == {"fixed": 1} and r["restore_point"] and not r["restarted"] and r["error"] == "", r
    assert [x["n"] for x in r["installed"]] == ["libssl3", "openssl"] and "Install the updates" in r["steps"][0]["name"]
    assert versions(box, a)["openssl"] == "3.0.2-0ubuntu1.18" and versions(box, a)["curl"] == "7.81.0-1ubuntu1.10"
    assert box.rt.starts == [] and box.state(a) == "dormant" and box.core.runtime.active is None and box.core.bay_hold is None    # no machine was ever started
    assert b"apt-get update -q" in box.disk(a, "/var/log/fake-apt.log") and b"--only-upgrade" in box.disk(a, "/var/log/fake-apt.log")
    assert any(s["kind"] == "pre-patch" for s in box.core.snapshots(a))
    assert {g["cve"] for g in box.svc.groups() if any(m["vid"] == a for m in g["machines"])} == {"CVE-2024-0002"}     # the stored picture came from reading the disk again
    ev = [e for e in box.core.audit.read(120) if e["event"] == "vuln.patch"]
    assert ev and ev[0]["how"] == "disk" and ev[0]["ok"]


def test_a_machine_that_is_awake_without_a_helper_is_shut_down_updated_and_started_again(box, monkeypatch):
    a = box.new("Alpha")
    box.rt.machines[a] = K.SimLinux()
    box.open(a)
    monkeypatch.setattr(box.svc, "_helper_now", lambda t: None)                                                           # as if no helper were installed in it
    box.run(lambda: box.svc.check("awake"))
    assert box.svc.plan_preview([a])["machines"][0]["how"] == "disk" and box.svc.plan_preview([a])["shutdowns"] == 1
    assert "shut down, updated from outside" in box.svc.plan_preview([a])["machines"][0]["how_note"]
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=240)
    r = j["result"]["machines"][0]
    assert j["state"] == "done" and r["ok"] and r["restarted"] and r["how"] == "disk", r
    assert box.core.runtime.active == a and box.rt.starts[-1] == (a, "boot")                                               # it is awake again, from a fresh boot
    assert versions(box, a)["openssl"] == "3.0.2-0ubuntu1.18"


def test_a_frozen_machine_is_switched_off_to_be_updated_and_stays_off(box, monkeypatch):
    a = box.new("Alpha")
    box.rt.machines[a] = K.SimLinux()
    box.open(a)
    box.core.suspend_active()
    assert box.state(a) == "suspended"
    monkeypatch.setattr(box.svc, "_helper_now", lambda t: None)
    prev = box.svc.plan_preview([a])
    box.run(lambda: box.svc.check("awake"))
    row = box.svc.plan_preview([a])["machines"][0]
    assert row["how"] == "disk" and "frozen" in row["how_note"] and box.svc.plan_preview([a])["shutdowns"] == 1
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=240)
    r = j["result"]["machines"][0]
    assert j["state"] == "done" and r["ok"] and "frozen" in r["note"], r
    assert box.core.runtime.active is None and box.state(a) == "dormant" and not (box.core._vmdir(a) / "ram.state.enc").exists()
    assert versions(box, a)["openssl"] == "3.0.2-0ubuntu1.18"


def test_when_the_package_manager_fails_the_machine_is_reported_not_changed_and_the_reason_is_shown(box):
    a = box.new("Alpha")
    box.run(lambda: box.svc.check("awake"))
    # make the machine's own apt fail the way it does with no connection
    box.core.maint.write_files(a, [{"id": 1, "kind": "inbox", "fsid": "", "rel": "etc/fake-apt-fail", "data": b"Err:1 http://archive.example jammy InRelease\n  Temporary failure resolving 'archive.example'\n", "sha": "", "base_sha": "", "version": 1}])
    j = box.run(lambda: box.svc.patch(ADM, [a]), timeout=240)
    r = j["result"]["machines"][0]
    assert not r["ok"] and "could not be downloaded" in r["error"] and "Temporary failure resolving" in r["steps"][0]["text"], r
    assert versions(box, a)["openssl"] == "3.0.2-0ubuntu1.10" and r["restore_point"]                                            # not changed, and a restore point was made first
    assert box.state(a) == "dormant" and box.core.bay_hold is None


def test_windows_is_updated_by_a_job_when_the_disk_tools_exist_and_is_told_plainly_when_they_do_not(box, cfg):
    a = box.new("Alpha")
    assert box.svc._how({"vid": a, "state": "dormant"}, "windows")[0] == "job" and "installs its own updates" in box.svc._how({"vid": a, "state": "dormant"}, "windows")[1]
    assert "frozen" in box.svc._how({"vid": a, "state": "suspended"}, "windows")[1]
    cfg.maint = False                                                                                                          # the disk tools are not available on this server
    assert box.svc._how({"vid": a, "state": "dormant"}, "windows") == ("", patching.WINDOWS_NOTE)
    assert "Windows Update" in patching.WINDOWS_NOTE
    box.core.index.kv_set(f"agent_seen:{a}", 1)
    assert box.svc._how({"vid": a, "state": "dormant"}, "windows")[0] == "helper"                                              # a machine that has said hello keeps working as before
    b = box.new("Beta")                                                                                                        # never had a helper
    how, why = box.svc._how({"vid": b, "state": "dormant"}, "linux")
    assert how == "" and "turned off" in why
    assert box.svc._how({"vid": a, "state": "dormant"}, "linux")[0] == "helper"                                                 # one that did say hello can still be patched through it
    cfg.maint = True


def test_restarting_a_machine_without_a_helper_shuts_it_down_properly_and_starts_it_again(box, monkeypatch):
    a = box.new("Alpha")
    box.rt.machines[a] = K.SimLinux()
    box.open(a)
    monkeypatch.setattr(box.svc, "_helper_now", lambda t: None)
    j = box.run(lambda: box.svc.restart_machine(ADM, a), timeout=120)
    assert j["state"] == "done", j
    assert box.core.runtime.active == a and [s for s in box.rt.starts if s[0] == a] == [(a, "boot"), (a, "boot")]            # powered down by its own power button, then booted again
    assert "started again" in j["steps"][0]["text"] and box.core.bay_hold is None
    b = box.new("Beta")                                                                                                        # never had a helper, and is switched off
    j = box.run(lambda: box.svc.restart_machine(ADM, b), timeout=120)                                                          # nothing to restart
    assert j["state"] == "done" and "nothing to restart" in j["steps"][0]["text"] and box.core.runtime.active == a             # and the machine that was open stayed open
