"""Windows machines: a Windows installer disc is recognised and the machine is built the way Windows needs (UEFI, the classic device set, 4 GB, 2 processors, 64 GB, the setup disc that
skips the TPM checks) whatever was chosen on the screen, and a Windows machine gets a fixed ordinary processor and the timer help Windows asks for instead of "-cpu max", which can
blue-screen Windows 11 (SYSTEM_THREAD_EXCEPTION_NOT_HANDLED, 0x7E). The processor itself is not tried here: that needs hardware virtualization and a real Windows disc."""
import io

import pycdlib

from test_console_api import site            # noqa: F401,F811  (fixture)
from vmos import fetcher, runtime as R
from vmos.runtime import build_cmd, cpu_plan


def make_iso(path, label="CCCOMA_X64FRE_EN-US_DV9", wim=True, bootmgr=True, bios=True):
    from vmos import selftest
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, udf="2.60", vol_ident=label)
    if wim:
        iso.add_directory("/SOURCES", udf_path="/sources")
        iso.add_fp(io.BytesIO(b"w" * 2048), 2048, "/SOURCES/BOOT.WIM;1", udf_path="/sources/boot.wim")
    if bootmgr:
        iso.add_fp(io.BytesIO(b"m" * 2048), 2048, "/BOOTMGR;1", udf_path="/bootmgr")
    if bios:
        b = selftest.BOOT_SECTOR.ljust(2048, b"\0")
        iso.add_fp(io.BytesIO(b), len(b), "/BOOT.IMG;1", udf_path="/boot.img")
        iso.add_eltorito("/BOOT.IMG;1", "/BOOT.CAT;1", media_name="noemul", boot_load_size=1, platform_id=0)
    iso.write(str(path))
    iso.close()
    return path


def test_a_windows_disc_is_recognised_and_other_discs_are_not(tmp_path):
    assert fetcher.is_windows_disc(make_iso(tmp_path / "w.iso"))
    assert fetcher.is_windows_disc(make_iso(tmp_path / "s.iso", "SSS_X64FREE_EN-US_DV9", wim=False))          # recognised by Microsoft's volume label alone
    linux = make_iso(tmp_path / "l.iso", "Ubuntu-Server 24.04", wim=False, bootmgr=False)
    assert not fetcher.is_windows_disc(linux)
    assert fetcher.is_windows_disc(make_iso(tmp_path / "Win11_25H2_English_x64.iso", "X", wim=False, bootmgr=False))      # recognised by the name the maker gave the file
    assert not fetcher.is_windows_disc(tmp_path / "missing.iso")


def test_creating_from_a_windows_disc_builds_the_machine_windows_needs(site, tmp_path):                              # noqa: F811
    app, op, core, g = site
    iso = make_iso(tmp_path / "Win11.iso")
    assert fetcher.firmware_for(iso) == "bios"                                                  # the disc itself would start with old-style firmware: Windows 11 must not
    vm = core.create_vm("Windows 11", 20, 2048, 1, str(iso), "virtio")                           # what the screen's defaults send: a Linux-style machine
    assert vm["profile"] == "compat" and vm["mem"] == 4096 and vm["cpus"] == 2 and vm["size"] == 64 << 30
    assert core.index.kv_get(f"uefi:{vm['id']}") and core.index.kv_get(f"unattend:{vm['id']}")
    assert len(vm["adjusted"]) == 6 and vm["drivers"] and any("UEFI" in a for a in vm["adjusted"]) and any("4 GB" in a for a in vm["adjusted"])
    # a machine that already has what Windows needs is not touched, and says nothing
    ok = core.create_vm("Windows 11 b", 100, 8192, 4, str(iso), "compat", bypass=True)
    assert ok["mem"] == 8192 and ok["cpus"] == 4 and ok["size"] == 100 << 30 and [a for a in ok["adjusted"] if "UEFI" not in a] == []
    # another system is left exactly as chosen
    other = core.create_vm("Mint", 20, 2048, 1, str(make_iso(tmp_path / "l.iso", "Linux Mint", wim=False, bootmgr=False)), "virtio")
    assert other["profile"] == "virtio" and other["mem"] == 2048 and "adjusted" not in other and not core.index.kv_get(f"unattend:{other['id']}")


def test_a_windows_machine_gets_a_fixed_processor_and_one_socket_when_hardware_virtualization_is_there(cfg, monkeypatch):
    vm = {"id": "v1", "mem": 4096, "cpus": 4, "profile": "compat", "has_cdrom": 1, "uefi": True}
    monkeypatch.setattr(R, "kvm_usable", lambda: True)
    monkeypatch.setattr(R, "host_is_amd", lambda: False)                                         # an Intel server: a fixed ordinary Intel processor
    c = build_cmd(cfg, vm, "/s", "/q", 0, "/r")
    j = " ".join(c)
    assert "-accel kvm " in j + " " and "tcg" not in j                                           # no silent fall-back to software emulation for a Windows machine
    assert c[c.index("-cpu") + 1] == "Skylake-Client-noTSX-IBRS,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time"
    assert c[c.index("-smp") + 1] == "4,sockets=1,cores=4,threads=1" and c[c.index("-rtc") + 1] == "base=localtime,driftfix=slew"
    assert "max" not in c


def test_on_an_amd_server_windows_gets_the_servers_own_processor_without_its_virtualization_extensions(cfg, monkeypatch):
    vm = {"id": "v1", "mem": 4096, "cpus": 2, "profile": "compat", "has_cdrom": 0}
    monkeypatch.setattr(R, "kvm_usable", lambda: True)
    monkeypatch.setattr(R, "host_is_amd", lambda: True)
    c = build_cmd(cfg, vm, "/s", "/q", 0, "/r")
    assert c[c.index("-cpu") + 1] == "host,-svm,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time" and "Skylake" not in " ".join(c)
    monkeypatch.setattr(R, "kvm_usable", lambda: False)                                          # software emulation keeps "max" on any server
    assert build_cmd(cfg, vm, "/s", "/q", 0, "/r")[build_cmd(cfg, vm, "/s", "/q", 0, "/r").index("-cpu") + 1] == "max"


def test_a_kvm_device_with_the_wrong_group_is_found_and_the_command_that_fixes_it_is_given(tmp_path, monkeypatch):
    import grp
    dev = tmp_path / "kvm"
    dev.write_text("")
    class G:                                                       # a stand-in for the 'kvm' group entry
        gr_gid, gr_name = 109, "kvm"
    monkeypatch.setattr(R.os, "access", lambda p, m: False)        # this program is shut out (the tests run as root, which is never shut out)
    monkeypatch.setattr(grp, "getgrnam", lambda n: G)
    monkeypatch.setattr(R.os, "stat", lambda p: type("S", (), {"st_gid": 992})())
    monkeypatch.setattr(grp, "getgrgid", lambda g: (_ for _ in ()).throw(KeyError(g)))           # group number 992 has no name, as on the server
    pr = R.kvm_problem(str(dev))
    assert "group number 992" in pr["detail"] and "does not exist" in pr["detail"] and pr["cmd"] == f"sudo chgrp kvm {dev} && sudo chmod 660 {dev}"
    monkeypatch.setattr(R.os, "stat", lambda p: type("S", (), {"st_gid": 109})())               # right group but still shut out: the user is not in the group
    assert "usermod -aG kvm vmos" in R.kvm_problem(str(dev))["cmd"]
    monkeypatch.setattr(R.os, "access", lambda p, m: True)
    assert R.kvm_problem(str(dev)) is None and R.kvm_problem(str(tmp_path / "none")) is None


def test_without_hardware_virtualization_a_windows_machine_still_starts_but_says_why_it_will_be_slow(cfg, monkeypatch):
    vm = {"id": "v1", "mem": 4096, "cpus": 2, "profile": "compat", "has_cdrom": 0}
    monkeypatch.setattr(R, "kvm_usable", lambda: False)
    c = build_cmd(cfg, vm, "/s", "/q", 0, "/r")
    assert c[c.index("-accel") + 1] == "tcg" and "kvm" not in c and c[c.index("-cpu") + 1] == "max"
    monkeypatch.setattr(R.os.path, "exists", lambda p: False if p == "/dev/kvm" else True)
    assert "Set-VMProcessor" in R.accel_note() and "ExposeVirtualizationExtensions" in R.accel_note()
    monkeypatch.setattr(R.os.path, "exists", lambda p: True)
    assert "usermod -aG kvm vmos" in R.accel_note()


def test_other_machines_keep_the_processor_they_always_had(cfg, monkeypatch):
    for kvm in (True, False):
        monkeypatch.setattr(R, "kvm_usable", lambda kvm=kvm: kvm)
        c = build_cmd(cfg, {"id": "v1", "mem": 1024, "cpus": 3, "profile": "virtio", "has_cdrom": 0}, "/s", "/q", 0, "/r")
        assert c[c.index("-cpu") + 1] == "max" and c[c.index("-smp") + 1] == "3" and c[c.index("-rtc") + 1] == "base=utc"
        assert c[c.index("-accel") + 1:c.index("-accel") + 5] == ["kvm", "-accel", "tcg", "-machine"]
    assert cpu_plan({"profile": "virtio", "cpus": 2}, True)["cpu"] == "max"
