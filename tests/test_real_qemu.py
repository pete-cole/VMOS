"""Integration tests against the REAL QEMU (software emulation is fine). Skipped automatically where QEMU is not installed.
No fakes: guests actually boot from the encrypted vault, and we read their video memory to prove it."""
import os, re, shutil, subprocess, time, uuid
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from conftest import VOL, ADM
from vmos import selftest
from vmos.api import create_app
from vmos.config import Config
from vmos.core import VMOS, VMOSError

pytestmark = pytest.mark.skipif(not shutil.which("qemu-system-x86_64") or not shutil.which("qemu-img"), reason="needs QEMU")
H = {"X-VMOS": "1"}
post = lambda c, u, **j: c.post(u, json=j, headers=H)


@pytest.fixture
def real(tmp_path):
    ram = Path("/dev/shm") / f"vmos-test-{uuid.uuid4().hex[:8]}"
    cfg = Config(vault_dir=tmp_path / "vault", run_dir=tmp_path / "run", ram_dir=ram, backup_dir=tmp_path / "bk",
                 images_dir=tmp_path / "images", net_mode="none", kdf_t=1, kdf_m=1024, kdf_p=1)
    core = VMOS(cfg); core.init(VOL, ADM)
    class R: pass
    r = R(); r.cfg, r.core, r.tmp = cfg, core, tmp_path
    yield r
    try: core.lock()
    except Exception: pass
    shutil.rmtree(ram, ignore_errors=True)


def bootdisk(path, mib=4):
    with open(path, "wb") as f:
        f.write(selftest.BOOT_SECTOR); f.truncate(mib << 20)
    return path


def banner_up(core, timeout=25):
    end = time.time() + timeout
    while time.time() < end:
        try:
            c = selftest._counter(core.runtime.vga_text())
        except Exception:
            c = None
        if c is not None: return c
        time.sleep(0.3)
    return None


def test_selftest_runs_every_step_against_real_qemu(real):
    job = selftest.start(real.core)
    assert wait_done(job, 120)
    failed = [(s["id"], s["detail"]) for s in job["steps"] if s["status"] != "ok"]
    assert job["ok"] and not failed, failed
    assert [s["status"] for s in job["steps"]] == ["ok"] * 8
    assert "resum" in next(s for s in job["steps"] if s["id"] == "thaw")["detail"].lower()
    assert not real.core.index.vms() and real.core.runtime.active is None            # temporary machine fully removed
    assert real.core.journey()["started"] is False and real.core.index.kv_get("last_workspace") is None   # and it left no trace in the user's history


def wait_done(job, t):
    end = time.time() + t
    while time.time() < end and not job["done"]: time.sleep(0.3)
    return job["done"]


def test_selftest_reports_missing_qemu_with_the_fix(real):
    real.cfg.qemu_bin = "/nonexistent/qemu"; real.core.runtime.cfg.qemu_bin = "/nonexistent/qemu"
    job = selftest.start(real.core); assert wait_done(job, 30)
    boot = next(s for s in job["steps"] if s["id"] == "boot")
    assert not job["ok"] and boot["status"] == "fail" and "apt install qemu-system-x86" in boot["fix"]
    assert next(s for s in job["steps"] if s["id"] == "screen")["status"] == "skipped"
    assert not real.core.index.vms()                                                  # cleaned up even though it failed


def test_selftest_refuses_while_a_machine_is_running(real):
    real.cfg.images_dir.mkdir(); img = bootdisk(real.cfg.images_dir / "d.img")
    vm = real.core.import_image(str(img), "Busy"); real.core.open_vm(vm["id"])
    with pytest.raises(VMOSError, match="running"): selftest.start(real.core)


@pytest.mark.parametrize("profile", ["virtio", "compat"])
def test_both_hardware_profiles_boot_a_disk_image(real, profile):
    real.cfg.images_dir.mkdir(); img = bootdisk(real.cfg.images_dir / "d.img")
    vm = real.core.import_image(str(img), "M", mem_mb=64, cpus=1, profile=profile)
    assert real.core.index.vm(vm["id"])["profile"] == profile
    real.core.open_vm(vm["id"]); assert banner_up(real.core) is not None
    cmd = " ".join(real.core.runtime.proc.args)
    assert ("ide-hd" in cmd and "-device VGA" in cmd) == (profile == "compat") and ("virtio-blk-pci" in cmd) == (profile == "virtio")
    real.core.stop_active()


def test_qcow2_and_vmdk_are_converted_by_real_qemu_img_and_boot(real):
    real.cfg.images_dir.mkdir(); raw = bootdisk(real.tmp / "raw.img")
    for fmt in ("qcow2", "vmdk"):
        src = real.cfg.images_dir / f"disk.{fmt}"
        subprocess.run(["qemu-img", "convert", "-f", "raw", "-O", fmt, str(raw), str(src)], check=True, capture_output=True)
        vm = real.core.import_image(str(src), f"from-{fmt}", mem_mb=64, cpus=1)
        real.core.open_vm(vm["id"]); assert banner_up(real.core) is not None, fmt
        real.core.stop_active()
        assert b"VMOS SELF-TEST" not in (real.core._vmdir(vm["id"]) / "disk0" / "disk.xts").read_bytes()   # stored encrypted


def test_iso_is_attached_as_read_only_cd(real):
    iso = real.tmp / "installer.iso"; iso.write_bytes(os.urandom(300_000))
    vm = real.core.create_vm("CD", size_gb=0.01, mem_mb=64, cpus=1, iso_path=str(iso))
    real.core.open_vm(vm["id"])
    blocks = real.core.runtime.qmp.cmd("query-block")
    cd = [b for b in blocks if b.get("inserted") and b["inserted"].get("ro")]
    assert cd, blocks
    assert real.core._store(vm["id"], "cdrom").read(0, 1000) == iso.read_bytes()[:1000]
    real.core.stop_active()


def test_thumbnail_shows_the_real_screen_and_survives_suspend(real):
    real.cfg.images_dir.mkdir(); img = bootdisk(real.cfg.images_dir / "d.img")
    vm = real.core.import_image(str(img), "T", mem_mb=64, cpus=1); real.core.open_vm(vm["id"]); banner_up(real.core)
    png = real.core.thumbnail(vm["id"])
    assert png[:8] == b"\x89PNG\r\n\x1a\n" and len(png) > 500
    real.core.suspend_active()
    stored = real.core.thumbnail(vm["id"])                                            # last frame is kept, encrypted
    assert stored[:8] == b"\x89PNG\r\n\x1a\n" and b"PNG" not in (real.core._vmdir(vm["id"]) / "thumb.enc").read_bytes()[:20]


def test_browser_console_relay_reaches_real_qemu_vnc(real):
    real.cfg.images_dir.mkdir(); img = bootdisk(real.cfg.images_dir / "d.img")
    cl = TestClient(create_app(real.cfg, real.core)); post(cl, "/api/unlock", volume_password=VOL)
    vm = real.core.import_image(str(img), "V", mem_mb=64, cpus=1)
    r = post(cl, f"/api/vms/{vm['id']}/open"); assert r.status_code == 200
    con = cl.get("/api/console").json(); assert con["vm"] == vm["id"] and len(con["password"]) >= 8
    with cl.websocket_connect("/api/console/ws", subprotocols=["binary"]) as ws:
        assert ws.receive_bytes().startswith(b"RFB 003.00")                          # QEMU's VNC banner, through the relay
    from starlette.websockets import WebSocketDisconnect
    with pytest.raises(WebSocketDisconnect):                                          # a foreign web page may not use the console
        with cl.websocket_connect("/api/console/ws", headers={"origin": "https://evil.example"}) as ws: ws.receive_bytes()
    cl.cookies.clear()
    with pytest.raises(WebSocketDisconnect):
        with cl.websocket_connect("/api/console/ws") as ws: ws.receive_bytes()


def test_guest_that_dies_is_noticed_and_state_recovers(real):
    real.cfg.images_dir.mkdir(); img = bootdisk(real.cfg.images_dir / "d.img")
    vm = real.core.import_image(str(img), "Crash", mem_mb=64, cpus=1); real.core.open_vm(vm["id"])
    assert real.core.index.vm(vm["id"])["state"] == "active" and real.core.console_info()
    real.core.runtime.proc.kill(); real.core.runtime.proc.wait()                      # simulates the guest powering itself off / crashing
    assert real.core.reap() == vm["id"]
    assert real.core.index.vm(vm["id"])["state"] == "dormant" and real.core.runtime.active is None and real.core.console_info() is None
    real.core.open_vm(vm["id"]); assert banner_up(real.core) is not None              # and it can simply be started again
    real.core.stop_active()


def test_graceful_shutdown_reports_a_guest_that_ignores_the_power_button(real):
    real.cfg.images_dir.mkdir(); img = bootdisk(real.cfg.images_dir / "d.img")
    vm = real.core.import_image(str(img), "Stubborn", mem_mb=64, cpus=1); real.core.open_vm(vm["id"]); banner_up(real.core)
    with pytest.raises(VMOSError, match="did not shut down"): real.core.shutdown_active(timeout=3)
    assert real.core.runtime.active == vm["id"]                                       # still running; user can force power off
    real.core.stop_active(); assert real.core.index.vm(vm["id"])["state"] == "dormant"


def test_vnc_port_is_chosen_when_5900_is_taken(real):
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 5900)); s.listen(1)
    try:
        real.cfg.images_dir.mkdir(); img = bootdisk(real.cfg.images_dir / "d.img")
        vm = real.core.import_image(str(img), "P", mem_mb=64, cpus=1); info = real.core.open_vm(vm["id"])
        assert info["port"] > 5900 and real.core.console_info()["port"] == info["port"]
        real.core.stop_active()
    finally:
        s.close()


def test_start_failure_is_explained_in_plain_language(real):
    real.cfg.images_dir.mkdir(); img = bootdisk(real.cfg.images_dir / "d.img")
    vm = real.core.import_image(str(img), "Greedy", mem_mb=64, cpus=1)
    real.core.index.update_vm(vm["id"], mem=64 * 1024 * 1024)                         # 64 TB: no server has that
    with pytest.raises(VMOSError) as ei: real.core.open_vm(vm["id"])
    msg = str(ei.value)
    assert "enough free memory" in msg and "Greedy" in msg and "settings" in msg and "QEMU said" not in msg and "pc.ram" not in msg
    assert real.core.runtime.active is None and real.core.index.vm(vm["id"])["state"] == "dormant" and real.core.console_info() is None
    real.core.index.update_vm(vm["id"], mem=64); real.core.open_vm(vm["id"]); assert banner_up(real.core) is not None   # and it recovers
    real.core.stop_active()


def test_missing_qemu_is_explained(real):
    real.cfg.images_dir.mkdir(); img = bootdisk(real.cfg.images_dir / "d.img"); vm = real.core.import_image(str(img), "X", mem_mb=64, cpus=1)
    real.core.runtime.cfg.qemu_bin = "/nonexistent/qemu"
    with pytest.raises(VMOSError, match="apt install qemu-system-x86"): real.core.open_vm(vm["id"])


def test_machine_starts_offline_when_private_network_is_down(real):
    real.cfg.net_mode = "tap"; real.cfg.tap_if = "vmtap-does-not-exist"; real.core.runtime.cfg.net_mode = "tap"; real.core.runtime.cfg.tap_if = "vmtap-does-not-exist"
    real.cfg.images_dir.mkdir(); img = bootdisk(real.cfg.images_dir / "d.img"); vm = real.core.import_image(str(img), "Offline", mem_mb=64, cpus=1)
    info = real.core.open_vm(vm["id"])
    assert "without network" in info["network_note"] and banner_up(real.core) is not None
    args = real.core.runtime.proc.args
    assert "user,id=n0,restrict=on" in args and not any(a.startswith("tap,") for a in args) and any(a.startswith("virtio-net-pci") for a in args)   # NIC still present
    real.core.stop_active()


def test_orphaned_qemu_from_a_crashed_server_is_cleaned_up_on_next_start(real):
    real.cfg.images_dir.mkdir(); img = bootdisk(real.cfg.images_dir / "d.img")
    vm = real.core.import_image(str(img), "Orphan", mem_mb=64, cpus=1); real.core.open_vm(vm["id"])
    pid = real.core.runtime.proc.pid
    assert (real.cfg.run_dir / f"{vm['id']}.pid").exists() and Path(f"/proc/{pid}").exists()
    real.core.runtime.proc = None                                                     # simulate the control plane dying without stopping its machine
    fresh = VMOS(real.cfg); fresh.unlock(VOL)                                         # the next start
    time.sleep(0.5)
    assert not Path(f"/proc/{pid}/cmdline").exists() or b"qemu" not in Path(f"/proc/{pid}/cmdline").read_bytes()
    assert fresh.index.vm(vm["id"])["state"] == "dormant"
    fresh.lock()


def test_frozen_machine_resumes_after_network_state_changes(real):
    """Freeze while the host network is 'up', resume while it is 'down': the NIC device must still match or the frozen state would be lost."""
    real.cfg.images_dir.mkdir(); img = bootdisk(real.cfg.images_dir / "d.img"); vm = real.core.import_image(str(img), "Net", mem_mb=64, cpus=1)
    for rt in (real.cfg, real.core.runtime.cfg): rt.net_mode = "none"
    real.core.open_vm(vm["id"]); c1 = banner_up(real.core); real.core.suspend_active()
    real.cfg.net_mode = real.core.runtime.cfg.net_mode = "tap"; real.cfg.tap_if = real.core.runtime.cfg.tap_if = "vmtap-nope"        # tap now requested but absent
    info = real.core.open_vm(vm["id"])
    assert info["resumed"] is True and "resume_note" not in info and "without network" in info["network_note"]
    assert selftest._counter(real.core.runtime.vga_text()) > c1
    real.core.stop_active()


def test_unresumable_frozen_state_is_kept_aside_not_deleted(real):
    real.cfg.images_dir.mkdir(); img = bootdisk(real.cfg.images_dir / "d.img"); vm = real.core.import_image(str(img), "Bad", mem_mb=64, cpus=1)
    f = real.core._vmdir(vm["id"]) / "ram.state.enc"; f.write_bytes(b"VMOSRAM1" + os.urandom(2000)); real.core.index.set_state(vm["id"], "suspended")
    info = real.core.open_vm(vm["id"])
    assert info["resumed"] is False and "started fresh" in info["resume_note"] and banner_up(real.core) is not None
    assert not f.exists() and f.with_name("ram.state.failed").exists()                    # kept for inspection, never silently destroyed
    real.core.stop_active()


def test_cannot_open_a_machine_while_the_selftest_is_running(real):
    real.cfg.images_dir.mkdir(); img = bootdisk(real.cfg.images_dir / "d.img"); vm = real.core.import_image(str(img), "Mine", mem_mb=64, cpus=1)
    real.core.selftest_job = {"done": False, "steps": []}                              # a test in progress
    with pytest.raises(VMOSError, match="self-test is running"): real.core.open_vm(vm["id"])
    real.core.selftest_job["done"] = True; real.core.open_vm(vm["id"]); real.core.stop_active()
    job = selftest.start(real.core); assert wait_done(job, 60) and job["finished"] > job["started"]


def _udf_only_iso(path):
    """Shaped like Microsoft's newer discs: an ISO 9660 header + a UDF volume, and NO El Torito boot record (only UEFI firmware can start from it)."""
    import pycdlib
    iso = pycdlib.PyCdlib(); iso.new(interchange_level=3, udf="2.60", vol_ident="WINTEST")
    data = b"hello"
    iso.add_fp(__import__("io").BytesIO(data), len(data), "/A.TXT;1", udf_path="/a.txt")
    iso.write(str(path)); iso.close()


def test_uefi_only_disc_gets_uefi_firmware_that_keeps_its_settings(real):
    from vmos import fetcher
    from vmos.runtime import find_ovmf
    if not find_ovmf():
        pytest.skip("needs OVMF")
    iso = real.tmp / "win.iso"; _udf_only_iso(iso)
    os.truncate(iso, 3 << 20)
    assert fetcher.firmware_for(iso) == "uefi"
    vm = real.core.create_vm("uefi box", 1, 512, 1, str(iso), "compat")
    assert real.core.index.kv_get(f"uefi:{vm['id']}") == "1"
    tpl = Path(find_ovmf()[1]).read_bytes()
    real.core.open_vm(vm["id"])
    try:
        end = time.time() + 60
        st = real.core._store(vm["id"], "nvram")
        while time.time() < end and st.read(0, len(tpl)) == tpl:           # the firmware writes its boot variables on first start
            assert real.core.runtime.active == vm["id"], "QEMU stopped"
            time.sleep(0.5)
        assert st.read(0, len(tpl)) != tpl, "the firmware never saved its settings"
    finally:
        real.core.suspend_active() if real.core.runtime.active else None
    assert (real.core._vmdir(vm["id"]) / "nvram" / "disk.xts").exists()


def test_bios_disc_stays_on_bios(real):
    iso = real.tmp / "lin.iso"
    import pycdlib, io
    p = pycdlib.PyCdlib(); p.new(interchange_level=3, joliet=3, vol_ident="L")
    b = selftest.BOOT_SECTOR.ljust(2048, b"\0")
    p.add_fp(io.BytesIO(b), len(b), "/BOOT.IMG;1", joliet_path="/boot.img")
    p.add_eltorito("/BOOT.IMG;1", "/BOOT.CAT;1", media_name="noemul", boot_load_size=1, platform_id=0)
    p.write(str(iso)); p.close()
    vm = real.core.create_vm("bios box", 1, 256, 1, str(iso), "compat")
    assert real.core.index.kv_get(f"uefi:{vm['id']}") is None


ALICE_PW, BOB_PW = "Alice-Pass-2026!x", "Bobby-Pass-2026!x"


def _private_machines(real):
    """Two people, each with a private machine whose disk has the self-test boot sector written under THEIR key."""
    core = real.core
    out = {}
    for n, pw in (("alice", ALICE_PW), ("bob", BOB_PW)):
        u = core.create_user(n, pw, "user", ADM)
        vm = core.create_vm(f"{n} desk", 0.01, 64, 1, owner=u["id"])
        user, priv = core.accounts.authenticate(n, pw)
        core.unlock_vm(vm["id"], u["id"], priv)
        core._store(vm["id"]).write(0, selftest.BOOT_SECTOR)
        core._forget_key(vm["id"])
        out[n] = (u, vm)
    return out


def test_private_machines_really_boot_freeze_and_resume_under_their_owners_keys(real):
    from vmos.portal import Portal
    core = real.core; portal = Portal(core)
    m = _private_machines(real)
    va, vb = m["alice"][1]["id"], m["bob"][1]["id"]
    assert b"VMOS SELF" not in (core._vmdir(va) / "disk0" / "disk.xts").read_bytes()                # encrypted on disk
    a, b = portal.login("alice", ALICE_PW), portal.login("bob", BOB_PW)
    assert portal.enter(a, va)["awake"] == va
    c1 = banner_up(core); assert c1 is not None                                                      # a real guest booted from her sealed disk
    assert portal.enter(b, vb)["waiting"]["position"] == 1 and core.runtime.active == va            # Bob waits; her guest is undisturbed
    portal.lock(a)                                                                                   # her RAM is frozen, encrypted under her machine's key
    assert core.runtime.active == vb and core.vmkeys.keys() == {vb}
    assert (core._vmdir(va) / "ram.state.enc").exists() and b"VMOS SELF" not in (core._vmdir(va) / "ram.state.enc").read_bytes()
    assert banner_up(core) is not None                                                               # Bob's real guest is running now
    portal.logout(b.token)
    assert core.runtime.active is None and core.vmkeys == {}
    portal.unlock(a.token, ALICE_PW)
    assert portal.enter(a, va)["awake"] == va                                                        # her machine resumes where it stopped
    assert selftest._counter(core.runtime.vga_text()) > c1
    assert not (core._vmdir(va) / "ram.state.failed").exists()
    portal.logout(a.token); portal.stop()


def test_a_wrong_key_cannot_resume_someone_elses_frozen_machine(real):
    from vmos.portal import Portal
    core = real.core; portal = Portal(core)
    m = _private_machines(real)
    va = m["alice"][1]["id"]
    a = portal.login("alice", ALICE_PW)
    portal.enter(a, va); assert banner_up(core) is not None
    portal.logout(a.token)
    ram = core._vmdir(va) / "ram.state.enc"; assert ram.exists()
    with pytest.raises(Exception):                                                                   # the vault's master key does not open it
        core.runtime.start(core.index.vm(va), core.nbd.path, ram, core.vault.subkey(f"ram:{va}"))
    portal.stop()


def test_portal_screen_relay_reaches_real_qemu_vnc_for_the_owner_only(real):
    from starlette.websockets import WebSocketDisconnect
    m = _private_machines(real)
    app = create_app(real.cfg, real.core)
    op, alice, bob = TestClient(app), TestClient(app), TestClient(app)
    post(op, "/api/unlock", volume_password=VOL)
    post(alice, "/api/portal/login", name="alice", password=ALICE_PW); post(bob, "/api/portal/login", name="bob", password=BOB_PW)
    va = m["alice"][1]["id"]
    assert post(alice, "/api/portal/enter", vm=va).json()["awake"] == va
    with alice.websocket_connect("/api/portal/console/ws", subprotocols=["binary"]) as ws:
        assert ws.receive_bytes().startswith(b"RFB 003.00")
    for c, url in ((bob, "/api/portal/console/ws"), (op, "/api/console/ws")):
        with pytest.raises(WebSocketDisconnect):
            with c.websocket_connect(url, subprotocols=["binary"]) as ws: ws.receive_bytes()
    assert op.get("/api/console").json() == {"vm": None} and op.get("/api/vms/" + va + "/thumb").status_code == 204
    post(op, "/api/lock"); assert real.core.vmkeys == {}
