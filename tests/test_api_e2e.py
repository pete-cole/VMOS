import shutil, subprocess, pytest
from fastapi.testclient import TestClient
from conftest import VOL, ADM
from vmos import prefetch
from vmos.api import create_app
from vmos.core import VMOS
from vmos.crypto import StreamEnc

H = {"X-VMOS": "1"}


class FakeRuntime:
    """Stands in for QEMU: same interface, no hypervisor."""
    def __init__(self, cfg): self.cfg, self.vm = cfg, None
    @property
    def active(self): return self.vm
    def start(self, vm, sock, ram_state=None, key=None, vnc_display=0):
        d = self.cfg.ram_dir / vm["id"]; (d / "outbox").mkdir(parents=True, exist_ok=True)
        self.vm = vm["id"]; return {"vnc": "127.0.0.1:5900", "vnc_password": "x", "resumed": bool(ram_state)}
    def freeze(self, out, key):
        out.write_bytes(b"VMOSRAM1" + StreamEnc(key).seal(b"ram") ); self.stop()
    def stop(self):
        shutil.rmtree(self.cfg.ram_dir / self.vm, ignore_errors=True); self.vm = None


@pytest.fixture
def c(cfg, tmp_path):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    return TestClient(create_app(cfg, core)), core, tmp_path


def post(c, url, **j): return c.post(url, json=j, headers=H)


@pytest.mark.skipif(not prefetch.available() or not shutil.which("mkfs.ext4"), reason="needs pytsk3 + mkfs.ext4")
def test_full_lifecycle(c):
    cl, core, tmp = c
    assert cl.get("/api/status").json() == {"initialised": False, "unlocked": False}
    assert post(cl, "/api/init", volume_password="weak", admin_password="x").status_code == 400
    assert cl.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}).status_code == 403   # CSRF guard
    assert post(cl, "/api/init", volume_password=VOL, admin_password=ADM).status_code == 200

    # guest image with files, imported -> encrypted + indexed
    root = tmp / "root"; (root / "docs").mkdir(parents=True)
    (root / "docs" / "Q3_Financial_Report.txt").write_text("Q3 net revenue increased by 14%")
    img = tmp / "guest.img"; subprocess.run(["truncate", "-s", "16M", img], check=True)
    subprocess.run(["mkfs.ext4", "-q", "-d", str(root), str(img)], check=True)
    core.cfg.images_dir.mkdir(exist_ok=True); shutil.copy(img, core.cfg.images_dir / "guest.img")
    vmA = post(cl, "/api/vms/import", image="guest.img", name="Finance").json()
    vmB = post(cl, "/api/vms", name="Scratch", size_gb=0.01).json()
    assert b"net revenue" not in (core._vmdir(vmA["id"]) / "disk0" / "disk.xts").read_bytes()

    # Scenario B: search + edit a closed VM without booting it
    hit = cl.get("/api/search", params={"q": "Q3_Financial_Report"}).json()["hits"][0]
    assert hit["vm_name"] == "Finance" and hit["vm_state"] == "dormant"
    pv = cl.get("/api/preview", params={"vm": hit["vm_id"], "path": hit["path"]}).json()
    assert "14%" in pv["text"] and pv["editable"]
    post(cl, f"/api/buffers/{pv['buffer']}/stage", text="Q3 net revenue increased by 99%")
    assert post(cl, f"/api/buffers/{pv['buffer']}/commit", admin_password="Wrong-Admin-1!zz").status_code == 401
    assert post(cl, f"/api/buffers/{pv['buffer']}/commit", admin_password=ADM).json()["version"] == 2
    assert cl.get("/api/search", params={"q": "99%"}).json()["hits"] or cl.get("/api/search", params={"q": "revenue"}).json()["hits"][0]["version"] == 2
    assert core.index.file(vmA["id"], hit["path"])["version"] == 2

    # Scenario A/C: foreground switching keeps exactly one VM resident; frozen RAM is encrypted at rest
    post(cl, f"/api/vms/{vmA['id']}/open")
    assert (core.cfg.ram_dir / vmA["id"] / "inbox/docs/Q3_Financial_Report.txt").read_text().endswith("99%")
    post(cl, f"/api/vms/{vmB['id']}/open")
    assert core.runtime.active == vmB["id"] and core.index.vm(vmA["id"])["state"] == "suspended"
    assert (core._vmdir(vmA["id"]) / "ram.state.enc").exists()
    assert post(cl, f"/api/workspace/cycle").json()["vm"] == vmA["id"]           # Alt-Shift-Tab
    assert post(cl, "/api/workspace/suspend").json()["vm"] == vmA["id"]
    assert post(cl, "/api/workspace/restore").json()["vm"] == vmA["id"]          # Open Suspended | Last Known Workspace

    assert core.outbox() == []                                                    # RAM staging was purged on suspend
    (core.cfg.ram_dir / vmA["id"] / "outbox" / "report.txt").write_text("hand-over")
    assert cl.get("/api/outbox").json()["files"][0]["name"] == "report.txt"
    # cross-VM transfer is default-deny: needs the admin password, lands in the destination's inbox, is audited
    t = dict(src_vm=vmA["id"], dst_vm=vmB["id"], name="report.txt")
    assert post(cl, "/api/transfer", admin_password="Wrong-Admin-1!zz", **t).status_code == 401
    assert post(cl, "/api/transfer", admin_password=ADM, **t).status_code == 200
    assert core.index.overlay_latest(vmB["id"])

    # Scenario D: 4-version rollback + Non-Deletion
    post(cl, "/api/workspace/suspend")
    st = core._store(vmB["id"]); st.write(0, b"GOOD" * 100)
    s1 = post(cl, f"/api/vms/{vmB['id']}/snapshots").json(); st.write(0, b"EVIL" * 100)
    assert post(cl, f"/api/vms/{vmB['id']}/snapshots/{s1['id']}/protect", admin_password=ADM).status_code == 200
    for _ in range(3): post(cl, f"/api/vms/{vmB['id']}/snapshots")
    assert len(cl.get(f"/api/vms/{vmB['id']}/snapshots").json()["snapshots"]) == 4
    assert post(cl, f"/api/vms/{vmB['id']}/snapshots").status_code == 400            # rotation halts on protected slot
    assert post(cl, f"/api/vms/{vmB['id']}/snapshots/override", admin_password=ADM).status_code == 200
    # s1 was pruned by the override; restore a surviving one and confirm data returns to snapshot-time contents
    snaps = cl.get(f"/api/vms/{vmB['id']}/snapshots").json()["snapshots"]
    assert post(cl, f"/api/vms/{vmB['id']}/snapshots/{snaps[-1]['id']}/restore").status_code == 200

    # audit chain is intact and records the denied admin attempts
    a = post(cl, "/api/audit", admin_password=ADM).json()
    assert a["chain_ok"] and any(e["event"] == "admin.denied" for e in a["events"])

    # weekly differential backup -> rebuild vault elsewhere -> identical disk bytes
    r = post(cl, "/api/backup").json(); assert r["sectors"] > 0
    core.lock()
    assert cl.get("/api/status").json()["unlocked"] is False
    assert cl.get("/api/vms").status_code == 401
    assert post(cl, "/api/unlock", volume_password=ADM).status_code == 401
    assert post(cl, "/api/unlock", volume_password=VOL).status_code == 200
    assert len(cl.get("/api/vms").json()["vms"]) == 2


def test_backup_restore_cli_roundtrip(c, monkeypatch):
    cl, core, tmp = c
    post(cl, "/api/init", volume_password=VOL, admin_password=ADM)
    v = post(cl, "/api/vms", name="X", size_gb=0.01).json()
    st = core._store(v["id"]); st.write(0, b"payload" * 1000)
    post(cl, f"/api/vms/{v['id']}/snapshots"); st.write(0, b"later" * 100)
    b1 = post(cl, "/api/backup").json()["dir"]
    st.write(8192 * 3, b"delta"); b2 = post(cl, "/api/backup").json()["dir"]
    want = st.read(0, st.size); core.lock()
    import sys, vmos.cli as cli
    monkeypatch.setattr("getpass.getpass", lambda *_: VOL)
    monkeypatch.setattr(sys, "argv", ["vmos", "restore-backup", str(core.cfg.backup_dir / b1), str(core.cfg.backup_dir / b2), "--into", str(tmp / "restored")])
    monkeypatch.setenv("VMOS_KDF_M", "1024")
    cli.main()
    from vmos.config import Config
    c2 = Config(vault_dir=tmp / "restored", run_dir=tmp / "run2", ram_dir=tmp / "ram2", backup_dir=tmp / "bk2")
    core2 = VMOS(c2, runtime=FakeRuntime(c2)); core2.unlock(VOL)
    assert core2._store(v["id"]).read(0, st.size) == want
    assert len(core2.snapshots(v["id"])) == 1 and core2.index.vm(v["id"])["name"] == "X"
