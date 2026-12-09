import hashlib, json, os, shutil, socket, subprocess, sys, threading, time
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agent"))
import vmos_agent as ga
from conftest import VOL, ADM
from vmos import prefetch
from vmos.api import create_app
from vmos.core import VMOS
from vmos.crypto import StreamEnc

H = {"X-VMOS": "1"}
FSID = "11111111222233334444555555555555"
sha = lambda b: hashlib.sha256(b).hexdigest()
post = lambda c, u, **j: c.post(u, json=j, headers=H)


def wait(cond, t=6):
    end = time.time() + t
    while time.time() < end:
        if cond(): return True
        time.sleep(0.03)
    return False


class GuestRuntime:
    """Fake hypervisor whose 'guest' runs the REAL agent in a thread, connected over a socketpair (stands in for virtio-serial)."""
    def __init__(self, cfg, tmp, install_agent=True):
        self.cfg, self.tmp, self.vm, self.sock, self.guest, self.install = cfg, tmp, None, None, None, install_agent
    @property
    def active(self): return self.vm
    def start(self, vm, sock, ram_state=None, key=None, vnc_display=0):
        d = self.cfg.ram_dir / vm["id"]; (d / "outbox").mkdir(parents=True, exist_ok=True); self.vm = vm["id"]
        self.sock, self.guest = socket.socketpair()
        if self.install:
            agent = ga.Agent(ga.Chan(sock=self.guest), str(self.tmp / "agent.json"), str(self.tmp / f"inbox-{vm['id']}"),
                             str(self.tmp / f"outbox-{vm['id']}"), roots_fn=lambda: {})
            def run():
                try: agent.run()
                except (OSError, EOFError, ga.ProtocolError): pass
            threading.Thread(target=run, daemon=True).start()
        return {"vnc": "127.0.0.1:5900", "vnc_password": "x", "resumed": False}
    def connect_agent(self): return self.sock
    def freeze(self, out, key): out.write_bytes(b"VMOSRAM1" + StreamEnc(key).seal(b"ram")); self.stop()
    def stop(self):
        shutil.rmtree(self.cfg.ram_dir / self.vm, ignore_errors=True)
        for s in (self.sock, self.guest):
            try: s.close()
            except Exception: pass
        self.vm = None


@pytest.fixture
def env(cfg, tmp_path):
    if not prefetch.available() or not shutil.which("mkfs.ext4"): pytest.skip("needs pytsk3 + mkfs.ext4")
    rt = GuestRuntime(cfg, tmp_path); core = VMOS(cfg, runtime=rt); cl = TestClient(create_app(cfg, core))
    post(cl, "/api/init", volume_password=VOL, admin_password=ADM)
    root = tmp_path / "root"; (root / "docs").mkdir(parents=True); (root / "docs" / "Q3.txt").write_text("Q3 net revenue increased by 14%")
    img = tmp_path / "g.img"; subprocess.run(["truncate", "-s", "16M", img], check=True)
    subprocess.run(["mkfs.ext4", "-q", "-U", "11111111-2222-3333-4444-555555555555", "-d", str(root), str(img)], check=True)
    cfg.images_dir.mkdir(exist_ok=True); shutil.copy(img, cfg.images_dir / "g.img")
    vm = post(cl, "/api/vms/import", image="g.img", name="Finance").json()
    guest = tmp_path / "guestfs"; (guest / "docs").mkdir(parents=True)
    gf = guest / "docs" / "Q3.txt"; gf.write_text("Q3 net revenue increased by 14%"); os.chmod(gf, 0o600)
    (tmp_path / "agent.json").write_text(json.dumps({"roots": {FSID: str(guest)}}))
    class E: pass
    e = E(); e.cl, e.core, e.rt, e.vm, e.gf, e.tmp = cl, core, rt, vm, gf, tmp_path
    def edit(text):
        pv = e.cl.get("/api/preview", params={"vm": e.vm["id"], "path": "/docs/Q3.txt"}).json()
        post(e.cl, f"/api/buffers/{pv['buffer']}/stage", text=text)
        return post(e.cl, f"/api/buffers/{pv['buffer']}/commit", admin_password=ADM).json()
    e.edit = edit
    e.status = lambda: [x for x in e.cl.get("/api/pending").json()["items"] if x["path"] == "/docs/Q3.txt"][0]
    return e


def test_offline_edit_is_written_into_guest_when_vm_boots(env):
    r = env.edit("Q3 net revenue increased by 99%")
    assert r["version"] == 2 and r["delivery"].startswith("queued")
    assert env.status()["status"] == "pending" and "14%" in env.gf.read_text()          # nothing touched yet: VM is off
    post(env.cl, f"/api/vms/{env.vm['id']}/open")
    assert wait(lambda: env.status()["status"] == "applied")
    assert env.gf.read_text() == "Q3 net revenue increased by 99%" and (env.gf.stat().st_mode & 0o777) == 0o600
    a = env.cl.get("/api/agent").json(); assert a["connected"] and a["os"] == "linux"
    audit = post(env.cl, "/api/audit", admin_password=ADM).json()["events"]
    assert any(e["event"] == "agent.apply" and e["status"] == "applied" for e in audit)

    r = env.edit("Q3 net revenue increased by 120%")                                  # edit while the guest is running
    assert r["delivery"] == "sent to the running guest" and r["version"] == 3
    assert wait(lambda: env.gf.read_text().endswith("120%") and env.status()["version"] == 3 and env.status()["status"] == "applied")
    assert not list((env.gf.parent).glob("*conflict*"))                              # chained edits are not false conflicts


def test_two_offline_edits_before_boot_keep_original_as_baseline(env):
    env.edit("first edit"); env.edit("second edit")                                   # guest never saw the first
    post(env.cl, f"/api/vms/{env.vm['id']}/open")
    assert wait(lambda: env.status()["status"] == "applied") and env.gf.read_text() == "second edit"
    assert not list(env.gf.parent.glob("*conflict*"))


def test_conflict_when_guest_changed_the_file_meanwhile(env):
    env.edit("host side edit"); env.gf.write_text("the user kept working inside the VM")
    post(env.cl, f"/api/vms/{env.vm['id']}/open")
    assert wait(lambda: env.status()["status"] == "conflict")
    assert env.gf.read_text() == "the user kept working inside the VM"                  # guest data is never clobbered
    assert (env.gf.parent / "Q3.txt.vmos-conflict-v2").read_text() == "host side edit"
    assert "vmos-conflict" in env.status()["detail"]


def test_unmapped_then_fixed_config_then_sync(env):
    (env.tmp / "agent.json").write_text("{}")                                          # agent cannot tell where the filesystem is mounted
    env.edit("needs mapping"); post(env.cl, f"/api/vms/{env.vm['id']}/open")
    assert wait(lambda: env.status()["status"] == "unmapped") and "roots" in env.status()["detail"]
    assert "14%" in env.gf.read_text()                                                 # refused, not guessed
    (env.tmp / "agent.json").write_text(json.dumps({"roots": {FSID: str(env.gf.parent.parent)}}))
    assert post(env.cl, "/api/agent/sync").json()["sent"] == 1
    assert wait(lambda: env.status()["status"] == "applied") and env.gf.read_text() == "needs mapping"


def test_no_agent_installed_edit_stays_queued_and_visible(env):
    env.rt.install = False
    env.edit("waiting"); post(env.cl, f"/api/vms/{env.vm['id']}/open")
    time.sleep(0.5); assert env.status()["status"] == "pending" and not env.cl.get("/api/agent").json()["connected"]
    assert post(env.cl, "/api/agent/sync").status_code == 400
    assert "waiting" in env.cl.get("/api/search", params={"q": "waiting"}).json()["hits"][0]["snippet"].replace("[", "").replace("]", "")  # search sees queued edit
    inbox = env.core.cfg.ram_dir / env.vm["id"] / "inbox"
    assert (inbox / "vmos-agent" / "vmos_agent.py").exists() and (inbox / "vmos-agent" / "install-linux.sh").exists()   # bootstrap path


def test_guest_outbox_to_other_vm_inbox_via_agent(env):
    b = post(env.cl, "/api/vms", name="Scratch", size_gb=0.01).json()
    post(env.cl, f"/api/vms/{env.vm['id']}/open"); assert wait(lambda: env.cl.get("/api/agent").json()["connected"])
    out = env.tmp / f"outbox-{env.vm['id']}"; (out / "x").parent.mkdir(exist_ok=True)
    f = out / "handover.txt"; f.write_text("for scratch"); os.utime(f, (time.time() - 5,) * 2)
    assert wait(lambda: env.cl.get("/api/outbox").json()["files"], 8)
    assert env.cl.get("/api/outbox").json()["files"][0]["name"] == "handover.txt"
    t = dict(src_vm=env.vm["id"], dst_vm=b["id"], name="handover.txt")
    assert post(env.cl, "/api/transfer", admin_password="Wrong-Admin-1!zz", **t).status_code == 401
    assert post(env.cl, "/api/transfer", admin_password=ADM, **t).status_code == 200
    post(env.cl, f"/api/vms/{b['id']}/open")                                          # B boots: agent delivers into its inbox
    dest = env.tmp / f"inbox-{b['id']}" / "vmos-transfers" / env.vm["id"] / "handover.txt"
    assert wait(dest.exists) and dest.read_text() == "for scratch"
    assert wait(lambda: (out / ".sent" / "handover.txt").exists())


def test_old_vault_without_agent_columns_is_migrated(tmp_path):
    import sqlite3
    from vmos.index import Index
    k = b"k" * 32; db = sqlite3.connect(tmp_path / "old.db")        # a file, because Connection.serialize() only exists on Python 3.11+
    db.executescript("CREATE TABLE files(vm_id TEXT, path TEXT, size INT, mtime REAL, loc TEXT, version INT DEFAULT 1, PRIMARY KEY(vm_id,path));"
                     "CREATE TABLE overlay(vm_id TEXT, path TEXT, version INT, blob TEXT, size INT, created REAL);"
                     "INSERT INTO overlay VALUES('v','/a',1,'b',1,1.0);")
    from vmos.crypto import wrap
    db.commit(); db.close()
    (tmp_path / "i.enc").write_bytes(wrap(k, (tmp_path / "old.db").read_bytes(), b"index"))
    ix = Index(tmp_path / "i.enc", k)
    assert ix.overlay_latest("v")[0]["status"] == "applied" and ix.q("PRAGMA table_info(files)")[-1]["name"] == "rel"
