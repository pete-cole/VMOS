"""The same thing end to end over HTTP: an operator sets people up, each person signs in and gets only their own machine."""
import shutil
import socketserver
import threading
import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from conftest import ADM, VOL
from vmos.api import create_app
from vmos.core import VMOS
from vmos.crypto import StreamEnc

H = {"X-VMOS": "1"}
ALICE, BOB = "Alice-Pass-2026!x", "Bobby-Pass-2026!x"


class Echo(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while (d := self.request.recv(4096)):
            self.request.sendall(d)


class FakeRuntime:
    def __init__(self, cfg, port): self.cfg, self.vm, self.port = cfg, None, port
    @property
    def active(self): return self.vm
    def start(self, vm, sock, ram_state=None, key=None, vnc_display=0):
        (self.cfg.ram_dir / vm["id"] / "outbox").mkdir(parents=True, exist_ok=True)
        self.vm = vm["id"]
        return {"vnc": f"127.0.0.1:{self.port}", "vnc_password": "vncpw", "resumed": bool(ram_state)}
    def freeze(self, out, key):
        out.write_bytes(b"VMOSRAM1" + StreamEnc(key).seal(b"ram")); self.stop()
    def stop(self):
        shutil.rmtree(self.cfg.ram_dir / self.vm, ignore_errors=True); self.vm = None


@pytest.fixture
def site(cfg):
    srv = Echo(("127.0.0.1", 0), EchoHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    core = VMOS(cfg, runtime=FakeRuntime(cfg, srv.server_address[1]))
    app = create_app(cfg, core)
    op = TestClient(app)
    assert op.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    yield app, op, core
    app.state.portal.stop()
    if core.vault.unlocked:
        core.lock()
    srv.shutdown()


def post(c, url, **j): return c.post(url, json=j, headers=H)


def setup_two(app, op):
    a = post(op, "/api/users", name="alice", password=ALICE, role="user", admin_password=ADM).json()
    b = post(op, "/api/users", name="bob", password=BOB, role="user", admin_password=ADM).json()
    va = post(op, "/api/vms", name="Alice Mint", size_gb=0.01, mem_mb=256, cpus=1, owner=a["id"], recovery=True).json()
    vb = post(op, "/api/vms", name="Bob Win", size_gb=0.01, mem_mb=256, cpus=1, owner=b["id"]).json()
    return a, b, va, vb


def test_operator_sets_people_up_and_cannot_open_their_machines(site):
    app, op, core = site
    a, b, va, vb = setup_two(app, op)
    assert va["recovery_code"] and "recovery_code" not in vb                                   # the code is shown once, at creation
    assert post(op, "/api/users", name="eve", password="weak", role="user", admin_password=ADM).status_code == 400
    assert post(op, "/api/users", name="eve", password=ALICE, role="user", admin_password="Wrong-Admin-1!zz").status_code == 401
    vms = {v["name"]: v for v in op.get("/api/vms").json()["vms"]}
    assert vms["Alice Mint"]["private"] and vms["Alice Mint"]["owners"] == ["alice"] and vms["Alice Mint"]["recovery"] and not vms["Alice Mint"]["has_thumb"]
    r = post(op, f"/api/vms/{va['id']}/open")
    assert r.status_code == 400 and "belongs to a person" in r.json()["error"]
    assert op.get("/api/console").json() == {"vm": None}
    assert "wrapped_priv" not in op.get("/api/users").text and ALICE not in op.get("/api/users").text


def test_each_person_signs_in_and_reaches_only_their_machine(site):
    app, op, core = site
    a, b, va, vb = setup_two(app, op)
    alice, bob, anon = TestClient(app), TestClient(app), TestClient(app)
    assert anon.get("/api/portal/me").status_code == 401
    assert post(anon, "/api/portal/login", name="alice", password="Nope-Nope-2026!x").status_code == 401
    me = post(alice, "/api/portal/login", name="alice", password=ALICE).json()
    assert [m["name"] for m in me["machines"]] == ["Alice Mint"] and me["awake"] is None
    assert post(alice, "/api/portal/enter", vm=vb["id"]).status_code == 400                    # Bob's machine is not hers
    st = post(alice, "/api/portal/enter", vm=va["id"]).json()
    assert st["awake"] == va["id"] and core.runtime.active == va["id"]
    assert alice.get("/api/portal/console").json() == {"vm": va["id"], "password": "vncpw"}
    assert op.get("/api/console").json() == {"vm": None}                                        # the operator's screen stays dark
    post(bob, "/api/portal/login", name="bob", password=BOB)
    assert bob.get("/api/portal/console").json() == {"vm": None}
    wait = post(bob, "/api/portal/enter", vm=vb["id"]).json()
    assert wait["awake"] is None and wait["waiting"]["position"] == 1 and wait["pool"]["busy"]
    assert "alice" not in str(wait).lower()                                                     # Bob is not told who has the slot
    assert [s["user"] for s in op.get("/api/users").json()["sessions"]] == ["alice", "bob"]
    post(alice, "/api/portal/lock")
    assert bob.get("/api/portal/me").json()["awake"] == vb["id"] and core.runtime.active == vb["id"]
    assert alice.get("/api/portal/me").json() == {"locked": True, "user": {"name": "alice"}}   # locked: who, and nothing more
    assert alice.get("/api/portal/console").status_code == 423
    assert post(alice, "/api/portal/unlock", password="Nope-Nope-2026!x").status_code == 401
    assert post(alice, "/api/portal/unlock", password=ALICE).status_code == 200
    post(bob, "/api/portal/logout")
    assert bob.get("/api/portal/me").status_code == 401 and core.vmkeys == {}


def test_the_screen_is_only_for_its_owner_and_closes_when_they_lock(site):
    app, op, core = site
    a, b, va, vb = setup_two(app, op)
    alice, bob = TestClient(app), TestClient(app)
    post(alice, "/api/portal/login", name="alice", password=ALICE)
    post(bob, "/api/portal/login", name="bob", password=BOB)
    post(alice, "/api/portal/enter", vm=va["id"])
    for who in (op, bob):                                                                       # neither the operator nor another user can watch it
        with pytest.raises(WebSocketDisconnect) as e:
            with who.websocket_connect("/api/console/ws" if who is op else "/api/portal/console/ws"):
                pass
        assert e.value.code in (4401, 4404)
    with alice.websocket_connect("/api/portal/console/ws") as ws:
        ws.send_bytes(b"RFB 003.008\n")
        assert ws.receive_bytes() == b"RFB 003.008\n"
        post(alice, "/api/portal/lock")
        with pytest.raises(WebSocketDisconnect):
            for _ in range(40):                                                                 # the proxy drops the link within a couple of seconds
                ws.send_bytes(b"x")
                ws.receive_bytes()
                time.sleep(0.2)


def test_disabling_a_person_signs_them_out_at_once(site):
    app, op, core = site
    a, b, va, vb = setup_two(app, op)
    alice = TestClient(app)
    post(alice, "/api/portal/login", name="alice", password=ALICE)
    post(alice, "/api/portal/enter", vm=va["id"])
    assert op.patch(f"/api/users/{a['id']}", json={"disabled": True, "admin_password": ADM}, headers=H).status_code == 200
    assert core.runtime.active is None and core.vmkeys == {}
    assert alice.get("/api/portal/me").status_code == 401
    assert post(alice, "/api/portal/login", name="alice", password=ALICE).status_code == 401


def test_a_sealed_system_lets_nobody_in_and_forgets_everything(site):
    app, op, core = site
    a, b, va, vb = setup_two(app, op)
    alice = TestClient(app)
    post(alice, "/api/portal/login", name="alice", password=ALICE)
    post(alice, "/api/portal/enter", vm=va["id"])
    assert post(op, "/api/lock").status_code == 200
    assert core.vmkeys == {} and app.state.portal.sessions == {}
    assert alice.get("/api/portal/me").status_code == 401
    assert post(TestClient(app), "/api/portal/login", name="alice", password=ALICE).status_code == 401
    assert TestClient(app).get("/api/portal/info").json()["open"] is False
    assert post(op, "/api/unlock", volume_password=VOL).status_code == 200                       # the operator unseals it; people sign in again
    assert post(alice, "/api/portal/login", name="alice", password=ALICE).status_code == 200


def test_own_password_change_keeps_the_machine_openable(site):
    app, op, core = site
    a, b, va, vb = setup_two(app, op)
    alice = TestClient(app)
    post(alice, "/api/portal/login", name="alice", password=ALICE)
    assert post(alice, "/api/portal/password", old_password="Wrong-Pass-2026!x", new_password="Newer-Pass-2026!x").status_code == 401
    assert post(alice, "/api/portal/password", old_password=ALICE, new_password="Newer-Pass-2026!x").status_code == 200
    post(alice, "/api/portal/logout")
    assert post(TestClient(app), "/api/portal/login", name="alice", password=ALICE).status_code == 401
    again = TestClient(app)
    post(again, "/api/portal/login", name="alice", password="Newer-Pass-2026!x")
    assert post(again, "/api/portal/enter", vm=va["id"]).json()["awake"] == va["id"]
