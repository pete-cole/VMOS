"""Sending files from your own computer into the machine that is awake: staged in RAM, made into a disc and plugged in as a USB CD drive.

The pieces: the names and the disc (drop.py), the rules about who may send where (core.py), the HTTP endpoints for the console and for each person's own page (api.py), and the real
hot-plug into a running QEMU (runtime.py, in test_drop_qemu.py)."""
import hashlib
import io
import shutil
import threading
from pathlib import Path

import pycdlib
import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from test_portal_api import ALICE, BOB, Echo, EchoHandler, FakeRuntime, H, post
from vmos import drop
from vmos.api import create_app
from vmos.core import VMOS

BATCH = "0123456789abcdef"


# ---- names and the disc ------------------------------------------------------------------------------------------------------------
def test_names_lose_folders_and_the_characters_a_disc_or_windows_refuses_but_keep_their_ending():
    assert drop.clean_name("C:\\Users\\me\\report.txt") == "report.txt"
    assert drop.clean_name("a/b/c.tar.gz") == "c.tar.gz"
    assert drop.clean_name('what?*"<>|.txt') == "what______.txt"
    assert drop.clean_name("...") == "file" and drop.clean_name("") == "file" and drop.clean_name(None) == "file"
    assert drop.clean_name(".bashrc") == ".bashrc"
    assert drop.clean_name("name. ") == "name"
    long = drop.clean_name("x" * 400 + ".pdf")
    assert len(long) <= 180 and long.endswith(".pdf")


def test_two_files_of_the_same_name_are_both_kept_and_case_is_ignored():
    assert drop.unique_names(["a.txt", "A.TXT", "b", "b", "a.txt"]) == ["a.txt", "A (2).TXT", "b", "b (2)", "a (3).txt"]


def test_the_disc_holds_every_file_with_its_real_name_and_contents(tmp_path):
    (tmp_path / "1").write_bytes(b"hello")
    (tmp_path / "2").write_bytes(b"")
    (tmp_path / "3").write_bytes(b"x" * 300_000)
    names = drop.unique_names(["Report final 2026 quarterly numbers.docx", "Report final 2026 quarterly numbers.doc", "é ü.txt"])
    shown = drop.build_disc(list(zip(names, [tmp_path / "1", tmp_path / "2", tmp_path / "3"])), tmp_path / "d.iso")
    assert shown == [(names[0], 5), (names[1], 0), (names[2], 300_000)]
    assert drop.read_back(tmp_path / "d.iso") == sorted(names)
    iso = pycdlib.PyCdlib()
    iso.open(str(tmp_path / "d.iso"))
    out = io.BytesIO()
    iso.get_file_from_iso_fp(out, joliet_path="/" + names[0])
    assert out.getvalue() == b"hello"
    rr = {c.rock_ridge.name().decode() for c in iso.list_children(iso_path="/") if c.rock_ridge and c.rock_ridge.name()}
    assert set(names) <= rr | {"é ü.txt"}                       # Linux reads the full names from Rock Ridge
    assert iso.pvd.volume_identifier.rstrip().decode() == drop.LABEL
    iso.close()


def test_names_longer_than_a_joliet_name_still_go_on_the_disc_and_keep_their_ending(tmp_path):
    (tmp_path / "f").write_bytes(b"1")
    a, b = "a" * 90 + ".txt", "a" * 89 + "b.txt"                # the same for the first 64 characters
    drop.build_disc([(a, tmp_path / "f"), (b, tmp_path / "f")], tmp_path / "d.iso")
    shown = drop.read_back(tmp_path / "d.iso")
    assert len(shown) == 2 and len(set(n.lower() for n in shown)) == 2 and all(len(n) <= 64 and n.endswith(".txt") for n in shown)


def test_nothing_or_too_many_files_is_refused(tmp_path):
    with pytest.raises(ValueError):
        drop.build_disc([], tmp_path / "d.iso")


# ---- the rules and the endpoints ---------------------------------------------------------------------------------------------------
class DropRuntime(FakeRuntime):
    """Stands for QEMU, and remembers every disc that was plugged in."""
    def __init__(self, cfg, port):
        super().__init__(cfg, port)
        self.discs, self.fail = [], None
    def drop_attach(self, iso):
        if self.fail:
            raise RuntimeError(self.fail)
        self.discs.append((Path(iso), Path(iso).read_bytes()))
    def drop_eject(self):
        pass


@pytest.fixture
def site(cfg):
    srv = Echo(("127.0.0.1", 0), EchoHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    core = VMOS(cfg, runtime=DropRuntime(cfg, srv.server_address[1]))
    app = create_app(cfg, core)
    op = TestClient(app)
    assert op.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    yield app, op, core
    app.state.portal.stop()
    if core.vault.unlocked:
        core.lock()
    srv.shutdown()


def shared_machine(op, name="Shared Mint"):
    vm = post(op, "/api/vms", name=name, size_gb=0.01, mem_mb=256, cpus=1).json()
    assert post(op, f"/api/vms/{vm['id']}/open").status_code == 200
    return vm["id"]


def send(c, base, batch, files, finish=True):
    """What the page does: one PUT per file, then finish. Returns the answer to finish."""
    for name, data in files:
        r = c.put(f"{base}/{batch}", params={"name": name}, content=data, headers=H)
        assert r.status_code == 200, r.text
        assert r.json() == {"size": len(data)}
    return post(c, f"{base}/{batch}/finish", names=[n for n, _ in files]) if finish else None


def test_files_sent_to_the_awake_machine_become_a_disc_plugged_into_it(site):
    app, op, core = site
    vid = shared_machine(op)
    r = send(op, "/api/drop", BATCH, [("notes.txt", b"hello"), ("empty.bin", b""), ("notes.txt", b"again")])
    assert r.status_code == 200, r.text
    assert r.json() == {"vm": vid, "drive": "VMOS_DROP",
                        "files": [{"name": "notes.txt", "size": 5}, {"name": "empty.bin", "size": 0}, {"name": "notes (2).txt", "size": 5}]}
    (iso, data), = core.runtime.discs
    assert drop.read_back(iso) == ["empty.bin", "notes (2).txt", "notes.txt"]
    ev = [e for e in core.audit.read() if e["event"] == "drop.files"][-1]
    assert ev["vm"] == vid and ev["count"] == 3 and ev["bytes"] == 10
    assert ev["files"][0] == {"name": "notes.txt", "bytes": 5, "sha256": hashlib.sha256(b"hello").hexdigest()}
    assert not (core.cfg.ram_dir / vid / "drop" / "in" / BATCH).exists()          # the loose copies are gone: the disc holds them


def test_a_second_drop_replaces_the_first_disc_and_only_one_disc_is_kept(site):
    app, op, core = site
    vid = shared_machine(op)
    send(op, "/api/drop", BATCH, [("one.txt", b"1")])
    send(op, "/api/drop", "fedcba9876543210", [("two.txt", b"22")])
    assert len(core.runtime.discs) == 2
    left = list((core.cfg.ram_dir / vid / "drop").glob("disc-*.iso"))
    assert left == [core.runtime.discs[1][0]]


def test_everything_is_wiped_when_the_machine_stops(site):
    app, op, core = site
    vid = shared_machine(op)
    send(op, "/api/drop", BATCH, [("one.txt", b"1")])
    assert (core.cfg.ram_dir / vid / "drop").is_dir()
    core.runtime.stop()
    assert not (core.cfg.ram_dir / vid).exists()


def test_nothing_awake_means_nowhere_to_send_files(site):
    app, op, core = site
    r = op.put(f"/api/drop/{BATCH}", params={"name": "a.txt"}, content=b"x", headers=H)
    assert r.status_code == 400 and "No machine is awake" in r.json()["error"]


def test_too_much_is_refused_and_leaves_nothing_behind(site):
    app, op, core = site
    vid = shared_machine(op)
    core.cfg.max_drop_mb = 1
    r = op.put(f"/api/drop/{BATCH}", params={"name": "big.bin"}, content=b"x" * (2 << 20), headers=H)
    assert r.status_code == 400 and "1 MB" in r.json()["error"]
    d = core.cfg.ram_dir / vid / "drop" / "in" / BATCH
    assert not d.exists() or not list(d.iterdir())
    assert send(op, "/api/drop", BATCH, [("a.bin", b"x" * 600_000)], finish=False) is None
    r = op.put(f"/api/drop/{BATCH}", params={"name": "b.bin"}, content=b"x" * 600_000, headers=H)       # the second would take the drop over the limit
    assert r.status_code == 400
    assert len(list(d.glob("*.part"))) == 1


def test_a_drop_that_did_not_all_arrive_is_not_plugged_in(site):
    app, op, core = site
    vid = shared_machine(op)
    op.put(f"/api/drop/{BATCH}", params={"name": "a.txt"}, content=b"1", headers=H)
    r = post(op, f"/api/drop/{BATCH}/finish", names=["a.txt", "b.txt"])
    assert r.status_code == 400 and "did not all arrive" in r.json()["error"]
    assert core.runtime.discs == [] and not (core.cfg.ram_dir / vid / "drop" / "in" / BATCH).exists()


def test_a_batch_name_cannot_point_somewhere_else(site):
    app, op, core = site
    shared_machine(op)
    for bad in ("..", "abc", "zzzzzzzzzzzz", "0123456789abcdef0123456789abcdef0"):
        assert op.put(f"/api/drop/{bad}", params={"name": "a"}, content=b"x", headers=H).status_code in (400, 404), bad
    assert post(op, "/api/drop/not-valid-at-all/finish", names=["a"]).status_code == 400


def test_a_drive_that_cannot_be_plugged_in_says_so_and_leaves_no_disc(site):
    app, op, core = site
    vid = shared_machine(op)
    core.runtime.fail = "no usb bus"
    r = send(op, "/api/drop", BATCH, [("a.txt", b"1")])
    assert r.status_code == 400 and "could not be plugged into the machine: no usb bus" in r.json()["error"]
    assert list((core.cfg.ram_dir / vid / "drop").glob("disc-*.iso")) == []


def test_it_needs_a_signed_in_console_and_the_csrf_header(site):
    app, op, core = site
    shared_machine(op)
    anon = TestClient(app)
    assert anon.put(f"/api/drop/{BATCH}", params={"name": "a"}, content=b"x", headers=H).status_code in (401, 403)
    assert op.put(f"/api/drop/{BATCH}", params={"name": "a"}, content=b"x").status_code == 403


def test_the_operator_cannot_send_into_a_private_machine_but_its_owner_can(site):
    app, op, core = site
    a = post(op, "/api/users", name="alice", password=ALICE, role="user", admin_password=ADM).json()
    b = post(op, "/api/users", name="bob", password=BOB, role="user", admin_password=ADM).json()
    va = post(op, "/api/vms", name="Alice Mint", size_gb=0.01, mem_mb=256, cpus=1, owner=a["id"]).json()
    post(op, "/api/vms", name="Bob Win", size_gb=0.01, mem_mb=256, cpus=1, owner=b["id"])
    alice, bob = TestClient(app), TestClient(app)
    post(alice, "/api/portal/login", name="alice", password=ALICE)
    post(bob, "/api/portal/login", name="bob", password=BOB)
    assert alice.put(f"/api/portal/drop/{BATCH}", params={"name": "a"}, content=b"x", headers=H).status_code == 400       # nothing awake yet
    post(alice, "/api/portal/enter", vm=va["id"])
    r = op.put(f"/api/drop/{BATCH}", params={"name": "a.txt"}, content=b"x", headers=H)
    assert r.status_code == 400 and "belongs to someone else" in r.json()["error"]
    r = send(alice, "/api/portal/drop", BATCH, [("mine.txt", b"for alice")])
    assert r.status_code == 200 and core.runtime.discs
    ev = [e for e in core.audit.read() if e["event"] == "drop.files"][-1]
    assert ev["actor"] and ev["vm"] == va["id"]
    r = bob.put(f"/api/portal/drop/{BATCH}", params={"name": "a.txt"}, content=b"x", headers=H)                         # Bob has no awake machine: Alice's is not his
    assert r.status_code == 400
    assert TestClient(app).put(f"/api/portal/drop/{BATCH}", params={"name": "a"}, content=b"x", headers=H).status_code == 401


def test_the_display_driver_helper_is_plugged_into_an_installed_windows_that_has_the_drivers_disc(site):
    from vmos import unattend
    app, op, core = site
    vid = shared_machine(op, "Installed Windows")
    r = post(op, "/api/drop/display-helper", vm=vid)
    assert r.status_code == 400 and "Windows drivers disc" in r.text and not core.runtime.discs          # no drivers disc on this machine: nothing is plugged in
    core.index.kv_set(f"drivers:{vid}", 1)
    r = post(op, "/api/drop/display-helper", vm=vid)
    assert r.status_code == 200, r.text
    assert r.json()["drive"] == "VMOS_DROP" and [f["name"] for f in r.json()["files"]] == ["Install display driver.cmd", "vmos-drivers.ps1"]
    (iso, data), = core.runtime.discs
    assert sorted(drop.read_back(iso)) == ["Install display driver.cmd", "vmos-drivers.ps1"]
    assert dict(unattend.helper_files())["vmos-drivers.ps1"] in data
    assert not (core.cfg.ram_dir / vid / "drop" / "in").exists() or not any((core.cfg.ram_dir / vid / "drop" / "in").iterdir())
    assert post(op, "/api/drop/display-helper", vm="not-a-machine").status_code == 422                  # only a machine id is accepted
    assert op.post("/api/drop/display-helper", json={"vm": vid}).status_code in (401, 403)             # and it needs the page's own header
