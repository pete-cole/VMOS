"""Files dropped on the screen of a machine that has VMOS's helper in it: the helper saves them in a folder the person will see (their Desktop), through the real
helper program and the real link to it (a socket pair stands in for the virtio-serial line). Machines without the helper, or with an old one, get the CD drive."""
import hashlib
import os
import socket
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agent"))
import vmos_agent as ga                                               # noqa: E402
from conftest import ADM, VOL                                         # noqa: E402
from test_portal_api import Echo, EchoHandler, H, post                # noqa: E402
from vmos import drop                                                 # noqa: E402
from vmos.agent import AgentError, AgentLink                          # noqa: E402
from vmos.api import create_app                                       # noqa: E402
from vmos.core import VMOS                                            # noqa: E402
from vmos.crypto import StreamEnc                                     # noqa: E402

BATCH = "0123456789abcdef"


class HelperRuntime:
    """A hypervisor stand-in whose machine runs the real helper in a thread, and which remembers every disc plugged in."""
    def __init__(self, cfg, port, tmp):
        self.cfg, self.port, self.tmp, self.vm, self.sock, self.guest = cfg, port, tmp, None, None, None
        self.discs, self.helper, self.agent = [], True, None
        (tmp / "desktop").mkdir()
        (tmp / "agent.json").write_text('{"drop_folder": "%s"}' % (tmp / "desktop"))

    @property
    def active(self):
        return self.vm

    def start(self, vm, sock, ram_state=None, key=None, vnc_display=0):
        (self.cfg.ram_dir / vm["id"] / "outbox").mkdir(parents=True, exist_ok=True)
        self.vm = vm["id"]
        self.sock, self.guest = socket.socketpair()
        if self.helper:
            self.agent = ga.Agent(ga.Chan(sock=self.guest), str(self.tmp / "agent.json"), str(self.tmp / "inbox"), str(self.tmp / "outbox"), roots_fn=lambda: {})

            def run():
                try:
                    self.agent.run()
                except (OSError, EOFError, ga.ProtocolError):
                    pass
            threading.Thread(target=run, daemon=True).start()
        return {"vnc": f"127.0.0.1:{self.port}", "vnc_password": "vncpw", "resumed": bool(ram_state)}

    def connect_agent(self):
        return self.sock

    def drop_attach(self, iso):
        self.discs.append(Path(iso))

    def drop_eject(self):
        pass

    def freeze(self, out, key):
        out.write_bytes(b"VMOSRAM1" + StreamEnc(key).seal(b"ram"))
        self.stop()

    def stop(self):
        import shutil
        shutil.rmtree(self.cfg.ram_dir / self.vm, ignore_errors=True)
        for s in (self.sock, self.guest):
            try:
                s.close()
            except Exception:
                pass
        self.vm = None


@pytest.fixture
def site(cfg, tmp_path):
    srv = Echo(("127.0.0.1", 0), EchoHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    rt = HelperRuntime(cfg, srv.server_address[1], tmp_path)
    core = VMOS(cfg, runtime=rt)
    app = create_app(cfg, core)
    op = TestClient(app)
    assert op.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    yield app, op, core, rt, tmp_path / "desktop"
    app.state.portal.stop()
    if core.vault.unlocked:
        core.lock()
    srv.shutdown()


def wait(cond, t=6):
    end = time.time() + t
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.03)
    return False


def open_machine(op, core, helper=True):
    vm = post(op, "/api/vms", name="Win", size_gb=0.01, mem_mb=256, cpus=1).json()
    assert post(op, f"/api/vms/{vm['id']}/open").status_code == 200
    if helper:
        assert wait(lambda: core.agent and core.agent.connected), "the helper never said hello"
    return vm["id"]


def send(c, batch, files):
    for name, data in files:
        assert c.put(f"/api/drop/{batch}", params={"name": name}, content=data, headers=H).status_code == 200
    return post(c, f"/api/drop/{batch}/finish", names=[n for n, _ in files])


def test_a_dropped_file_is_saved_in_the_machines_folder_by_its_helper_and_no_disc_is_made(site):
    app, op, core, rt, desk = site
    vid = open_machine(op, core)
    r = send(op, BATCH, [("VMOS Notes.txt", b"hello" * 1000)])
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["via"] == "helper" and j["where"] == str(desk) and j["helper"] == "ok" and j["drive"] is None
    assert j["files"] == [{"name": "VMOS Notes.txt", "size": 5000}]
    assert (desk / "VMOS Notes.txt").read_bytes() == b"hello" * 1000
    assert rt.discs == []
    ev = [e for e in core.audit.read() if e["event"] == "drop.files"][-1]
    assert ev["via"] == "helper" and ev["where"] == str(desk) and ev["files"][0]["sha256"] == hashlib.sha256(b"hello" * 1000).hexdigest()
    assert not (core.cfg.ram_dir / vid / "drop" / "in" / BATCH).exists()


def test_a_file_already_there_is_never_replaced_and_the_new_name_is_reported(site):
    app, op, core, rt, desk = site
    open_machine(op, core)
    (desk / "report.pdf").write_bytes(b"mine")
    j = send(op, BATCH, [("report.pdf", b"new"), ("empty", b"")]).json()
    assert [f["name"] for f in j["files"]] == ["report (2).pdf", "empty"]
    assert (desk / "report.pdf").read_bytes() == b"mine" and (desk / "report (2).pdf").read_bytes() == b"new" and (desk / "empty").read_bytes() == b""
    j = send(op, "fedcba9876543210", [("report.pdf", b"third")]).json()
    assert j["files"][0]["name"] == "report (3).pdf"


def test_a_machine_whose_helper_is_too_old_gets_the_cd_drive_and_is_told_to_update(site, monkeypatch):
    app, op, core, rt, desk = site
    monkeypatch.setattr(ga, "CAPS", ["scan", "patch", "restart"])
    open_machine(op, core)
    j = send(op, BATCH, [("a.txt", b"1")]).json()
    assert j["via"] == "drive" and j["helper"] == "old" and j["drive"] == "VMOS_DROP" and len(rt.discs) == 1
    assert list(desk.iterdir()) == []


def test_a_machine_without_a_helper_gets_the_cd_drive(site):
    app, op, core, rt, desk = site
    rt.helper = False
    open_machine(op, core, helper=False)
    j = send(op, BATCH, [("a.txt", b"1")]).json()
    assert j["via"] == "drive" and j["helper"] == "none" and len(rt.discs) == 1


def test_when_the_helper_cannot_save_the_first_file_the_cd_drive_is_used_so_nothing_is_lost(site):
    app, op, core, rt, desk = site
    (rt.tmp / "agent.json").write_text('{"drop_folder": "%s"}' % (rt.tmp / "agent.json"))      # a folder that cannot be made: a file is in the way
    open_machine(op, core)
    j = send(op, BATCH, [("a.txt", b"1")]).json()
    assert j["via"] == "drive" and j["helper"] == "failed" and j["note"] and len(rt.discs) == 1
    assert [e for e in core.audit.read() if e["event"] == "drop.helper_failed"]


def test_when_the_helper_stops_part_way_the_person_is_told_how_many_files_were_saved(site, monkeypatch):
    app, op, core, rt, desk = site
    open_machine(op, core)
    real, calls = ga.free_name, []

    def flaky(folder, name):
        calls.append(name)
        if len(calls) == 2:
            raise OSError("disk full")
        return real(folder, name)
    monkeypatch.setattr(ga, "free_name", flaky)
    r = send(op, BATCH, [("one.txt", b"1"), ("two.txt", b"2")])
    assert r.status_code >= 400 and "1 of 2 files were saved" in r.json()["error"] and "disk full" in r.json()["error"]
    assert (desk / "one.txt").exists() and not (desk / "two.txt").exists() and rt.discs == []


def test_the_name_is_cut_down_to_a_plain_file_name_inside_the_machine_too(site):
    app, op, core, rt, desk = site
    open_machine(op, core)
    j = send(op, BATCH, [("..\\..\\evil.txt", b"x")]).json()                   # cleaned on the way in; the helper also cuts names down itself (the checks below)
    assert j["files"][0]["name"] == "evil.txt" and (desk / "evil.txt").exists()
    assert ga.drop_name("../../etc/passwd") == "passwd" and ga.drop_name("C:\\x\\y?.txt") == "y_.txt" and ga.drop_name("...") == "file" and ga.drop_name("a:b*c.txt") == "a_b_c.txt"
    assert not (desk.parent / "evil.txt").exists() and not (desk.parent.parent / "evil.txt").exists()


# ---- the pieces ----------------------------------------------------------------------------------------------------------------------
def test_free_names_count_up_and_keep_the_ending(tmp_path):
    for n in ("a.tar.gz", "a (2).tar.gz", ".bashrc"):
        (tmp_path / n).write_text("x")
    assert ga.free_name(str(tmp_path), "a.tar.gz") == "a.tar (2).gz"
    assert ga.free_name(str(tmp_path), "b.txt") == "b.txt"
    assert ga.free_name(str(tmp_path), ".bashrc") == ".bashrc (2)"


def test_the_person_at_a_linux_screen_is_found_and_their_desktop_is_the_folder(tmp_path):
    run = tmp_path / "run"
    home = tmp_path / "home"
    for uid in (0, 1000, 1001):
        (run / str(uid)).mkdir(parents=True)
        (home / f"u{uid}" / "Desktop").mkdir(parents=True)
    (run / "1001" / "wayland-0").write_text("")                                 # 1001 has a graphical session, 1000 only a login
    users = {u: SimpleNamespace(pw_uid=u, pw_gid=u, pw_dir=str(home / f"u{u}")) for u in (0, 1000, 1001)}
    got = ga.drop_folder_linux(run_user=str(run), lookup=lambda uid: users[uid])
    assert got == (str(home / "u1001" / "Desktop"), (1001, 1001))
    (run / "1001" / "wayland-0").unlink()
    got = ga.drop_folder_linux(run_user=str(run), lookup=lambda uid: users[uid])
    assert got == (str(home / "u1000" / "Desktop"), (1000, 1000))              # the lowest ordinary user: root (uid 0) is never chosen
    (home / "u1000" / "Desktop").rmdir()
    got = ga.drop_folder_linux(run_user=str(run), lookup=lambda uid: users[uid])
    assert got == (str(home / "u1000"), (1000, 1000))                          # no Desktop folder: the home folder


def test_with_nobody_logged_in_the_first_ordinary_user_is_used(tmp_path):
    home = tmp_path / "h"
    (home / "pete" / "Desktop").mkdir(parents=True)
    people = [SimpleNamespace(pw_uid=0, pw_gid=0, pw_dir="/root"), SimpleNamespace(pw_uid=1000, pw_gid=1000, pw_dir=str(home / "pete"))]
    assert ga.drop_folder_linux(run_user=str(tmp_path / "none"), lookup=lambda u: None, everyone=lambda: people) == (str(home / "pete" / "Desktop"), (1000, 1000))
    assert ga.drop_folder_linux(run_user=str(tmp_path / "none"), everyone=lambda: people[:1]) == ("/var/lib/vmos-agent/drops", None)


def link_without_guest(caps=("drop",)):
    a, b = socket.socketpair()
    link = AgentLink(a, SimpleNamespace(pending=lambda: [], mark=lambda *x: None), "v1")
    link.info = {"os": "linux", "host": "x", "v": 3, "caps": list(caps)}
    return link, b


def test_a_helper_that_never_answers_is_given_up_on_and_one_that_says_no_has_its_reason_shown(tmp_path):
    f = tmp_path / "f"
    f.write_bytes(b"abc")
    link, guest = link_without_guest()
    with pytest.raises(AgentError, match="did not answer"):
        link.deliver("f", f, 3, hashlib.sha256(b"abc").hexdigest(), timeout=0.2)
    assert link.drops == {}
    link, guest = link_without_guest(caps=("scan",))
    with pytest.raises(AgentError, match="too old"):
        link.deliver("f", f, 3, "0" * 64)
    link.closed = True
    link2, _ = link_without_guest()
    link2.closed = True
    with pytest.raises(AgentError, match="not connected"):
        link2.deliver("f", f, 3, "0" * 64)


def test_an_answer_for_a_drop_does_not_disturb_saved_edits_and_closing_the_link_stops_the_wait(tmp_path):
    f = tmp_path / "f"
    f.write_bytes(b"abc")
    link, guest = link_without_guest()
    out = []
    t = threading.Thread(target=lambda: out.append(_try(lambda: link.deliver("f", f, 3, hashlib.sha256(b"abc").hexdigest(), timeout=5))))
    t.start()
    assert wait(lambda: link.drops)
    rid = next(iter(link.drops))
    assert rid >= 1 << 40
    link._dispatch({"t": "ack", "id": rid, "status": "error", "detail": "no room on the disk"})
    t.join(5)
    assert isinstance(out[0], AgentError) and "no room on the disk" in str(out[0])
    out.clear()
    t = threading.Thread(target=lambda: out.append(_try(lambda: link.deliver("f", f, 3, hashlib.sha256(b"abc").hexdigest(), timeout=20))))
    t.start()
    assert wait(lambda: link.drops)
    link.closed = True
    link._fail_calls("The connection to the machine's helper closed.")
    t.join(5)
    assert isinstance(out[0], AgentError) and "closed" in str(out[0])
    assert link.violations == 0


def _try(fn):
    try:
        return fn()
    except AgentError as e:
        return e


# ---- putting the helper itself into a machine -------------------------------------------------------------------------------------------
def test_the_helper_files_can_be_put_into_a_machine_on_the_cd_drive_even_when_it_already_has_a_helper(site):
    app, op, core, rt, desk = site
    open_machine(op, core)
    r = post(op, "/api/drop/helper")
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["via"] == "drive" and j["drive"] == "VMOS_DROP" and [f["name"] for f in j["files"]] == ["vmos_agent.py", "install-windows.ps1", "install-linux.sh"]
    assert drop.read_back(rt.discs[0]) == ["install-linux.sh", "install-windows.ps1", "vmos_agent.py"]
    assert list(desk.iterdir()) == []                              # the CD drive, not the Desktop: this is how a machine gets its helper in the first place


def test_nothing_awake_means_no_helper_files_are_sent(site):
    app, op, core, rt, desk = site
    r = post(op, "/api/drop/helper")
    assert r.status_code >= 400 and "No machine is awake" in r.json()["error"]


def test_the_helper_dialog_has_the_button_and_says_when_a_helper_is_out_of_date():
    s = (Path(__file__).resolve().parent.parent / "vmos" / "static" / "js" / "actions.js").read_text()
    assert '"/api/drop/helper"' in s and "Put the helper's files into the machine" in s and 'includes("drop")' in s
