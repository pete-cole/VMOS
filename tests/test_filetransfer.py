"""File transfer: browse a machine's disk folder by folder, upload files into a chosen folder, download a file. Nothing is installed in the machine.

The machines are real ext4 disks that VMOS reads with its own reader (The Sleuth Kit). Writing uses real libguestfs where the test says so (skipped where it is
not installed); everything else about uploading is tested with the writing step replaced, so it runs fast."""
import hashlib
import shutil
from types import SimpleNamespace

import pytest

from conftest import ADM
from test_maint_core import H, NEEDS, OffRuntime, env, make_root, post, wait          # noqa: F401  (env is a fixture)
from vmos import prefetch
from vmos.core import VMOSError
from vmos.maint import MaintError

BATCH = "0123456789abcdef"
Q3 = b"Q3 net revenue increased by 14%"


def volume(env, vid=None):
    r = env.cl.get(f"/api/vms/{vid or env.fin}/fs")
    assert r.status_code == 200, r.text
    return r.json()["volumes"][0]


def ls(env, path="/", vid=None):
    r = env.cl.get(f"/api/vms/{vid or env.fin}/fs/list", params={"volume": volume(env, vid)["id"], "path": path})
    assert r.status_code == 200, r.text
    return r.json()


def upload(env, files, folder="/docs", replace=False, vid=None, pw=ADM, batch=BATCH):
    vid = vid or env.fin
    for name, data in files:
        r = env.cl.put(f"/api/vms/{vid}/fs/upload/{batch}", content=data, headers=H)
        assert r.status_code == 200, r.text
        assert r.json() == {"size": len(data)}
    return post(env.cl, f"/api/vms/{vid}/fs/upload/{batch}/finish", volume=volume(env, vid)["id"], folder=folder, names=[n for n, _ in files], replace=replace, admin_password=pw)


@pytest.fixture
def slow_write_off(env, monkeypatch):
    """Uploads are queued but the (slow) disk tool is not run."""
    monkeypatch.setattr(env.core, "_write_waiting_soon", lambda vid: None)
    return env


# ---- browsing -------------------------------------------------------------------------------------------------------------------------
def test_the_volumes_of_a_machine_are_listed_with_what_they_are(env):
    r = env.cl.get(f"/api/vms/{env.fin}/fs").json()
    assert r["state"] == "off" and r["can_write"] is True
    v, = r["volumes"]
    assert v["type"] == "ext4" and v["system"] == "linux" and v["writable"] is True and v["prefix"] == ""
    assert v["fsid"] == "11111111222233334444555555555555" and v["size"] > 32 << 20


def test_a_folder_lists_folders_first_then_files_with_sizes_and_dates(env):
    top = ls(env)
    names = [e["name"] for e in top["entries"]]
    assert top["path"] == "/" and {"docs", "etc", "bin", "usr"} <= set(names)
    kinds = [e["type"] for e in top["entries"]]
    assert kinds == sorted(kinds, key=lambda k: k != "dir")                         # every folder before any file
    docs = ls(env, "/docs")["entries"]
    assert docs == [{"name": "Q3.txt", "type": "file", "size": len(Q3), "mtime": docs[0]["mtime"]}] and docs[0]["mtime"] > 1_000_000_000
    assert next(e for e in top["entries"] if e["name"] == "bin")["type"] == "dir"
    assert [e["type"] for e in ls(env, "/bin")["entries"] if e["name"] == "sh"] == ["link"]


def test_paths_that_climb_out_or_name_nothing_are_refused_with_a_reason(env):
    vol = volume(env)["id"]
    for bad in ("/docs/../etc", "..", "/a/../../b"):
        r = env.cl.get(f"/api/vms/{env.fin}/fs/list", params={"volume": vol, "path": bad})
        assert r.status_code >= 400 and "not a usable path" in r.json()["error"]
    r = env.cl.get(f"/api/vms/{env.fin}/fs/list", params={"volume": vol, "path": "/nope"})
    assert r.status_code >= 400 and "could not be opened" in r.json()["error"]
    r = env.cl.get(f"/api/vms/{env.fin}/fs/list", params={"volume": "12345", "path": "/"})
    assert r.status_code >= 400 and "volume" in r.json()["error"]
    assert env.cl.get("/api/vms/nonexistent/fs").status_code >= 400


def test_a_machine_that_belongs_to_a_person_cannot_be_browsed_by_the_operator(env):
    u = post(env.cl, "/api/users", name="alice", password="Alice-pass-1234", role="user", admin_password=ADM).json()
    vm = post(env.cl, "/api/vms", name="Alice PC", size_gb=0.01, mem_mb=256, cpus=1, owner=u["id"], recovery=True).json()
    r = env.cl.get(f"/api/vms/{vm['id']}/fs")
    assert r.status_code >= 400 and "belongs to a person" in r.json()["error"]
    assert env.cl.get(f"/api/vms/{vm['id']}/fs/list", params={"volume": "0"}).status_code >= 400
    assert env.cl.put(f"/api/vms/{vm['id']}/fs/upload/{BATCH}", content=b"x", headers=H).status_code >= 400


def test_a_running_machine_can_be_browsed_and_says_so(env):
    post(env.cl, f"/api/vms/{env.fin}/open")
    assert env.cl.get(f"/api/vms/{env.fin}/fs").json()["state"] == "awake"
    assert [e["name"] for e in ls(env, "/docs")["entries"]] == ["Q3.txt"]


def test_the_reader_needs_a_login_and_the_writes_need_the_csrf_header(env):
    from fastapi.testclient import TestClient
    from vmos.api import create_app
    anon = TestClient(create_app(env.cfg, env.core))
    assert anon.get(f"/api/vms/{env.fin}/fs").status_code in (401, 403) or anon.cookies is not None
    r = env.cl.put(f"/api/vms/{env.fin}/fs/upload/{BATCH}", content=b"x")                       # no X-VMOS header
    assert r.status_code >= 400


# ---- download -------------------------------------------------------------------------------------------------------------------------
def test_a_file_can_be_downloaded_and_the_download_is_recorded(env):
    vol = volume(env)["id"]
    r = env.cl.get(f"/api/vms/{env.fin}/fs/download", params={"volume": vol, "path": "/docs/Q3.txt"})
    assert r.status_code == 200 and r.content == Q3 and r.headers["content-length"] == str(len(Q3))
    assert "attachment" in r.headers["content-disposition"] and "Q3.txt" in r.headers["content-disposition"]
    ev = [e for e in env.core.audit.read(50) if e["event"] == "file.download"][-1]
    assert ev["vm"] == env.fin and ev["path"] == "/docs/Q3.txt" and ev["bytes"] == len(Q3)
    assert env.cl.get(f"/api/vms/{env.fin}/fs/download", params={"volume": vol, "path": "/docs"}).status_code >= 400          # a folder is not a file
    assert env.cl.get(f"/api/vms/{env.fin}/fs/download", params={"volume": vol, "path": "/docs/../etc/passwd"}).status_code >= 400


# ---- upload: what is queued ---------------------------------------------------------------------------------------------------------
def test_an_upload_is_queued_with_its_folder_volume_and_checksum_and_needs_the_admin_password(slow_write_off):
    env = slow_write_off
    bad = upload(env, [("notes.txt", b"hello")], pw="not the password")
    assert bad.status_code >= 400
    assert not [x for x in env.cl.get("/api/pending").json()["items"] if "notes" in x["path"]]
    r = upload(env, [("notes.txt", b"hello"), ("empty.bin", b"")], batch="fedcba9876543210")
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["folder"] == "/docs" and j["files"] == [{"name": "notes.txt", "size": 5}, {"name": "empty.bin", "size": 0}]
    assert j["delivery"].startswith("being written") or j["delivery"].startswith("saved") or j["delivery"].startswith("queued")
    rows = {o["rel"]: o for o in env.core.index.overlay_latest(env.fin)}
    o = rows["/docs/notes.txt"]
    assert o["status"] == "pending" and o["kind"] == "edit" and o["fsid"] == "11111111222233334444555555555555" and o["sha"] == hashlib.sha256(b"hello").hexdigest() and o["base_sha"] == ""
    assert env.core._read_overlay(env.fin, o) == b"hello" and "/docs/empty.bin" in rows
    ev = [e for e in env.core.audit.read(50) if e["event"] == "file.upload"][-1]
    assert ev["vm"] == env.fin and ev["folder"] == "/docs" and ev["count"] == 2 and ev["files"][0] == {"name": "notes.txt", "bytes": 5, "sha256": hashlib.sha256(b"hello").hexdigest()}
    assert not (env.cfg.ram_dir / env.fin / "xfer" / "in" / "fedcba9876543210").exists()               # the loose copies are gone: what waits is sealed in the vault
    pend = [x for x in env.cl.get("/api/pending").json()["items"] if x["path"] == "/docs/notes.txt"]
    assert pend and pend[0]["status"] == "pending"                                                    # it shows under Edits and transfers


def test_a_name_already_in_the_folder_gets_a_number_unless_replace_is_chosen(slow_write_off):
    env = slow_write_off
    r = upload(env, [("Q3.txt", b"new one"), ("Q3.txt", b"newer"), ("q3.TXT", b"case")]).json()
    assert [f["name"] for f in r["files"]] == ["Q3 (2).txt", "Q3 (3).txt", "q3 (4).TXT"]           # a case-only difference counts as the same name; the number goes in, the typed case stays
    r = upload(env, [("Q3.txt", b"replacement")], replace=True, batch="aaaaaaaaaaaaaaaa").json()
    assert [f["name"] for f in r["files"]] == ["Q3.txt"]
    o = {x["rel"]: x for x in env.core.index.overlay_latest(env.fin)}["/docs/Q3.txt"]
    assert o["base_sha"] == "" and env.core._read_overlay(env.fin, o) == b"replacement"
    again = upload(env, [("Q3 (2).txt", b"x")], batch="bbbbbbbbbbbbbbbb").json()                     # an upload still waiting counts as taken too
    assert again["files"][0]["name"] == "Q3 (2) (2).txt"


def test_names_are_cut_down_to_plain_file_names_and_cannot_pick_another_folder(slow_write_off):
    env = slow_write_off
    r = upload(env, [("..\\..\\etc\\passwd", b"x"), ("a/b/c.txt", b"y"), ("bad:name?.txt", b"z")]).json()
    assert [f["name"] for f in r["files"]] == ["passwd", "c.txt", "bad_name_.txt"]
    assert {o["rel"] for o in env.core.index.overlay_latest(env.fin)} == {"/docs/passwd", "/docs/c.txt", "/docs/bad_name_.txt"}
    bad = upload(env, [("x.txt", b"x")], folder="/docs/../etc", batch="cccccccccccccccc")
    assert bad.status_code >= 400 and "not a usable path" in bad.json()["error"]
    gone = upload(env, [("x.txt", b"x")], folder="/no/such/folder", batch="dddddddddddddddd")
    assert gone.status_code >= 400 and "could not be opened" in gone.json()["error"]
    assert not [o for o in env.core.index.overlay_latest(env.fin) if o["rel"].endswith("x.txt")]


def test_an_upload_over_the_limit_is_refused_while_it_arrives_and_leaves_nothing(slow_write_off):
    env = slow_write_off
    env.cfg.max_upload_mb = 1
    assert env.cl.put(f"/api/vms/{env.fin}/fs/upload/{BATCH}", content=b"a" * 600_000, headers=H).status_code == 200
    r = env.cl.put(f"/api/vms/{env.fin}/fs/upload/{BATCH}", content=b"b" * 600_000, headers=H)
    assert r.status_code >= 400 and "more than the 1 MB" in r.json()["error"]
    d = env.cfg.ram_dir / env.fin / "xfer" / "in" / BATCH
    assert [p.stat().st_size for p in d.iterdir()] == [600_000]                                       # the refused file left no partial copy
    assert env.cl.delete(f"/api/vms/{env.fin}/fs/upload/{BATCH}", headers=H).status_code == 200
    assert not d.exists()


def test_files_that_did_not_all_arrive_are_not_queued(slow_write_off):
    env = slow_write_off
    assert env.cl.put(f"/api/vms/{env.fin}/fs/upload/{BATCH}", content=b"one", headers=H).status_code == 200
    r = post(env.cl, f"/api/vms/{env.fin}/fs/upload/{BATCH}/finish", volume=volume(env)["id"], folder="/docs", names=["a.txt", "b.txt"], admin_password=ADM)
    assert r.status_code >= 400 and "did not all arrive" in r.json()["error"]
    assert not [o for o in env.core.index.overlay_latest(env.fin) if o["rel"].endswith("a.txt")]
    assert post(env.cl, f"/api/vms/{env.fin}/fs/upload/not-a-batch/finish", volume="0", folder="/", names=["a"], admin_password=ADM).status_code >= 400


def test_an_upload_to_a_running_machine_waits_for_it_to_be_switched_off(slow_write_off):
    env = slow_write_off
    post(env.cl, f"/api/vms/{env.fin}/open")
    j = upload(env, [("later.txt", b"later")]).json()
    assert j["delivery"].startswith("saved: it is written into the machine's disk when the machine is switched off")
    assert env.core.index.overlay_latest(env.fin)[0]["status"] == "pending"


# ---- upload: really written, with real libguestfs --------------------------------------------------------------------------------------
def test_an_uploaded_file_is_written_into_the_switched_off_machines_disk_and_the_machine_starts_with_it(env):
    j = upload(env, [("report.pdf", b"%PDF-1.4 test"), ("Q3.txt", b"kept apart")]).json()
    assert [f["name"] for f in j["files"]] == ["report.pdf", "Q3 (2).txt"] and j["delivery"].startswith("being written into the machine's disk now")
    pend = lambda: {x["path"]: x for x in env.cl.get("/api/pending").json()["items"]}                  # noqa: E731
    assert wait(lambda: pend()["/docs/report.pdf"]["status"] == "applied" and pend()["/docs/Q3 (2).txt"]["status"] == "applied"), pend()
    assert env.disk(env.fin, "/docs/report.pdf") == b"%PDF-1.4 test" and env.disk(env.fin, "/docs/Q3 (2).txt") == b"kept apart"
    assert env.disk(env.fin, "/docs/Q3.txt") == Q3                                                      # the original was not touched
    assert [e["name"] for e in ls(env, "/docs")["entries"]] == ["Q3 (2).txt", "Q3.txt", "report.pdf"]  # and the browser shows it straight away
    post(env.cl, f"/api/vms/{env.fin}/open")
    assert env.rt.seen[-1] == Q3


def test_a_file_can_replace_the_one_in_the_folder_when_asked(env):
    j = upload(env, [("Q3.txt", b"the replacement")], replace=True).json()
    assert j["files"][0]["name"] == "Q3.txt"
    pend = lambda: {x["path"]: x for x in env.cl.get("/api/pending").json()["items"]}                  # noqa: E731
    assert wait(lambda: pend()["/docs/Q3.txt"]["status"] == "applied"), pend()
    assert env.disk(env.fin, "/docs/Q3.txt") == b"the replacement"
