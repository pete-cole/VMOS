"""Archive Backups: bundling the (now machine-free) weekly backup folder into one encrypted file, moving it to a chosen Storage destination to save
disk space, and the guided restore of Yado One itself from a local set or a downloaded archive."""
import json
import os
import time

import pytest

from conftest import VOL, ADM
from vmos import backuparchive as archive
from vmos.core import VMOS, VMOSError
from vmos.dev import Dev, DevError

DAY = 86400


@pytest.fixture
def core(cfg):
    c = VMOS(cfg)
    c.init(VOL, ADM)
    yield c
    if c.vault.unlocked:
        c.lock()


def machine(core, name="Desk"):
    vm = core.create_vm(name, 0.01, 256, 1)
    return vm["id"]


# ---- the container format itself: no vault needed -------------------------------------------------------------------------------------------
def test_archive_filenames_are_named_the_way_the_administrator_asked():
    name = archive.archive_filename(1800000000)
    assert name.startswith("YadoOne Backup_") and name.endswith(".yobk")
    assert archive.is_archive_filename(name)


@pytest.mark.parametrize("bad", ["../etc/passwd", "YadoOne Backup_2026-01-01_00-00-00.yobk/../x", "notours.yobk", "YadoOne Backup_2026-01-01_00-00-00.zip"])
def test_a_name_that_is_not_exactly_ours_is_never_treated_as_an_archive(bad):
    assert not archive.is_archive_filename(bad)


def test_due_is_true_the_first_time_and_after_the_interval_but_not_between(monkeypatch):
    now = 2_000_000.0
    assert archive.due(0, now, 30) is True                        # never archived yet
    assert archive.due(now, now + DAY, 30) is False
    assert archive.due(now, now + 31 * DAY, 30) is True


def test_packing_and_unpacking_an_archive_is_the_original_files_back(tmp_path):
    src = tmp_path / "src"
    (src / "20261201-000000-000").mkdir(parents=True)
    (src / "20261201-000000-000" / "index.enc").write_bytes(os.urandom(4096))
    (src / "20261201-000000-000" / "header.json").write_text('{"a": 1}')
    key = os.urandom(32)
    out = tmp_path / archive.archive_filename(time.time())
    n = archive.pack_archive(src, out, key)
    assert n > 0 and out.exists()
    dst = tmp_path / "restored"
    archive.unpack_archive(out, dst, key)
    assert (dst / "20261201-000000-000" / "header.json").read_text() == '{"a": 1}'
    assert (dst / "20261201-000000-000" / "index.enc").read_bytes() == (src / "20261201-000000-000" / "index.enc").read_bytes()


def test_unpacking_with_the_wrong_key_fails_instead_of_producing_garbage(tmp_path):
    src = tmp_path / "src"
    (src / "a").mkdir(parents=True)
    (src / "a" / "f").write_bytes(b"data")
    out = tmp_path / "a.yobk"
    archive.pack_archive(src, out, os.urandom(32))
    with pytest.raises(archive.VMBackupError):
        archive.unpack_archive(out, tmp_path / "dst", os.urandom(32))


def test_a_tar_member_that_tries_to_escape_is_refused(tmp_path):
    """Defense in depth: even though we are the only ones who ever write one of our own archives, unpack_archive never extracts a member that
    points outside the destination folder."""
    import tarfile
    tmp = tmp_path / "evil.tar"
    with tarfile.open(tmp, "w") as tf:
        info = tarfile.TarInfo(name="../escaped")
        data = b"gotcha"
        info.size = len(data)
        import io
        tf.addfile(info, io.BytesIO(data))
    key = os.urandom(32)
    out = tmp_path / "evil.yobk"
    from vmos import vmbackup as V
    V.pack_encrypted(tmp, out, key, archive.ARCHIVE_AAD)
    dst = tmp_path / "dst"
    with pytest.raises(archive.VMBackupError):
        archive.unpack_archive(out, dst, key)
    assert not (tmp_path / "escaped").exists()


# ---- wired into core.py: destinations, running the archive, scheduling, listing, deleting -----------------------------------------------------
def test_this_servers_own_drive_is_always_a_choosable_destination(core):
    rows = core.archive_destinations()
    by_id = {r["id"]: r for r in rows}
    assert by_id["system"]["eligible"] is True and by_id["system"]["selected"] is False


def test_setting_and_clearing_the_destination_is_logged(core):
    core.archive_destination_set(ADM, "system")
    assert core.archive_status()["destination"] == "system"
    assert [r for r in core.archive_destinations() if r["id"] == "system"][0]["selected"] is True
    last = core.audit.read(50)[-1]
    assert last["event"] == "admin.ok" and last["action"] == "backuparchive.destination"
    core.archive_destination_set(ADM, "")
    assert core.archive_status()["destination"] == ""


def test_archiving_needs_a_destination_and_then_something_finished_to_archive(core):
    with pytest.raises(VMOSError, match="destination"):
        core.archive_now()
    core.archive_destination_set(ADM, "system")
    with pytest.raises(VMOSError, match="nothing finished"):
        core.archive_now()


def test_archive_now_bundles_the_weekly_backup_and_clears_it_locally(core):
    vid = machine(core)
    core.backup()
    assert len(core.backups_list()) == 1
    core.archive_destination_set(ADM, "system")
    r = core.archive_now()
    assert r["sets"] == 1 and archive.is_archive_filename(r["name"])
    assert core.backups_list() == []                                             # the local copy's whole point was freeing this space
    made = core.cfg.vault_dir / "backuparchives" / r["name"]
    assert made.exists() and made.stat().st_size > 0
    assert core.archive_status()["last"] > 0
    listed = core.archive_list(ADM)
    assert len(listed) == 1 and listed[0]["name"] == r["name"]
    assert vid                                                                    # the machine itself is untouched by any of this


def test_archive_run_works_in_the_background_and_reports_when_done(core):
    core.backup()
    core.archive_destination_set(ADM, "system")
    job = core.archive_run(ADM)
    assert job["status"] == "running"
    for _ in range(100):
        if core.archive_status()["job"]["status"] not in ("running", "cancelling"):
            break
        time.sleep(0.05)
    st = core.archive_status()["job"]
    assert st["status"] == "done" and st["error"] == "" and archive.is_archive_filename(st["name"])


def test_archive_cancel_stops_an_in_progress_archive_and_cleans_up_the_destination(core, monkeypatch):
    """Cancelling asks the background thread to stop at its next chance (inside Progress.update, in vmbackup.py) rather than killing it outright,
    so the job sits as "cancelling" until that actually happens -- then the partial file at the destination is gone (the except BaseException in
    archive_now already discards it, same as any other failure partway through) and the local backup set that was going to be archived is left
    alone, since it is only cleared after a successful archive."""
    import threading
    core.backup()
    core.archive_destination_set(ADM, "system")
    assert len(core.backups_list()) == 1

    started, release = threading.Event(), threading.Event()
    real_pack = archive.pack_archive

    def slow_pack(*a, **kw):
        started.set()
        release.wait(5)
        return real_pack(*a, **kw)

    monkeypatch.setattr(archive, "pack_archive", slow_pack)
    job = core.archive_run(ADM)
    assert job["status"] == "running"
    assert started.wait(5)

    core.archive_cancel(ADM)
    assert core.archive_status()["job"]["status"] == "cancelling"

    release.set()
    st = None
    for _ in range(200):
        st = core.archive_status()["job"]
        if st["status"] != "cancelling":
            break
        time.sleep(0.02)
    assert st["status"] == "cancelled"
    assert core.archive_list(ADM) == []                                 # nothing partial was left at the destination
    assert len(core.backups_list()) == 1                                # the local set was never cleared, since the archive never finished


def test_archive_cancel_refuses_when_nothing_is_running(core):
    with pytest.raises(VMOSError, match="No archive is running"):
        core.archive_cancel(ADM)


def test_archive_delete_removes_it_and_rejects_anything_not_an_archive_name(core):
    core.backup()
    core.archive_destination_set(ADM, "system")
    r = core.archive_now()
    core.archive_delete(ADM, r["name"])
    assert core.archive_list(ADM) == []
    with pytest.raises(VMOSError, match="not an archive name"):
        core.archive_delete(ADM, "../../etc/passwd")


def test_the_monthly_schedule_is_due_once_and_not_again_the_day_after(core):
    core.backup()
    core.archive_destination_set(ADM, "system")
    t = time.time()
    assert core._scheduled_archive(t) is True
    assert len(core.archive_list(ADM)) == 1
    core.backup()                                                                 # a fresh set to archive next time
    assert core._scheduled_archive(t + DAY) is False
    assert len(core.archive_list(ADM)) == 1
    assert core._scheduled_archive(t + 31 * DAY) is True
    assert len(core.archive_list(ADM)) == 2


def test_vmbk_uncovered_machines_lists_what_has_nowhere_of_its_own(core):
    vid1 = machine(core, "Front desk")
    machine(core, "Back office")
    assert sorted(core.vmbk_uncovered_machines()) == sorted(["Front desk", "Back office"])
    core.index.kv_set("vmbk:plan", json.dumps({"machines": [vid1], "destination": "system"}))
    core.index.save()
    assert core.vmbk_uncovered_machines() == ["Back office"]


# ---- the guided restore: open a set's own header.json/index.enc, then replace this server's with it --------------------------------------------
@pytest.fixture
def dev(core, tmp_path, monkeypatch):
    (tmp_path / "ops" / "request").mkdir(parents=True)
    import dataclasses
    core.cfg = dataclasses.replace(core.cfg, devops_dir=tmp_path / "ops")
    (core.cfg.devops_dir / "conf.json").write_text(json.dumps({"checkout": str(tmp_path)}))
    d = Dev(core)
    monkeypatch.setattr(d, "_request", lambda action, **f: "job-1")              # the real root helper is not part of this test
    return d


def test_restore_sources_lists_the_local_set(core, dev):
    machine(core)
    core.backup()
    src = core.archive_restore_sources(ADM)
    assert len(src["local"]) == 1 and src["remote"] == []


def test_opening_a_set_with_the_wrong_password_is_refused(core, dev):
    machine(core)
    core.backup()
    name = core.archive_restore_sources(ADM)["local"][0]["name"]
    with pytest.raises(DevError, match="not the volume password"):
        dev.archive_restore_check({"kind": "local", "name": name}, "the wrong password entirely")


def test_opening_and_applying_a_local_set_restores_it_and_restarts(core, dev):
    vid = machine(core)
    core.backup()
    name = core.archive_restore_sources(ADM)["local"][0]["name"]
    chk = dev.archive_restore_check({"kind": "local", "name": name}, VOL)
    assert any(m["id"] == vid for m in chk["summary"]["machines"])
    r = dev.archive_restore_apply(chk["token"], approved=True)
    assert r["job"] == "job-1" and r["kept_in"].startswith("config-before-restore-")
    assert not core.vault.unlocked                                               # locked first, so nothing running could save over the new files


def test_applying_without_ticking_approved_is_refused(core, dev):
    machine(core)
    core.backup()
    name = core.archive_restore_sources(ADM)["local"][0]["name"]
    chk = dev.archive_restore_check({"kind": "local", "name": name}, VOL)
    with pytest.raises(DevError, match="Tick the box"):
        dev.archive_restore_apply(chk["token"], approved=False)


def test_an_unknown_or_made_up_reference_is_refused(core, dev):
    with pytest.raises(DevError, match="not a backup this server made"):
        dev.archive_restore_check({"kind": "local", "name": "../../etc"}, VOL)
    with pytest.raises(DevError, match="could not be found"):
        dev.archive_restore_check({"kind": "local", "name": "20261201-000000-000"}, VOL)
    with pytest.raises(DevError, match="not a backup this server made"):
        dev.archive_restore_check({"kind": "staged", "name": "20261201-000000-000", "stage": "not-a-token"}, VOL)


def test_the_api_wires_up_destinations_run_list_delete_and_restore_sources(cfg):
    from fastapi.testclient import TestClient
    from vmos.api import create_app
    c = VMOS(cfg)
    cl = TestClient(create_app(cfg, c))
    H = {"X-VMOS": "1"}
    cl.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H)
    try:
        dests = cl.get("/api/backuparchive/destinations", headers=H).json()["destinations"]
        assert any(d["id"] == "system" for d in dests)
        assert cl.post("/api/backuparchive/destination", json={"id": "system", "admin_password": ADM}, headers=H).status_code == 200
        assert cl.get("/api/backuparchive/status", headers=H).json()["destination"] == "system"
        assert cl.post("/api/backup", json={}, headers=H).status_code == 200
        r = cl.post("/api/backuparchive/run", json={"admin_password": ADM}, headers=H)
        assert r.status_code == 200 and r.json()["status"] == "running"
        for _ in range(100):
            if cl.get("/api/backuparchive/status", headers=H).json()["job"]["status"] not in ("running", "cancelling"):
                break
            time.sleep(0.05)
        assert cl.post("/api/backuparchive/cancel", json={"admin_password": ADM}, headers=H).status_code == 400   # nothing running any more
        listed = cl.post("/api/backuparchive/list", json={"admin_password": ADM}, headers=H).json()["archives"]
        assert len(listed) == 1
        name = listed[0]["name"]
        assert cl.post("/api/backuparchive/delete", json={"name": name, "admin_password": ADM}, headers=H).status_code == 200
        assert cl.post("/api/backuparchive/list", json={"admin_password": ADM}, headers=H).json()["archives"] == []
        cl.post("/api/backup", json={}, headers=H)
        src = cl.post("/api/backuparchive/restore/sources", json={"admin_password": ADM}, headers=H).json()
        assert len(src["local"]) == 1
    finally:
        if c.vault.unlocked:
            c.lock()


def test_restoring_a_downloaded_archives_set_works_the_same_way(core, dev):
    vid = machine(core)
    core.backup()
    core.archive_destination_set(ADM, "system")
    made = core.archive_now()
    staged = core.archive_restore_stage(ADM, made["name"])
    assert staged["sets"]
    chk = dev.archive_restore_check({"kind": "staged", "stage": staged["stage"], "name": staged["sets"][0]["name"]}, VOL)
    assert any(m["id"] == vid for m in chk["summary"]["machines"])
    r = dev.archive_restore_apply(chk["token"], approved=True)
    assert r["job"] == "job-1"


def test_full_dr_from_the_archive_alone_rebuilds_the_vault(core, tmp_path, monkeypatch):
    """The whole point of tomorrow's test: the archive on the cloud, plus its .header.json, plus the volume password, must rebuild the server from a
    bare machine. Before the header was written beside the archive this was impossible -- the key to open the archive was locked inside the archive."""
    vid = machine(core, "Books")
    core.backup()
    core.archive_destination_set(ADM, "system")
    r = core.archive_now()
    assert core.backups_list() == []                                   # local copy cleared: the archive is now the ONLY copy
    arcdir = core.cfg.vault_dir / "backuparchives"
    archive_file = arcdir / r["name"]
    header_file = arcdir / (r["name"] + ".header.json")
    assert archive_file.exists() and header_file.exists()             # the header must travel beside the archive, or DR from nothing is impossible
    core.lock()                                                        # a completely fresh machine: nothing of this vault is loaded

    into = tmp_path / "restored-vault"
    import vmos.cli as cli
    monkeypatch.setattr(cli.getpass, "getpass", lambda *a, **k: VOL)
    monkeypatch.setattr(cli.sys, "argv", ["vmos", "restore-archive", str(archive_file), "--header", str(header_file), "--into", str(into)])
    cli.main()

    from vmos.config import Config
    from vmos.index import Index
    from vmos.vault import Vault
    v = Vault(Config(vault_dir=into))
    v.unlock(VOL)                                                      # the rebuilt vault opens with the same volume password
    assert v.unlocked                                                  # the archive was decrypted and the vault rebuilt from nothing but the cloud copy + password
    idx = Index(into / "index.enc", v.subkey("index"))
    assert vid in [m["id"] for m in idx.vms()]                        # and the machine registration is back (the system backup carries who/what exists, not machine disks)


def test_restore_archive_without_the_header_cannot_open_it(core, tmp_path, monkeypatch):
    core.backup()
    core.archive_destination_set(ADM, "system")
    r = core.archive_now()
    archive_file = core.cfg.vault_dir / "backuparchives" / r["name"]
    core.lock()
    import vmos.cli as cli
    monkeypatch.setattr(cli.getpass, "getpass", lambda *a, **k: VOL)
    monkeypatch.setattr(cli.sys, "argv", ["vmos", "restore-archive", str(archive_file),
                                          "--header", str(tmp_path / "nope.header.json"), "--into", str(tmp_path / "out")])
    with pytest.raises(SystemExit):                                   # a clear failure, naming the missing header -- not a confusing crash
        cli.main()
