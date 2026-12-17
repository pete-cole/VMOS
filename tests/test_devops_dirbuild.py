"""The update helper's part in the Directory feature (deploy/devops.py, `dir-build`): it builds the directory server's system disc as root, so it must run only a script that root owns
and nobody else can change, start it as its own unit, keep the page informed, and accept only a disc that really appeared in the discs folder. Run against stand-ins for systemd-run
and for the build script."""
import json
import os
import stat

import pytest

from test_devops import World, load


@pytest.fixture
def w(tmp_path, monkeypatch):
    dv = load()
    monkeypatch.setattr(dv.time, "sleep", lambda s: None)
    return World(tmp_path, dv)


@pytest.fixture
def b(w, tmp_path):
    dv = w.dv
    w.app, w.state = tmp_path / "dirimage", tmp_path / "dirstate"
    (w.app).mkdir()
    (w.state / "images").mkdir(parents=True)
    dv.DIR_APP, dv.DIR_STATE, dv.DIR_UID = w.app, w.state, os.getuid()
    w.srun, w.srun_log = tmp_path / "systemd-run", tmp_path / "systemd-run.log"
    w.srun.write_text(f'#!/bin/bash\necho "$@" >> {w.srun_log}\n[ -n "$FAKE_SRUN_FAIL" ] && echo "Failed to connect to bus" >&2 && exit 1\nexit 0\n')
    w.srun.chmod(0o755)
    dv.SYSTEMD_RUN = str(w.srun)
    w.script = w.app / "build.sh"

    def build_script(body):
        w.script.write_text("#!/bin/bash\n" + body)
        w.script.chmod(0o755)
    w.build_script = build_script
    return w


def status(world):
    return json.loads((world.ops / "dirbuild" / "status.json").read_text())


def test_dir_build_is_a_request_like_the_others(b):
    b.request(action="dir-build")
    assert b.dv.read_request()["action"] == "dir-build"
    b.request(action="dir-build-run")                                       # the unit's own entry point is not something a request can ask for
    assert b.dv.read_request() == {"bad": "not understood"}


def test_it_will_not_run_a_script_that_others_can_write_to(b):
    b.build_script("echo hi\n")
    b.app.chmod(0o777)                                                      # the folder it lives in is writable by anyone: that is how a build script gets swapped
    b.request(action="dir-build")
    assert b.dv.cmd_run() == 1 and "not owned by root" in b.status()["message"] and not b.srun_log.exists()
    b.app.chmod(0o755)
    b.script.chmod(0o775)
    b.request(action="dir-build")
    assert b.dv.cmd_run() == 1 and not b.srun_log.exists()
    b.script.chmod(0o755)
    real = b.app.parent / "elsewhere.sh"
    real.write_text("#!/bin/bash\n")
    b.script.unlink()
    b.script.symlink_to(real)                                               # a link is never followed
    b.request(action="dir-build")
    assert b.dv.cmd_run() == 1 and not b.srun_log.exists()


def test_it_will_not_run_when_the_build_files_are_missing(b):
    b.request(action="dir-build")
    assert b.dv.cmd_run() == 1 and "missing" in b.status()["message"]


def test_a_good_request_starts_its_own_unit_and_says_so(b):
    b.build_script("echo hi\n")
    b.request(action="dir-build")
    assert b.dv.cmd_run() == 0
    args = b.srun_log.read_text().split()
    assert "--unit=vmos-dirbuild" in args and "--collect" in args and "--no-block" in args and args[-2:] == [str(b.dv.Path(b.dv.__file__).resolve()), "dir-build-run"][-2:] or args[-1] == "dir-build-run"
    assert any(a.startswith("--setenv=VMOS_DIR_APP=") for a in args) and not any("password" in a.lower() for a in args)
    s = status(b)
    assert s["state"] == "running" and s["started"] and "build has started" in b.status()["message"].lower()


def test_a_build_already_running_is_not_started_twice(b):
    b.build_script("echo hi\n")
    b.dv.SYSTEMCTL = str(b.tmp / "active-systemctl")
    (b.tmp / "active-systemctl").write_text('#!/bin/bash\n[ "$1" = "is-active" ] && echo active\nexit 0\n')
    (b.tmp / "active-systemctl").chmod(0o755)
    b.request(action="dir-build")
    assert b.dv.cmd_run() == 0 and not b.srun_log.exists() and "already running" in b.status()["message"]


def test_a_unit_that_cannot_be_started_is_a_failure_with_words(b, monkeypatch):
    b.build_script("echo hi\n")
    monkeypatch.setenv("FAKE_SRUN_FAIL", "1")
    b.request(action="dir-build")
    assert b.dv.cmd_run() == 1 and "could not be started" in b.status()["message"]
    assert status(b)["state"] == "failed" and "bus" in status(b)["message"]


# ---- the build itself (the unit's entry point) ---------------------------------------------------------------------------------------
def disc(b, n, built=True):
    p = b.state / "images" / f"vmos-dir-2026121{n}-000000.iso"
    p.write_bytes(b"ISO" * 10)
    (b.state / "images" / (p.name + ".json")).write_text("{}")
    (b.state / "images" / (p.name + ".sha256")).write_text("x  y\n")
    return p


def test_a_good_build_is_recorded_made_readable_and_old_discs_are_pruned(b):
    old = [disc(b, n) for n in range(1, 6)]                                                          # five older discs
    new = b.state / "images" / "vmos-dir-20261219-000000.iso"
    b.build_script(f'echo "==> Installing packages"; echo "lots of output"; echo "==> Packing the disc"\n'
                   f'echo ISO > {new}; echo "{{}}" > {new}.json; echo "x  y" > {new}.sha256; chmod 600 {new} {new}.json {new}.sha256\necho "DONE {new}"\n')
    assert b.dv.cmd_dir_build_run() == 0
    s = status(b)
    assert s["state"] == "done" and s["iso"] == str(new) and s["step"] == "Done"
    assert stat.S_IMODE(new.stat().st_mode) == 0o644 and stat.S_IMODE((b.state / "images").stat().st_mode) == 0o755
    kept = sorted(p.name for p in (b.state / "images").glob("vmos-dir-*.iso"))
    assert len(kept) == 4 and kept[-1] == new.name and old[0].name not in kept and old[1].name not in kept
    assert not (b.state / "images" / (old[0].name + ".json")).exists()                               # the pruned disc leaves nothing behind
    assert "Installing packages" in (b.ops / "dirbuild" / "build.log").read_text()


def test_a_failed_build_says_what_went_wrong(b):
    b.build_script('echo "==> Installing packages"; echo "E: Unable to fetch some archives"; echo "error: no space left on device" >&2; exit 3\n')
    assert b.dv.cmd_dir_build_run() == 1
    s = status(b)
    assert s["state"] == "failed" and "exit 3" in s["message"] and "no space left" in s["message"] and s["iso"] == ""


def test_a_disc_outside_the_discs_folder_is_not_accepted(b):
    elsewhere = b.tmp / "evil.iso"
    b.build_script(f'echo ISO > {elsewhere}; echo "DONE {elsewhere}"\n')
    assert b.dv.cmd_dir_build_run() == 1 and status(b)["state"] == "failed"


def test_a_script_that_claims_success_without_a_disc_fails(b):
    b.build_script('echo "DONE /nonexistent/vmos-dir-x.iso"\n')
    assert b.dv.cmd_dir_build_run() == 1 and status(b)["state"] == "failed"


def test_the_build_script_is_not_run_when_the_tree_is_unsafe(b):
    marker = b.tmp / "ran"
    b.build_script(f"touch {marker}\n")
    b.script.chmod(0o777)
    assert b.dv.cmd_dir_build_run() == 1 and not marker.exists() and status(b)["state"] == "failed"


def test_the_script_runs_with_a_clean_environment(b, monkeypatch):
    monkeypatch.setenv("SECRET_TOKEN", "hunter2")
    out = b.tmp / "env.txt"
    b.build_script(f"env > {out}\nexit 1\n")
    b.dv.cmd_dir_build_run()
    env = out.read_text()
    assert "SECRET_TOKEN" not in env and "hunter2" not in env and f"VMOS_DIR_STATE={b.state}" in env and "LC_ALL=C" in env


def test_the_page_is_kept_informed_while_it_runs(b):
    b.build_script('echo "==> Step one"; sleep 0.5; echo "==> Step two"; sleep 6\nexit 1\n')
    import threading
    t = threading.Thread(target=b.dv.cmd_dir_build_run, daemon=True)
    t.start()
    threading.Event().wait(2)                                               # (the helper's tests make time.sleep a no-op)
    s = status(b)
    assert s["state"] == "running" and s["step"] in ("Step one", "Step two") and "Step" in s["tail"]
    t.join(15)


# ---- the database server's build: "from scratch" is passed to the script, and nothing else of the environment is ---------------------------
@pytest.fixture
def db(b):
    b.dapp, b.dstate = b.tmp / "dbimage", b.tmp / "dbstate"
    b.dapp.mkdir()
    (b.dstate / "images").mkdir(parents=True)
    b.dv.DB_APP, b.dv.DB_STATE = b.dapp, b.dstate
    (b.dapp / "build.sh").write_text("#!/bin/bash\nenv > " + str(b.tmp / "dbenv.txt") + "\nexit 1\n")
    (b.dapp / "build.sh").chmod(0o755)
    return b


def test_a_fresh_build_is_asked_for_only_by_the_database_build_request(db):
    db.request(action="db-build", fresh=True)
    assert db.dv.read_request()["fresh"] is True
    db.request(action="db-build")
    assert "fresh" not in db.dv.read_request()
    db.request(action="db-build", fresh="yes")                                  # only a plain true counts
    assert "fresh" not in db.dv.read_request()
    db.request(action="dir-build", fresh=True)                                  # the directory server's build has no such thing
    assert "fresh" not in db.dv.read_request()


def test_the_unit_is_told_to_build_from_scratch_only_when_asked(db):
    db.request(action="db-build", fresh=True)
    assert db.dv.cmd_run() == 0
    assert "--unit=vmos-dbbuild" in db.srun_log.read_text().split() and "--setenv=VMOS_DB_FRESH=1" in db.srun_log.read_text().split()
    db.srun_log.unlink()
    db.request(action="db-build")
    assert db.dv.cmd_run() == 0 and "VMOS_DB_FRESH" not in db.srun_log.read_text()


def test_the_script_gets_the_fresh_flag_and_still_nothing_else_of_the_environment(db, monkeypatch):
    monkeypatch.setenv("SECRET_TOKEN", "hunter2")
    monkeypatch.setenv("VMOS_DB_FRESH", "1")
    db.dv.cmd_dir_build_run("db")
    env = (db.tmp / "dbenv.txt").read_text()
    assert "VMOS_DB_FRESH=1" in env and "SECRET_TOKEN" not in env and f"VMOS_DB_STATE={db.dstate}" in env
    monkeypatch.delenv("VMOS_DB_FRESH")
    db.dv.cmd_dir_build_run("db")
    assert "VMOS_DB_FRESH" not in (db.tmp / "dbenv.txt").read_text()
    monkeypatch.setenv("VMOS_DB_FRESH", "1")
    (db.app / "build.sh").write_text("#!/bin/bash\nenv > " + str(db.tmp / "direnv.txt") + "\nexit 1\n")
    (db.app / "build.sh").chmod(0o755)
    db.dv.cmd_dir_build_run()                                                  # the directory server's build never gets it
    assert "VMOS_DB_FRESH" not in (db.tmp / "direnv.txt").read_text()
