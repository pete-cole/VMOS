"""The update helper (deploy/devops.py): the only part of the Developers page that runs as root. It is run here as it would be on the server, against a real git checkout and a bare
repository standing in for GitHub, with the installer replaced by a small stand-in script and systemctl by a script that writes down what it was asked.

What is promised: a request is data and nothing else (anything that does not fit the strict patterns is ignored); an update installs exactly the commit that was approved and nothing
else; it never forces anything in the checkout; every outcome ends in a status the page can show; and each version that went live is written down with its description and pictures."""
import http.server
import importlib.util
import json
import os
import stat
import subprocess
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t.invalid", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
PNG = b"\x89PNG\r\n\x1a\n" + b"\1" * 40


def load():
    spec = importlib.util.spec_from_file_location("vmos_devops_under_test", ROOT / "deploy" / "devops.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def git(cwd, *a, check=True):
    r = subprocess.run(["git", *a], cwd=cwd, env=GENV, capture_output=True, text=True)
    assert not check or r.returncode == 0, r.stderr
    return r.stdout.strip()


def manifest(**over):
    m = {"id": "c1", "title": "A clearer Home page", "summary": "Home now says what to do next.", "changes": ["New card", "Clearer heading"], "pages": [{"title": "Home", "route": "home", "shot": "deploy/previews/home.png"}]}
    m.update(over)
    return m


class World:
    def __init__(self, tmp, dv):
        self.tmp, self.dv = tmp, dv
        self.origin, self.co, self.pusher = tmp / "origin.git", tmp / "VMOS", tmp / "pusher"
        subprocess.run(["git", "init", "--bare", "-q", "-b", "main", str(self.origin)], check=True, env=GENV)
        subprocess.run(["git", "clone", "-q", str(self.origin), str(self.pusher)], check=True, env=GENV, capture_output=True)
        git(self.pusher, "checkout", "-q", "-b", "main")
        self.commit("v1", {"vmos/__init__.py": "x = 1\n", "requirements.txt": "fastapi\n", "deploy/install.sh": self.install_script()})
        self.base = git(self.pusher, "rev-parse", "HEAD")
        git(self.pusher, "push", "-q", "origin", "main")
        subprocess.run(["git", "clone", "-q", str(self.origin), str(self.co)], check=True, env=GENV, capture_output=True)
        self.ops, self.live, self.stg, self.vault, self.sdata = tmp / "ops", tmp / "live", tmp / "stg", tmp / "livevault", tmp / "stgdata"
        for d in (self.ops / "request", self.live, self.vault):
            d.mkdir(parents=True)
        (self.vault / "header.json").write_text('{"h":1}')
        (self.vault / "index.enc").write_bytes(b"ENC" * 10)
        (self.vault / "vm-private.dat").write_text("never copied")
        self.sysctl, self.sysctl_log, self.marker = tmp / "systemctl", tmp / "systemctl.log", tmp / "installed.txt"
        self.sysctl.write_text(f'#!/bin/bash\necho "$@" >> {self.sysctl_log}\n[ -n "$FAKE_SYSTEMCTL_FAIL" ] && [ "$2" = "$FAKE_SYSTEMCTL_FAIL" ] && exit 1\nexit 0\n')
        self.sysctl.chmod(0o755)
        for k, v in (("DEVOPS", self.ops), ("LIVE_APP", self.live), ("STAGING_APP", self.stg), ("LIVE_VAULT", self.vault), ("STAGING_DATA", self.sdata), ("STAGING_USER", "no-such-user-xyz"),
                     ("SYSTEMCTL", str(self.sysctl)), ("INSTALL_ARGS", "")):
            setattr(dv, k, v)
        dv.answers = lambda port, want: True
        self.conf = {"checkout": str(self.co), "owner": "root", "origin": "https://github.com/pete-cole/vmos"}
        (self.ops / "conf.json").write_text(json.dumps(self.conf))

    def install_script(self, body="exit 0"):
        return f'#!/bin/bash\necho "1/7  Installing required programs"\necho "2/7  Setting up the vault"\necho "job=$VMOS_DEVOPS_JOB head=$(git -C "$(dirname "$0")/.." rev-parse HEAD)" > {self.tmp}/installed.txt\n{body}\n'

    def commit(self, msg, files, delete=()):
        for p, c in files.items():
            f = self.pusher / p
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(c if isinstance(c, bytes) else c.encode())
        for p in delete:
            (self.pusher / p).unlink()
        git(self.pusher, "add", "-A")
        git(self.pusher, "commit", "-q", "-m", msg)
        return git(self.pusher, "rev-parse", "HEAD")

    def push_main(self, msg="v2", files=None):
        sha = self.commit(msg, files or {"vmos/__init__.py": f"x = '{msg}'\n"})
        git(self.pusher, "push", "-q", "origin", "main")
        return sha

    def request(self, **kw):
        req = {"id": "0123456789ab", "action": "deploy", "expect": "", "kind": "publish", **kw}
        (self.ops / "request" / "req.json").write_text(json.dumps(req))
        return req

    def status(self):
        return json.loads((self.ops / "status.json").read_text())

    def history(self):
        return json.loads((self.ops / "history.json").read_text())["entries"] if (self.ops / "history.json").exists() else []

    def systemctl_calls(self):
        return self.sysctl_log.read_text().splitlines() if self.sysctl_log.exists() else []


@pytest.fixture
def w(tmp_path, monkeypatch):
    dv = load()
    monkeypatch.setattr(dv.time, "sleep", lambda s: None)
    return World(tmp_path, dv)


# ---- what a request may be ----------------------------------------------------------------------------------------------------------------------------------
def test_a_request_is_only_ever_data_checked_against_strict_patterns(w):
    dv = w.dv
    good = w.request(expect="a" * 40, kind="rollback", restored_from="2026-01-02-abc")
    assert dv.read_request() == {"id": good["id"], "action": "deploy", "expect": "a" * 40, "kind": "rollback", "restored_from": "2026-01-02-abc", "version": ""} and not (w.ops / "request" / "req.json").exists()
    assert dv.read_request() is None
    w.request(action="reject")
    assert dv.read_request() == {"id": "0123456789ab", "action": "reject", "expect": "", "kind": "publish", "restored_from": "", "version": ""}
    w.request(action="update-staging")
    assert dv.read_request()["action"] == "update-staging"
    for bad in ({"id": "short"}, {"id": "0123456789ab; rm -rf /"}, {"action": "shell"}, {"expect": "$(reboot)"}, {"expect": "A" * 40}, {"kind": "other"}, {"restored_from": "../../x"}, {"restored_from": "a b"}, {"version": "../../x"}, {"version": "a b"}):
        w.request(**bad)
        assert "bad" in dv.read_request(), bad
        assert not (w.ops / "request" / "req.json").exists()                                                    # a request that is refused is removed, not left to run again
    (w.ops / "request" / "req.json").write_text("{not json")
    assert dv.read_request()["bad"] == "not JSON"
    (w.ops / "request" / "req.json").write_text("[1]")
    assert "bad" in dv.read_request()
    (w.ops / "request" / "req.json").write_text("x" * 5000)
    assert dv.read_request() == {"bad": "too big"} and not (w.ops / "request" / "req.json").exists()


def test_an_unreadable_request_ends_in_a_status_instead_of_silence(w):
    (w.ops / "request" / "req.json").write_text("garbage")
    assert w.dv.cmd_run() == 1
    st = w.status()
    assert st["state"] == "failed" and "not understood" in st["message"]


# ---- updating ---------------------------------------------------------------------------------------------------------------------------------------------------
def test_an_approved_update_pulls_exactly_that_commit_installs_it_and_writes_it_down(w):
    dv = w.dv
    w.push_main("v2", {"vmos/__init__.py": "x = 2\n", "deploy/change.json": json.dumps(manifest()), "deploy/previews/home.png": PNG})
    new = git(w.origin, "rev-parse", "main")
    req = w.request(expect=new)
    assert dv.cmd_run() == 0
    st = w.status()
    assert st["state"] == "done" and st["job"] == req["id"] and all(s["state"] == "done" for s in st["steps"]) and "unlock" in st["message"].lower()
    assert git(w.co, "rev-parse", "HEAD") == new and (w.co / "vmos" / "__init__.py").read_text() == "x = 2\n"
    assert (w.tmp / "installed.txt").read_text() == f"job={req['id']} head={new}\n"                                  # the installer saw the new version and was told which job it belongs to
    ents = w.history()
    assert len(ents) == 1 and ents[0]["commit"] == new and ents[0]["kind"] == "publish" and ents[0]["title"] == "A clearer Home page" and ents[0]["changes"] == ["New card", "Clearer heading"]
    assert ents[0]["tree"] == git(w.co, "rev-parse", "HEAD^{tree}") and ents[0]["shots"] == [{"title": "Home", "route": "home"}]
    assert (w.ops / "history" / ents[0]["id"] / "shot-0.png").read_bytes() == PNG
    log = (w.ops / "log" / f"{req['id']}.log").read_text()
    assert "Installing required programs" in log and "\x1b" not in log
    saved = list((w.ops / "data-backup").iterdir())
    assert len(saved) == 1 and sorted(p.name for p in saved[0].iterdir()) == ["header.json", "index.enc"]        # only the two settings files; never machine data


def test_it_refuses_a_main_that_is_not_the_one_that_was_approved(w):
    dv = w.dv
    w.push_main("v2")
    approved = git(w.origin, "rev-parse", "main")
    w.push_main("v3")                                                                                            # someone pushed again after the approval
    w.request(expect=approved)
    assert dv.cmd_run() == 1
    st = w.status()
    assert st["state"] == "failed" and "not the version you approved" in st["message"] and git(w.co, "rev-parse", "HEAD") == w.base and not (w.tmp / "installed.txt").exists() and w.history() == []


def test_it_never_updates_a_checkout_that_is_on_another_branch_or_has_diverged(w):
    dv = w.dv
    new = w.push_main("v2")
    git(w.co, "checkout", "-q", "-b", "mine")
    w.request(expect=new)
    assert dv.cmd_run() == 1 and "branch" in w.status()["message"] and "mine" in w.status()["message"] and not (w.tmp / "installed.txt").exists()
    git(w.co, "checkout", "-q", "main")
    (w.co / "local.txt").write_text("a change of my own\n")
    git(w.co, "add", "-A")
    git(w.co, "commit", "-q", "-m", "A local commit that is not on GitHub")
    mine = git(w.co, "rev-parse", "HEAD")
    w.request(expect=new)
    assert dv.cmd_run() == 1 and "cannot be brought up to date automatically" in w.status()["message"]
    assert git(w.co, "rev-parse", "HEAD") == mine and (w.co / "local.txt").exists() and not (w.tmp / "installed.txt").exists()           # nothing was thrown away, nothing was installed


def test_a_failed_install_is_reported_with_its_last_lines_and_leaves_no_history(w):
    dv = w.dv
    new = w.push_main("v2", {"deploy/install.sh": w.install_script('echo "apt said no" >&2; exit 3')})
    w.request(expect=new)
    assert dv.cmd_run() == 1
    st = w.status()
    assert st["state"] == "failed" and "installer stopped" in st["message"] and "apt said no" in st["message"] and w.history() == []
    assert [s["state"] for s in st["steps"]].count("failed") == 1


def test_the_checkout_vanishing_or_the_helper_not_being_set_up_is_explained(w):
    dv = w.dv
    (w.ops / "conf.json").unlink()
    w.request()
    assert dv.cmd_run() == 1 and "not been set up" in w.status()["message"]
    (w.ops / "conf.json").write_text(json.dumps({**w.conf, "checkout": str(w.tmp / "gone")}))
    w.request()
    assert dv.cmd_run() == 1 and "not there any more" in w.status()["message"]


def test_going_back_is_written_down_as_such_with_the_old_description_and_pictures(w):
    dv = w.dv
    first = w.push_main("v2", {"deploy/change.json": json.dumps(manifest(title="Original change")), "deploy/previews/home.png": PNG})
    w.request(expect=first)
    assert dv.cmd_run() == 0
    old = w.history()[0]
    restore = w.push_main("v3", {"vmos/__init__.py": "x = 3\n"})
    w.request(expect=restore, id="aaaaaaaaaaaa")
    assert dv.cmd_run() == 0
    # now a rollback to the first version
    tree = git(w.origin, "rev-parse", f"{first}^{{tree}}")
    back = git(w.origin, "commit-tree", tree, "-p", restore, "-m", "Roll back")
    git(w.origin, "update-ref", "refs/heads/main", back)
    w.request(expect=back, id="bbbbbbbbbbbb", kind="rollback", restored_from=old["id"])
    assert dv.cmd_run() == 0
    last = w.history()[-1]
    assert last["kind"] == "rollback" and last["commit"] == back and last["restored_from"] == old["id"] and last["title"].startswith("Rolled back to ") and "Original change" in last["title"]
    assert last["changes"] == old["changes"] and last["shots"] == old["shots"] and (w.ops / "history" / last["id"] / "shot-0.png").read_bytes() == PNG
    assert (w.co / "vmos" / "__init__.py").read_text() == "x = 1\n"                                              # the files really are the first version's (v1's file; v2 did not change it)


def test_a_version_without_a_description_is_described_by_its_commit_messages(w):
    dv = w.dv
    w.push_main("v2")
    w.push_main("v3")
    new = git(w.origin, "rev-parse", "main")
    w.request(expect=new)
    assert dv.cmd_run() == 0
    e = w.history()[-1]
    assert e["title"] == "v3" and e["changes"] == ["v3", "v2"] and e["shots"] == [] and e["summary"] == ""


def test_pictures_that_are_not_pngs_or_are_too_big_or_outside_the_folder_are_not_kept(w):
    dv = w.dv
    man = manifest(pages=[{"title": "Fake", "route": "a", "shot": "deploy/previews/fake.png"}, {"title": "Big", "route": "b", "shot": "deploy/previews/big.png"},
                          {"title": "Out", "route": "c", "shot": "../../etc/passwd"}, {"title": "Good", "route": "d", "shot": "deploy/previews/good.png"}])
    new = w.push_main("v2", {"deploy/change.json": json.dumps(man), "deploy/previews/fake.png": b"<html>", "deploy/previews/big.png": PNG + b"\0" * (dv.SHOT_MAX + 5), "deploy/previews/good.png": PNG})
    w.request(expect=new)
    assert dv.cmd_run() == 0
    e = w.history()[-1]
    assert e["shots"] == [{"title": "Good", "route": "d"}] and [p.name for p in (w.ops / "history" / e["id"]).iterdir()] == ["shot-0.png"]


def test_only_the_newest_six_versions_are_kept_and_the_older_pictures_are_removed(w):
    dv = w.dv
    ids = []
    for i in range(8):
        sha = w.push_main(f"v{i + 2}", {"deploy/change.json": json.dumps(manifest(title=f"T{i}")), "deploy/previews/home.png": PNG, "vmos/__init__.py": f"x = {i + 2}\n"})
        w.request(expect=sha, id=f"{i:012x}")
        assert dv.cmd_run() == 0
        ids.append(w.history()[-1]["id"])
    ents = w.history()
    assert [e["title"] for e in ents] == [f"T{i}" for i in range(2, 8)]
    assert sorted(p.name for p in (w.ops / "history").iterdir()) == sorted(e["id"] for e in ents)
    assert len(list((w.ops / "data-backup").iterdir())) == 5                                                    # the settings copies are limited too


def test_the_same_version_is_never_written_down_twice(w):
    dv = w.dv
    new = w.push_main("v2")
    for jid in ("111111111111", "222222222222"):
        w.request(expect=new, id=jid)
        assert dv.cmd_run() == 0
    assert len(w.history()) == 1


def test_restarting_the_staging_zone_is_a_request_too(w):
    dv = w.dv
    w.request(action="restart-staging", id="111111111111")
    assert dv.cmd_run() == 0
    assert w.status()["job"] == "111111111111" and w.status()["state"] == "done" and w.systemctl_calls() == ["reset-failed vmos-staging", "restart vmos-staging"]


# ---- the Hot Staging Zone ---------------------------------------------------------------------------------------------------------------------------------------
def test_copying_the_live_site_takes_only_the_settings_files_and_marks_the_copy(w):
    dv = w.dv
    (w.live / "VERSION.json").write_text(json.dumps({"commit": w.base}))
    (w.sdata / "vault").mkdir(parents=True)
    (w.sdata / "vault" / "old-machine.dat").write_text("from an earlier copy")
    w.request(action="clone")
    assert dv.cmd_run() == 0
    v = w.sdata / "vault"
    assert sorted(p.name for p in v.iterdir()) == [".cloned", "header.json", "index.enc"]                         # not vm-private.dat, not the earlier copy's files
    assert (v / "index.enc").read_bytes() == b"ENC" * 10 and stat.S_IMODE((v / "index.enc").stat().st_mode) == 0o600 and stat.S_IMODE(v.stat().st_mode) == 0o700
    assert json.loads((v / ".cloned").read_text())["from_commit"] == w.base
    assert json.loads((w.ops / "staging.json").read_text())["from_commit"] == w.base
    assert w.systemctl_calls() == ["stop vmos-staging", "reset-failed vmos-staging", "start vmos-staging"]        # stopped before its files change, started after
    assert w.status()["state"] == "done" and "same volume password" in w.status()["message"]


def test_copying_is_refused_when_the_live_site_has_nothing_to_copy_and_a_failed_start_is_reported(w):
    dv = w.dv
    (w.vault / "index.enc").unlink()
    w.request(action="clone")
    assert dv.cmd_run() == 1 and "nothing to copy" in w.status()["message"] and not w.sdata.exists()
    (w.vault / "index.enc").write_bytes(b"E")
    os.environ["FAKE_SYSTEMCTL_FAIL"] = "vmos-staging"
    try:
        w.request(action="clone")
        assert dv.cmd_run() == 1 and "failed" in w.status()["message"]
    finally:
        del os.environ["FAKE_SYSTEMCTL_FAIL"]


# ---- what the installer calls ---------------------------------------------------------------------------------------------------------------------------------------
def test_install_record_remembers_the_checkout_without_any_credentials_and_starts_the_list(w, monkeypatch):
    dv = w.dv
    git(w.co, "remote", "set-url", "origin", "https://pete:ghp_SECRETTOKEN123@github.com/pete-cole/vmos.git")
    (w.ops / "conf.json").unlink()
    monkeypatch.setattr(dv, "BASELINE", w.base)
    new = w.push_main("v2")
    subprocess.run(["git", "-C", str(w.co), "pull", "-q", "--ff-only", str(w.origin), "main"], env=GENV, check=True, capture_output=True)
    assert dv.cmd_install_record(w.co) == new
    conf = json.loads((w.ops / "conf.json").read_text())
    assert conf["checkout"] == str(w.co.resolve()) and conf["origin"] == "https://github.com/pete-cole/vmos.git" and "SECRET" not in json.dumps(conf)
    v = json.loads((w.live / "VERSION.json").read_text())
    assert v["commit"] == new and v["subject"] == "v2" and v["branch"] == "main" and v["dirty"] is False
    ents = w.history()
    assert [e["kind"] for e in ents] == ["install", "update"] and ents[0]["baseline"] is True and ents[0]["commit"] == w.base and ents[1]["commit"] == new         # the list starts with where it began


def test_install_record_during_a_helper_run_leaves_the_list_to_the_helper_and_notes_local_edits(w, monkeypatch):
    dv = w.dv
    monkeypatch.setenv("VMOS_DEVOPS_JOB", "0123456789ab")
    (w.co / "vmos" / "__init__.py").write_text("x = 'edited by hand'\n")
    dv.cmd_install_record(w.co)
    assert w.history() == [] and json.loads((w.live / "VERSION.json").read_text())["dirty"] is True


def test_the_staging_program_is_built_from_the_preview_only_when_it_carries_on_from_live(w):
    dv = w.dv
    (w.live / "requirements.txt").write_text("fastapi\n")
    # no preview branch yet: it is the same version as live
    out = dv.cmd_stage_build(w.co)
    assert out == {"commit": w.base, "pending": False, "own_venv": False}
    v = json.loads((w.stg / "VERSION.json").read_text())
    assert v["commit"] == w.base and v["branch"] == "main" and v["pending"] is False and (w.stg / "vmos" / "__init__.py").read_text() == "x = 1\n" and (w.stg / "deploy" / "install.sh").exists()
    # a preview on top of live
    git(w.pusher, "checkout", "-q", "-b", "staging")
    prev = w.commit("preview", {"vmos/__init__.py": "x = 'preview'\n", "requirements.txt": "fastapi\nnewlib\n"})
    git(w.pusher, "push", "-q", "origin", "staging")
    (w.stg / "venv").mkdir()
    (w.stg / "venv" / "keep.txt").write_text("the zone's own packages")
    out = dv.cmd_stage_build(w.co)
    assert out == {"commit": prev, "pending": True, "own_venv": True}                                            # needs its own packages: they are kept between builds
    assert json.loads((w.stg / "VERSION.json").read_text())["pending"] is True and (w.stg / "vmos" / "__init__.py").read_text() == "x = 'preview'\n" and (w.stg / "venv" / "keep.txt").exists()
    assert not (w.stg.with_name(w.stg.name + ".new")).exists() and not (w.stg.with_name(w.stg.name + ".old")).exists()
    # a preview that does not carry on from what is installed live is ignored (it would be built on something else)
    git(w.pusher, "checkout", "-q", "--orphan", "other")
    git(w.pusher, "rm", "-rq", "--cached", ".")
    other = w.commit("unrelated", {"vmos/__init__.py": "x = 'unrelated'\n"})
    git(w.pusher, "push", "-q", "-f", "origin", "other:staging")
    out = dv.cmd_stage_build(w.co)
    assert out["commit"] == w.base and out["pending"] is False and other != out["commit"]


# ---- rejecting a preview ---------------------------------------------------------------------------------------------------------------------------------------
def push_preview(w, text="preview"):
    git(w.pusher, "checkout", "-q", "-B", "staging", "main")
    sha = w.commit("preview", {"vmos/__init__.py": f"x = '{text}'\n"})
    git(w.pusher, "push", "-q", "-f", "origin", "staging")
    git(w.pusher, "checkout", "-q", "main")
    return sha


def delete_preview(w):
    git(w.pusher, "push", "-q", "origin", "--delete", "staging")


def start_zone(w):
    """The Hot Staging Zone as it is when a preview is showing in it and it has been given a copy of the live site."""
    (w.live / "requirements.txt").write_text("fastapi\n")
    (w.sdata / "vault").mkdir(parents=True)
    (w.sdata / "vault" / "header.json").write_text("{}")
    prev = push_preview(w)
    assert w.dv.cmd_stage_build(w.co)["commit"] == prev
    assert (w.stg / "vmos" / "__init__.py").read_text() == "x = 'preview'\n"
    return prev


def test_a_rejected_preview_is_forgotten_and_the_staging_zone_becomes_a_copy_of_the_live_version(w):
    dv = w.dv
    start_zone(w)
    delete_preview(w)                                                                                                  # what the Developers page did on GitHub
    w.request(action="reject", id="111111111111")
    assert dv.cmd_run() == 0
    st = w.status()
    assert st["state"] == "done" and st["action"] == "reject" and all(s["state"] == "done" for s in st["steps"]) and "copy of the live version" in st["message"]
    v = json.loads((w.stg / "VERSION.json").read_text())
    assert v["commit"] == w.base and v["pending"] is False and (w.stg / "vmos" / "__init__.py").read_text() == "x = 1\n"          # the rejected code is gone from it
    run = w.stg / "run.sh"
    assert run.read_text() == f"#!/bin/sh\nexec {w.live}/venv/bin/python -m vmos serve\n" and os.access(run, os.X_OK)         # building replaces the folder: the start-up script is put back
    assert git(w.co, "rev-parse", "--verify", "--quiet", "origin/staging", check=False) == ""                          # this server's own copy of the branch is gone too
    assert w.systemctl_calls() == ["reset-failed vmos-staging", "restart vmos-staging"]
    assert not w.marker.exists() and not (w.live / "VERSION.json").exists() and git(w.co, "rev-parse", "HEAD") == w.base          # the live site and its folder were not touched


def test_rejecting_when_the_zone_was_never_started_only_rebuilds_it(w):
    dv = w.dv
    (w.live / "requirements.txt").write_text("fastapi\n")
    push_preview(w)
    dv.cmd_stage_build(w.co)
    delete_preview(w)
    w.request(action="reject", id="111111111111")
    assert dv.cmd_run() == 0
    assert w.systemctl_calls() == [] and w.status()["state"] == "done" and "Copy the live site into it" in w.status()["message"]
    assert json.loads((w.stg / "VERSION.json").read_text())["pending"] is False


def test_a_preview_deleted_by_hand_on_github_also_goes_when_the_update_command_next_builds_the_zone(w):
    dv = w.dv
    start_zone(w)
    delete_preview(w)
    out = dv.cmd_stage_build(w.co)                                                                                     # what the installer runs: it must not keep a branch GitHub no longer has
    assert out["pending"] is False and out["commit"] == w.base


def test_a_newer_preview_that_arrived_after_the_rejection_is_not_reset_over(w):
    dv = w.dv
    start_zone(w)
    delete_preview(w)
    newer = push_preview(w, "newer")
    w.request(action="reject", id="111111111111")
    assert dv.cmd_run() == 1
    st = w.status()
    assert st["state"] == "failed" and "preview waiting again" in st["message"] and "update command" in st["message"]
    assert (w.stg / "vmos" / "__init__.py").read_text() == "x = 'preview'\n" and w.systemctl_calls() == [] and newer


def test_rejecting_without_a_way_to_reach_github_leaves_the_zone_alone_and_says_how_to_finish(w):
    dv = w.dv
    start_zone(w)
    git(w.co, "remote", "set-url", "origin", str(w.tmp / "nowhere.git"))
    w.request(action="reject", id="111111111111")
    assert dv.cmd_run() == 1
    st = w.status()
    assert st["state"] == "failed" and "could not reach GitHub" in st["message"] and "install.sh --lan" in st["message"]
    assert (w.stg / "vmos" / "__init__.py").read_text() == "x = 'preview'\n" and w.systemctl_calls() == []


# ---- the "Update the Hot Staging Zone" button -------------------------------------------------------------------------------------------------------------------
def test_updating_the_zone_builds_the_waiting_preview_into_it_and_restarts_it_without_touching_the_live_site(w):
    dv = w.dv
    (w.live / "requirements.txt").write_text("fastapi\n")
    (w.sdata / "vault").mkdir(parents=True)
    (w.sdata / "vault" / "header.json").write_text("{}")
    dv.cmd_stage_build(w.co)                                                                                           # the zone as the last update command left it: a copy of the live version
    assert (w.stg / "vmos" / "__init__.py").read_text() == "x = 1\n"
    prev = push_preview(w, "fresh")                                                                                    # Claude sends a preview afterwards; the server has not heard of it yet
    assert git(w.co, "rev-parse", "--verify", "--quiet", "origin/staging", check=False) == ""
    w.request(action="update-staging", id="222222222222")
    assert dv.cmd_run() == 0
    st = w.status()
    assert st["state"] == "done" and st["action"] == "update-staging" and [s["title"] for s in st["steps"]] == ["Getting the latest changes from GitHub", "Building the changes into the Hot Staging Zone", "Restarting the Hot Staging Zone"]
    assert all(s["state"] == "done" for s in st["steps"]) and prev[:7] in st["message"] and "now showing the changes waiting for you" in st["message"]
    v = json.loads((w.stg / "VERSION.json").read_text())
    assert v["commit"] == prev and v["pending"] is True and (w.stg / "vmos" / "__init__.py").read_text() == "x = 'fresh'\n"
    assert (w.stg / "run.sh").read_text() == f"#!/bin/sh\nexec {w.live}/venv/bin/python -m vmos serve\n" and os.access(w.stg / "run.sh", os.X_OK)
    assert w.systemctl_calls() == ["reset-failed vmos-staging", "restart vmos-staging"]                                # only the zone restarted
    assert not w.marker.exists() and not (w.live / "VERSION.json").exists() and git(w.co, "rev-parse", "HEAD") == w.base          # the live site and its folder were not touched


def test_updating_the_zone_when_nothing_waits_makes_it_a_copy_of_the_live_version(w):
    dv = w.dv
    start_zone(w)                                                                                                      # a preview is showing...
    delete_preview(w)                                                                                                  # ...and has since been deleted on GitHub
    w.request(action="update-staging", id="222222222222")
    assert dv.cmd_run() == 0
    st = w.status()
    assert st["state"] == "done" and "Nothing new is waiting" in st["message"]
    assert json.loads((w.stg / "VERSION.json").read_text())["pending"] is False and (w.stg / "vmos" / "__init__.py").read_text() == "x = 1\n"


def test_updating_a_zone_that_was_never_started_builds_it_and_says_how_to_start_it(w):
    dv = w.dv
    (w.live / "requirements.txt").write_text("fastapi\n")
    push_preview(w)
    w.request(action="update-staging", id="222222222222")
    assert dv.cmd_run() == 0
    st = w.status()
    assert st["state"] == "done" and w.systemctl_calls() == [] and "Copy the live site into it" in st["message"] and "now showing the changes" in st["message"]
    assert (w.stg / "vmos" / "__init__.py").read_text() == "x = 'preview'\n"


def test_updating_the_zone_says_when_the_preview_needs_more_than_the_button_can_do(w):
    dv = w.dv
    (w.live / "requirements.txt").write_text("fastapi\n")
    (w.sdata / "vault").mkdir(parents=True)
    (w.sdata / "vault" / "header.json").write_text("{}")
    git(w.pusher, "checkout", "-q", "-B", "staging", "main")
    w.commit("preview", {"vmos/__init__.py": "x = 2\n", "requirements.txt": "fastapi\nnewlib\n", "deploy/install.sh": "#!/bin/sh\necho new\n", "deploy/change.json": "{}\n", "deploy/previews/a.png": "png"})
    git(w.pusher, "push", "-q", "-f", "origin", "staging")
    git(w.pusher, "checkout", "-q", "main")
    w.request(action="update-staging", id="222222222222")
    assert dv.cmd_run() == 0
    m = w.status()["message"]
    assert "different Python packages" in m and "installer's own files" in m                                          # told, rather than left to find out when something does not work


def test_a_preview_that_changes_only_its_own_description_and_pictures_does_not_claim_to_change_the_installer(w):
    dv = w.dv
    (w.live / "requirements.txt").write_text("fastapi\n")
    git(w.pusher, "checkout", "-q", "-B", "staging", "main")
    w.commit("preview", {"vmos/__init__.py": "x = 3\n", "deploy/change.json": "{}\n", "deploy/previews/a.png": "png"})
    git(w.pusher, "push", "-q", "-f", "origin", "staging")
    git(w.pusher, "checkout", "-q", "main")
    w.request(action="update-staging", id="222222222222")
    assert dv.cmd_run() == 0
    assert "installer" not in w.status()["message"] and "packages" not in w.status()["message"]


def test_updating_the_zone_without_a_way_to_reach_github_leaves_it_alone(w):
    dv = w.dv
    start_zone(w)
    git(w.co, "remote", "set-url", "origin", str(w.tmp / "nowhere.git"))
    w.request(action="update-staging", id="222222222222")
    assert dv.cmd_run() == 1
    st = w.status()
    assert st["state"] == "failed" and "could not reach GitHub" in st["message"]
    assert (w.stg / "vmos" / "__init__.py").read_text() == "x = 'preview'\n" and w.systemctl_calls() == []


def test_a_zone_that_will_not_restart_after_an_update_is_reported(w, monkeypatch):
    dv = w.dv
    start_zone(w)
    monkeypatch.setenv("FAKE_SYSTEMCTL_FAIL", "vmos-staging")
    w.request(action="update-staging", id="222222222222")
    assert dv.cmd_run() == 1 and w.status()["state"] == "failed" and "systemctl" in w.status()["message"]


def test_a_zone_that_will_not_restart_is_reported(w, monkeypatch):
    dv = w.dv
    start_zone(w)
    delete_preview(w)
    monkeypatch.setenv("FAKE_SYSTEMCTL_FAIL", "vmos-staging")
    w.request(action="reject", id="111111111111")
    assert dv.cmd_run() == 1 and w.status()["state"] == "failed" and "systemctl" in w.status()["message"]


# ---- is the site back? -------------------------------------------------------------------------------------------------------------------------------------------------
def test_the_site_counts_as_back_only_when_it_reports_the_expected_version(w, monkeypatch):
    dv = load()
    want = "c" * 40

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = json.dumps({"build": {"commit": want}}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        assert dv.answers(port, want) is True and dv.answers(port, "d" * 40) is False and dv.answers(port, "") is True
    finally:
        srv.shutdown()
    assert dv.answers(1, want) is False                                                                          # nothing is listening


# ---- the configuration file: the two things only root can do -------------------------------------------------------------------------------------------------
PEM_C = b"-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n"
PEM_K = b"-----BEGIN PRIVATE KEY-----\nMIIEfake\n-----END PRIVATE KEY-----\n"
CERTS = {"ca.pem": PEM_C, "ca.key": PEM_K, "cert.pem": PEM_C + b"leaf\n", "key.pem": PEM_K + b"leaf\n"}


@pytest.fixture
def tlsw(w, tmp_path):
    dv = w.dv
    dv.TLS_DIR = tmp_path / "etc" / "tls"
    dv.SERVICE_USER = "no-such-user-xyz"
    dv.TLS_DIR.mkdir(parents=True)
    w.tls = dv.TLS_DIR
    return w


def test_the_two_configuration_actions_are_requests_like_the_others(w):
    dv = w.dv
    for a in ("config-read", "config-write"):
        w.request(action=a)
        assert dv.read_request()["action"] == a


def test_reading_the_certificate_copies_only_real_pem_files_for_the_web_program_to_pick_up(tlsw):
    w, dv = tlsw, tlsw.dv
    for n, v in CERTS.items():
        (w.tls / n).write_bytes(v)
    (w.tls / "key.pem").write_bytes(b"not a key")                                                              # not a key: left out
    (w.tls / "ca.pem").unlink()
    (w.tls / "ca.pem").symlink_to("/etc/passwd")                                                               # a link: never followed
    w.request(action="config-read", id="aaaaaaaaaaaa")
    assert dv.cmd_run() == 0
    out = w.ops / "request" / "config-read"
    assert sorted(p.name for p in out.iterdir()) == ["ca.key", "cert.pem"]
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in out.iterdir()) and (out / "ca.key").read_bytes() == PEM_K
    s = w.status()
    assert s["state"] == "done" and s["job"] == "aaaaaaaaaaaa" and "2 certificate files" in s["message"]
    assert w.systemctl_calls() == []                                                                          # nothing is restarted to read


def test_writing_the_certificate_installs_it_keeps_the_old_one_and_restarts_vmos(tlsw):
    w, dv = tlsw, tlsw.dv
    (w.tls / "cert.pem").write_bytes(b"-----BEGIN CERTIFICATE-----\nOLD\n")
    (w.tls / "key.pem").write_bytes(b"-----BEGIN PRIVATE KEY-----\nOLD\n")
    stage = w.ops / "request" / "config-write" / "tls"
    stage.mkdir(parents=True)
    for n, v in CERTS.items():
        (stage / n).write_bytes(v)
    (stage / "key.pem").write_bytes(b"junk")                                                                   # refused, so the old key.pem stays
    (stage / "extra.pem").write_bytes(PEM_C)                                                                   # not one of the four names: ignored
    w.request(action="config-write", id="bbbbbbbbbbbb")
    assert dv.cmd_run() == 0
    assert (w.tls / "ca.key").read_bytes() == PEM_K and (w.tls / "cert.pem").read_bytes() == CERTS["cert.pem"] and (w.tls / "key.pem").read_bytes().endswith(b"OLD\n")
    assert stat.S_IMODE((w.tls / "ca.key").stat().st_mode) == 0o600 and stat.S_IMODE((w.tls / "cert.pem").stat().st_mode) == 0o640 and not (w.tls / "extra.pem").exists()
    old = list(w.tls.parent.glob("tls.old-*"))
    assert len(old) == 1 and (old[0] / "cert.pem").read_bytes().endswith(b"OLD\n") and stat.S_IMODE(old[0].stat().st_mode) == 0o700
    assert not (w.ops / "request" / "config-write").exists()                                                  # what was handed over is removed
    assert w.systemctl_calls() == ["reset-failed vmos", "restart vmos"]
    s = w.status()
    assert s["state"] == "done" and "with its certificate" in s["message"] and "volume password" in s["message"]
    assert [x["state"] for x in s["steps"]] == ["done", "done", "done"]


def test_writing_a_configuration_with_no_certificate_leaves_this_servers_own_and_still_restarts(tlsw):
    w, dv = tlsw, tlsw.dv
    (w.tls / "cert.pem").write_bytes(PEM_C)
    w.request(action="config-write", id="cccccccccccc")
    assert dv.cmd_run() == 0
    assert (w.tls / "cert.pem").read_bytes() == PEM_C and not list(w.tls.parent.glob("tls.old-*")) and w.systemctl_calls() == ["reset-failed vmos", "restart vmos"]
    assert "keeps its own" in w.status()["message"]


def test_a_restart_that_fails_is_reported_not_hidden(tlsw):
    w, dv = tlsw, tlsw.dv
    w.request(action="config-write", id="dddddddddddd")
    os.environ["FAKE_SYSTEMCTL_FAIL"] = "vmos"
    try:
        assert dv.cmd_run() == 1
    finally:
        del os.environ["FAKE_SYSTEMCTL_FAIL"]
    assert w.status()["state"] == "failed" and "restart" in w.status()["message"]


def test_a_version_can_be_deleted_from_the_list_but_not_the_live_one_or_where_the_page_began(w):
    def entry(i, **kw):
        return {"id": f"v{i}", "at": 1_900_000 + i, "kind": "publish", "commit": f"{i:040x}", "tree": f"{i + 100:040x}", "title": f"Version {i}", "summary": "", "changes": [], "shots": [], "baseline": False, **kw}
    (w.ops / "history.json").write_text(json.dumps({"entries": [entry(0, baseline=True), entry(1), entry(2), entry(3)]}))
    for i in (0, 1, 2, 3):
        (w.ops / "history" / f"v{i}").mkdir(parents=True)
        (w.ops / "history" / f"v{i}" / "shot-0.png").write_bytes(b"png")
    w.request(action="forget-version", version="v2")
    assert w.dv.cmd_run() == 0 and w.status()["state"] == "done" and "deleted" in w.status()["message"]
    assert [e["id"] for e in w.history()] == ["v0", "v1", "v3"]                                          # gone from the list, the others in order
    assert not (w.ops / "history" / "v2").exists() and (w.ops / "history" / "v1" / "shot-0.png").exists()   # its pictures went with it, nobody else's did
    for vid, why in (("v3", "live version cannot"), ("v0", "began"), ("v9", "no longer in the list")):
        w.request(action="forget-version", version=vid)
        assert w.dv.cmd_run() == 1 and w.status()["state"] == "failed" and why in w.status()["message"], vid
        assert [e["id"] for e in w.history()] == ["v0", "v1", "v3"]                                      # nothing else was touched
    w.request(action="forget-version")                                                                    # no version named
    assert w.dv.cmd_run() == 1 and "no longer in the list" in w.status()["message"]



def test_a_host_security_update_request_keeps_only_valid_non_kernel_package_names(w):
    dv = w.dv
    w.request(action="host-security-update", packages=["openssl", "libc6", "bad name", "linux-image-generic", "curl", "BadCaps", "", "openssl"])
    r = dv.read_request()
    assert r["action"] == "host-security-update"
    assert r["packages"] == ["curl", "libc6", "openssl"]                 # sorted, deduped; the space, the kernel, the capitals and the empty are all dropped
    w.request(action="host-security-update", packages="notalist")
    assert dv.read_request()["bad"] == "bad packages"
    w.request(action="host-security-update")                            # no packages field at all
    assert dv.read_request()["bad"] == "bad packages"
