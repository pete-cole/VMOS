"""The Developers page's server side, with real git: a bare repository stands in for GitHub, and the rest (the mirror, the review, publish, rollback, the key, the gate) is the real code.

What is promised: nothing reaches "main" except the exact commit that was reviewed and approved; main only ever moves forward (never forced); a rollback keeps history; the GitHub key is
never shown or logged after it is made; nothing here works without the administrator's password; and the Hot Staging Zone itself can neither publish nor roll back."""
import base64
import dataclasses
import hashlib
import json
import os
import shutil
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from test_portal import FakeRuntime
from vmos import dev as devmod
from vmos.api import create_app
from vmos.core import VMOS
from vmos.dev import GITHUB_HOSTKEY, GITHUB_HOSTKEY_FPR, Dev, DevError, parse_manifest, parse_remote

H = {"X-VMOS": "1"}
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 64
GENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t.invalid", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}


def git(cwd, *a):
    r = subprocess.run(["git", *a], cwd=cwd, env=GENV, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def manifest(**over):
    m = {"id": "demo-1", "title": "Better Home page", "summary": "The Home page now shows what to do next.", "changes": ["A new card on Home", "A clearer heading"],
         "pages": [{"title": "Home", "route": "home", "shot": "deploy/previews/home.png"}]}
    m.update(over)
    return m


class Repo:
    """origin.git (GitHub), plus a work clone to make commits in. main = c0..c4; staging = one commit on top of c4 with a description and a picture."""

    def __init__(self, root):
        self.root, self.origin, self.work = root, root / "origin.git", root / "work"
        subprocess.run(["git", "init", "--bare", "-q", "-b", "main", str(self.origin)], check=True, env=GENV)
        subprocess.run(["git", "clone", "-q", str(self.origin), str(self.work)], check=True, env=GENV, capture_output=True)
        git(self.work, "checkout", "-q", "-b", "main")
        self.main = []
        for i in range(5):
            (self.work / "vmos").mkdir(exist_ok=True)
            (self.work / "vmos" / "app.txt").write_text(f"v{i}\n")
            (self.work / f"vmos/only{i}.txt").write_text("x\n")
            git(self.work, "add", "-A")
            git(self.work, "commit", "-q", "-m", f"Version {i}")
            self.main.append(git(self.work, "rev-parse", "HEAD"))
        git(self.work, "push", "-q", "origin", "main")
        self.staging = self.make_staging()

    def make_staging(self, on="main", name="staging", man=None, shot=PNG):
        git(self.work, "checkout", "-q", "-B", name, self.rev(on))
        (self.work / "vmos" / "app.txt").write_text("preview\n")
        (self.work / "deploy" / "previews").mkdir(parents=True, exist_ok=True)
        (self.work / "deploy" / "change.json").write_text(json.dumps(man or manifest()))
        (self.work / "deploy" / "previews" / "home.png").write_bytes(shot)
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "Preview: better Home page")
        sha = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", "-q", "-f", "origin", f"{name}:{name}")
        git(self.work, "checkout", "-q", "main")
        return sha

    def rev(self, ref):
        return git(self.origin, "rev-parse", ref) if ref in ("main", "staging") else ref

    def tree(self, ref):
        return git(self.origin, "rev-parse", f"{ref}^{{tree}}")

    def file(self, ref, path):
        return git(self.origin, "show", f"{ref}:{path}")


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path / "gh")


def free_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def world(cfg, repo, tmp_path):
    """A real vault and program, a Developers module that talks to the local "GitHub", and the folders the installer would have made."""
    ops, live, stg = tmp_path / "ops", tmp_path / "live", tmp_path / "stg"
    for d in (ops / "request", live, stg):
        d.mkdir(parents=True)
    c = dataclasses.replace(cfg, dev_dir=tmp_path / "dev", devops_dir=ops, live_app=live, staging_app=stg, staging_port=free_port())
    (ops / "conf.json").write_text(json.dumps({"checkout": str(repo.work), "origin": "https://github.com/pete-cole/vmos.git", "fetch_url": str(repo.origin), "push_url": str(repo.origin)}))
    core = VMOS(c, runtime=FakeRuntime(c))
    core.init(VOL, ADM)
    clock = {"t": 2_000_000.0}
    d = Dev(core, now=lambda: clock["t"])
    w = type("W", (), {})()
    w.core, w.dev, w.repo, w.cfg, w.ops, w.clock = core, d, repo, c, ops, clock

    def installed(live_sha=None, staging_sha=None):
        for app, sha in ((live, live_sha), (stg, staging_sha)):
            if sha:
                (app / "VERSION.json").write_text(json.dumps({"commit": sha, "subject": "x", "at": 1, "branch": "main"}))
    w.installed = installed
    installed(repo.main[4], repo.staging)
    yield w
    try:
        core.lock()
    except Exception:
        pass


def request(w):
    p = w.ops / "request" / "req.json"
    return json.loads(p.read_text()) if p.exists() else None


def history(w, current=4, extra=None):
    """The record the helper keeps: one entry per deployed version, main's five versions here, newest last."""
    ents = []
    for i, sha in enumerate(w.repo.main):
        ents.append({"id": f"h{i}", "at": 1_900_000 + i * 1000, "kind": "publish", "commit": sha, "tree": w.repo.tree(sha), "title": f"Version {i}", "summary": f"What version {i} did",
                     "changes": [f"Change {i}a", f"Change {i}b"], "shots": [{"title": "Home", "route": "home"}] if i else [], "baseline": i == 0})
    ents = ents[: current + 1]
    (w.ops / "history.json").write_text(json.dumps({"entries": ents + (extra or [])}))
    return ents


# ---- the description of a change ----------------------------------------------------------------------------------------------------------------------
def test_the_description_of_a_change_is_read_safely():
    m, why = parse_manifest(json.dumps(manifest(pages=[{"title": "Home", "route": "home", "shot": "deploy/previews/home.png"}] * 6)))
    assert why == "" and m["id"] == "demo-1" and len(m["pages"]) == 4                                             # no more than four pictures
    m, _ = parse_manifest(json.dumps(manifest(pages=[{"title": "Evil", "route": "x", "shot": "../../etc/passwd"}, {"title": "Odd", "route": "a b?c", "shot": ""}, "junk"])))
    assert [p["title"] for p in m["pages"]] == ["Odd"] and m["pages"][0]["route"] == ""                            # a picture outside deploy/previews is dropped; a odd route is blanked
    assert parse_manifest("not json")[0] is None and parse_manifest("[1]")[0] is None and parse_manifest(json.dumps({"title": "no id"}))[0] is None
    assert parse_manifest(json.dumps(manifest(id="a/b")))[0] is None
    m, _ = parse_manifest(json.dumps(manifest(title="T" * 500, changes=["ok", 5, "x" * 900, "  "])))
    assert len(m["title"]) == 120 and m["changes"][0] == "ok" and len(m["changes"][1]) == 300 and len(m["changes"]) == 2


def test_only_github_addresses_are_understood_and_the_pinned_host_key_is_githubs():
    for u in ("https://github.com/pete-cole/vmos", "https://github.com/pete-cole/vmos.git", "git@github.com:pete-cole/vmos.git", "https://user:tok@github.com/pete-cole/vmos.git"):
        assert parse_remote(u) == ("pete-cole", "vmos"), u
    for u in ("https://evil.example/pete-cole/vmos", "https://github.com.evil.example/a/b", "/tmp/repo", "", "https://github.com/a/b/c"):
        assert parse_remote(u) is None, u
    blob = base64.b64decode(GITHUB_HOSTKEY.split()[2])
    assert GITHUB_HOSTKEY.startswith("github.com ssh-ed25519 ") and "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=") == GITHUB_HOSTKEY_FPR


# ---- the gate -------------------------------------------------------------------------------------------------------------------------------------
def test_the_page_needs_the_admin_password_and_closes_after_twenty_idle_minutes(world):
    d, clock = world.dev, world.clock
    assert not d.ok("tok")
    with pytest.raises(Exception):
        d.enter("tok", "not-the-password")
    assert not d.ok("tok")
    with pytest.raises(Exception):
        d.enter("tok", VOL)                                                                                          # the volume password is not the admin password
    d.enter("tok", ADM)
    assert d.ok("tok") and not d.ok("other")
    clock["t"] += 1100
    assert d.ok("tok")                                                                                               # using it keeps it open
    clock["t"] += 1100
    assert d.ok("tok")
    clock["t"] += 1300
    assert not d.ok("tok")                                                                                           # idle for more than 20 minutes
    d.enter("tok", ADM)
    d.leave("tok")
    assert not d.ok("tok")


# ---- what is waiting ----------------------------------------------------------------------------------------------------------------------------------
def test_what_is_waiting_is_described_with_its_commits_files_and_pages(world):
    d, r = world.dev, world.repo
    assert d.sync()["error"] == ""
    p = d.pending()
    assert p["state"] == "ready" and p["sha"] == r.staging and p["main"] == r.main[4]
    assert p["title"] == "Better Home page" and p["summary"].startswith("The Home page") and p["changes"] == ["A new card on Home", "A clearer heading"]
    assert [c["subject"] for c in p["commits"]] == ["Preview: better Home page"]
    paths = {f["path"]: f for f in p["files"]}
    assert set(paths) == {"vmos/app.txt", "deploy/change.json", "deploy/previews/home.png"} and paths["deploy/previews/home.png"]["added"] is None            # a picture is binary
    assert p["pages"] == [{"title": "Home", "route": "home", "shot": True, "n": 0}] and p["added"] >= 2
    assert d.pending_shot(0, p["sha"]) == PNG


def test_without_a_description_the_commit_messages_stand_in(world):
    r = world.repo
    sha = r.make_staging(man={"nope": 1})
    world.dev.sync()
    p = world.dev.pending()
    assert p["state"] == "ready" and p["sha"] == sha and p["title"] == "Preview: better Home page" and p["changes"] == ["Preview: better Home page"] and "id" in p["manifest_error"]


def test_nothing_waits_when_staging_is_already_live_or_missing(world):
    d, r = world.dev, world.repo
    git(r.work, "push", "-q", "origin", f"{r.staging}:refs/heads/main")                                              # main caught up with staging
    d.sync()
    assert d.pending()["state"] == "none"
    git(r.work, "push", "-q", "origin", "--delete", "staging")
    d.sync()
    assert d.pending()["state"] == "none" and not d._rev("refs/remotes/origin/staging")


def test_a_preview_built_on_an_older_main_is_called_stale_and_cannot_be_published(world):
    d, r = world.dev, world.repo
    git(r.work, "checkout", "-q", "main")
    (r.work / "vmos" / "later.txt").write_text("later\n")
    git(r.work, "add", "-A")
    git(r.work, "commit", "-q", "-m", "Someone changed main")
    git(r.work, "push", "-q", "origin", "main")
    d.sync()
    p = d.pending()
    assert p["state"] == "stale" and "older version" in p["message"]
    world.installed(live_sha=git(r.work, "rev-parse", "HEAD"))
    with pytest.raises(DevError, match="not the one you reviewed"):
        d.publish(r.staging, True)


def test_pictures_are_only_served_for_real_png_files_of_a_known_preview(world):
    d, r = world.dev, world.repo
    d.sync()
    with pytest.raises(DevError):
        d.pending_shot(0, "not-a-sha")
    with pytest.raises(DevError):
        d.pending_shot(3, r.staging)                                                                                 # there is no fourth page
    with pytest.raises(DevError):
        d.pending_shot(0, "0" * 40)                                                                                  # a commit that does not exist
    bad = r.make_staging(name="staging", shot=b"<html>not a picture</html>")
    d.sync()
    with pytest.raises(DevError):
        d.pending_shot(0, bad)
    big = r.make_staging(name="staging", shot=PNG + b"\0" * (devmod.SHOT_MAX + 10))
    d.sync()
    with pytest.raises(DevError):
        d.pending_shot(0, big)


# ---- publishing ---------------------------------------------------------------------------------------------------------------------------------------
def test_publish_moves_main_to_exactly_the_reviewed_commit_and_asks_the_helper_to_update(world):
    d, r = world.dev, world.repo
    before = r.rev("main")
    out = d.publish(r.staging, True)
    assert out["sha"] == r.staging and r.rev("main") == r.staging and git(r.origin, "merge-base", "--is-ancestor", before, "main") == ""      # moved forward, history kept
    q = request(world)
    assert q["action"] == "deploy" and q["expect"] == r.staging and q["kind"] == "publish" and q["id"] == out["job"]
    assert [e for e in world.core.audit.read(50) if str(e.get("event", e.get("ev", ""))).startswith("dev.")][-1:] and "dev.publish" in json.dumps(world.core.audit.read(50))


def test_publish_needs_the_tick_and_the_exact_reviewed_commit(world):
    d, r = world.dev, world.repo
    with pytest.raises(DevError, match="Tick the box"):
        d.publish(r.staging, False)
    with pytest.raises(DevError, match="Not a known preview"):
        d.publish("zzz", True)
    with pytest.raises(DevError, match="not the one you reviewed"):
        d.publish(r.main[3], True)                                                                                   # some other commit
    other = r.make_staging(name="staging", man=manifest(title="Changed after you looked"))                          # Claude pushed again after the review
    with pytest.raises(DevError, match="not the one you reviewed"):
        d.publish(r.staging, True)
    assert r.rev("main") == r.main[4] and request(world) is None                                                    # nothing moved, nothing was asked
    assert other != r.staging


def test_publish_is_refused_until_the_preview_has_been_looked_at_in_the_staging_zone(world):
    d, r = world.dev, world.repo
    world.installed(staging_sha=r.main[4])                                                                           # the zone still shows the old version
    with pytest.raises(DevError, match="not showing these changes"):
        d.publish(r.staging, True)
    (world.cfg.staging_app / "VERSION.json").unlink()
    with pytest.raises(DevError, match="not showing these changes"):
        d.publish(r.staging, True)
    assert r.rev("main") == r.main[4]


def test_publish_is_refused_when_the_live_site_is_behind_main(world):
    d, r = world.dev, world.repo
    world.installed(live_sha=r.main[2])
    with pytest.raises(DevError, match="latest version of GitHub"):
        d.publish(r.staging, True)
    assert r.rev("main") == r.main[4]


def test_publish_waits_while_a_machine_is_awake_or_work_is_in_flight(world):
    d, r, core = world.dev, world.repo, world.core
    vm = core.create_vm("Desk", 0.01, 256, 1)
    core.runtime.vm = vm["id"]
    with pytest.raises(DevError, match="Desk.*running"):
        d.publish(r.staging, True)
    assert d.blockers()[0].startswith("“Desk”")
    assert d.state()["running"] == [{"id": vm["id"], "name": "Desk"}]                                        # the page offers to shut these down
    assert isinstance(d.state()["staging"]["addresses"], list)                                                 # the server's own addresses, for the Hot Staging Zone link
    with pytest.raises(DevError, match="running"):
        d.clone_staging()
    core.runtime.vm = None
    assert d.blockers() == [] and d.state()["running"] == []
    assert r.rev("main") == r.main[4] and request(world) is None
    d.publish(r.staging, True)


def test_publish_does_not_overwrite_a_main_that_moved_while_it_was_open(world):
    d, r = world.dev, world.repo
    d.sync()
    # GitHub's main moves between the check and the push: the push is a plain one, so GitHub refuses it
    calls = []
    real = d._git

    def sneaky(*a, **k):
        if a and a[0] == "push" and not calls:
            calls.append(1)
            git(r.work, "checkout", "-q", "main")
            (r.work / "vmos" / "sneaky.txt").write_text("s\n")
            git(r.work, "add", "-A")
            git(r.work, "commit", "-q", "-m", "A different push")
            git(r.work, "push", "-q", "origin", "main")
        return real(*a, **k)
    d._git = sneaky
    with pytest.raises(DevError, match="moved on|rejected|Git could not|refusing"):
        d.publish(r.staging, True)
    moved = r.rev("main")
    assert moved != r.staging and git(r.origin, "show", "main:vmos/sneaky.txt") == "s" and request(world) is None


def test_publish_without_the_helper_or_in_the_staging_zone_says_so(world, tmp_path):
    d, r = world.dev, world.repo
    shutil.rmtree(world.ops / "request")
    with pytest.raises(DevError, match="helper is not installed"):
        d.publish(r.staging, True)
    (world.ops / "request").mkdir()
    s = Dev(world.core)
    s.c = type("C", (), {"cfg": dataclasses.replace(world.cfg, staging=True)})()
    for call in (lambda: s.publish(r.staging, True), lambda: s.rollback("h1", True), lambda: s.make_key(), lambda: s.clone_staging()):
        with pytest.raises(DevError, match="Hot Staging Zone"):
            call()


def test_updating_the_staging_zone_is_one_request_to_the_helper_and_is_written_in_the_activity_log(world):
    d, core = world.dev, world.core
    assert request(world) is None
    out = d.update_staging()
    req = request(world)
    assert req["action"] == "update-staging" and req["id"] == out["job"] and set(req) == {"id", "action", "at"}                  # data only: the helper decides what it means
    assert any("dev.staging.update" in str(e) and out["job"] in str(e) for e in core.audit.read(20))


def test_updating_the_staging_zone_does_not_wait_for_a_quiet_site_and_waits_for_a_running_update(world):
    d, core = world.dev, world.core
    vm = core.create_vm("Desk", 0.01, 256, 1)
    core.runtime.vm = vm["id"]                                                                                         # a machine is awake: the live site is not restarted by this, so it may go ahead
    assert d.blockers()
    d.update_staging()
    assert request(world)["action"] == "update-staging"
    (world.ops / "request" / "req.json").unlink()
    (world.ops / "status.json").write_text(json.dumps({"state": "running", "action": "deploy", "job": "abc", "updated": world.clock["t"], "steps": []}))
    with pytest.raises(DevError, match="already running"):
        d.update_staging()
    assert request(world) is None


def test_updating_the_staging_zone_without_the_helper_says_so(world):
    shutil.rmtree(world.ops / "request")
    with pytest.raises(DevError, match="helper is not installed"):
        world.dev.update_staging()


def test_a_running_update_blocks_another_request(world):
    d, r = world.dev, world.repo
    (world.ops / "status.json").write_text(json.dumps({"state": "running", "action": "deploy", "job": "abc", "updated": world.clock["t"], "steps": []}))
    with pytest.raises(DevError, match="already running"):
        d.publish(r.staging, True)
    world.clock["t"] += 4000                                                                                         # a helper silent for half an hour is treated as gone
    st = d.deploy_status()
    assert st["state"] == "failed" and "stopped answering" in st["message"]
    d.publish(r.staging, True)


def test_the_progress_is_read_defensively(world):
    d = world.dev
    assert d.deploy_status()["state"] == "idle"
    (world.ops / "status.json").write_text("not json")
    assert d.deploy_status()["state"] == "idle"
    (world.ops / "status.json").write_text(json.dumps({"state": "running", "job": "j1", "updated": world.clock["t"], "steps": [{"title": "A" * 300, "state": "done"}, "junk"], "message": "m" * 900}))
    st = d.deploy_status()
    assert len(st["steps"]) == 1 and len(st["steps"][0]["title"]) == 80 and len(st["message"]) == 400
    assert d.deploy_log("../../etc/passwd") == "" and d.deploy_log("") == ""
    (world.ops / "log").mkdir()
    (world.ops / "log" / "j1.log").write_text("line\n")
    assert d.deploy_log("j1") == "line\n"


# ---- going back -------------------------------------------------------------------------------------------------------------------------------------
def test_the_list_holds_the_live_version_and_four_earlier_ones_never_the_starting_point(world):
    ents = history(world)
    h = world.dev.history()
    assert h["current"]["id"] == "h4" and [e["id"] for e in h["rollbacks"]] == ["h3", "h2", "h1"]                      # the baseline (h0) is not offered
    assert all(e["can_roll_back"] for e in h["rollbacks"]) and h["rollbacks"][0]["changes"] == ["Change 3a", "Change 3b"]
    assert ents[0]["baseline"] and h["rollbacks"][0]["shots"] == [{"title": "Home", "route": "home"}]
    # six deployed versions: the live one and the four before it
    git(world.repo.work, "checkout", "-q", "main")
    extra = []
    for i in (5, 6):
        (world.repo.work / "vmos" / "app.txt").write_text(f"v{i}\n")
        git(world.repo.work, "add", "-A")
        git(world.repo.work, "commit", "-q", "-m", f"Version {i}")
        sha = git(world.repo.work, "rev-parse", "HEAD")
        world.repo.main.append(sha)
        git(world.repo.work, "push", "-q", "origin", "main")
        extra.append({"id": f"h{i}", "at": 1_900_000 + i * 1000, "kind": "publish", "commit": sha, "tree": world.repo.tree(sha), "title": f"Version {i}", "changes": [], "shots": []})
    history(world, 4, extra)
    h = world.dev.history()
    assert h["current"]["id"] == "h6" and [e["id"] for e in h["rollbacks"]] == ["h5", "h4", "h3", "h2"]


def test_a_damaged_history_file_is_ignored_entry_by_entry(world):
    good = history(world)[:2]
    (world.ops / "history.json").write_text(json.dumps({"entries": [good[0], "junk", {"id": "../x", "commit": good[1]["commit"]}, {"id": "ok", "commit": "nothex"}, good[1]]}))
    assert [e["id"] for e in world.dev._entries()] == ["h0", "h1"]
    (world.ops / "history.json").write_text("{{{")
    assert world.dev.history() == {"current": None, "rollbacks": []}


def test_going_back_makes_a_new_commit_with_the_old_files_and_keeps_history(world):
    d, r = world.dev, world.repo
    history(world)
    tip = r.rev("main")
    out = d.rollback("h2", True)
    new = r.rev("main")
    assert new == out["sha"] and new != tip
    assert r.tree(new) == r.tree(r.main[2]) and r.file("main", "vmos/app.txt") == "v2"                                  # exactly the files of that version
    assert subprocess.run(["git", "cat-file", "-e", "main:vmos/only4.txt"], cwd=r.origin).returncode != 0                 # including that later files are gone
    assert git(r.origin, "rev-parse", f"{new}^") == tip                                                              # one new commit on top of what was live: a plain fast-forward for `git pull`
    assert git(r.origin, "merge-base", "--is-ancestor", tip, new) == "" and "Roll back to" in git(r.origin, "log", "-1", "--format=%s", new)
    assert subprocess.run(["git", "cat-file", "-e", r.main[3]], cwd=r.origin).returncode == 0                      # the commits that were undone are still there
    q = request(world)
    assert q["action"] == "deploy" and q["kind"] == "rollback" and q["expect"] == new and q["restored_from"] == "h2"


def test_going_back_is_refused_for_the_starting_point_the_live_version_and_unknown_versions(world):
    d, r = world.dev, world.repo
    history(world)
    for eid, why in (("h0", "no longer in the list"), ("h4", "no longer in the list"), ("nope", "no longer in the list")):
        with pytest.raises(DevError, match=why):
            d.rollback(eid, True)
    with pytest.raises(DevError, match="Tick the box"):
        d.rollback("h2", False)
    assert r.rev("main") == r.main[4] and request(world) is None
    # same files as the live version (for instance a version that was rolled back to earlier): offered but not allowed
    ents = history(world)
    ents[3]["tree"] = ents[4]["tree"]
    (world.ops / "history.json").write_text(json.dumps({"entries": ents}))
    h = d.history()
    assert not [e for e in h["rollbacks"] if e["id"] == "h3"][0]["can_roll_back"]
    with pytest.raises(DevError, match="same program"):
        d.rollback("h3", True)


def test_deleting_a_version_asks_the_helper_and_never_for_the_live_one_or_the_starting_point(world):
    d = world.dev
    history(world)
    with pytest.raises(DevError, match="Tick the box"):
        d.forget_version("h2", False)
    for eid in ("h4", "h0", "nope"):                                                                                 # the live version, where the page began, and one that is not there
        with pytest.raises(DevError, match="no longer in the list"):
            d.forget_version(eid, True)
    assert request(world) is None
    out = d.forget_version("h2", True)
    q = request(world)
    assert out["id"] == "h2" and out["job"] == q["id"] and q["action"] == "forget-version" and q["version"] == "h2"
    assert any(e.get("event") == "dev.version_deleted" and e.get("version") == "h2" for e in world.core.audit_view(50)["events"])      # written in the activity log


def test_deleting_a_version_over_the_api_needs_the_page_gate_and_the_tick(web, world):
    c, dev = web
    history(world)
    assert c.post("/api/dev/history/delete", json={"id": "h2", "approved": True}).status_code in (401, 403)         # not before the admin password has opened the page
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    bad = c.post("/api/dev/history/delete", json={"id": "h2", "approved": False})
    assert bad.status_code == 400 and "Tick the box" in bad.json()["error"] and request(world) is None
    assert c.post("/api/dev/history/delete", json={"id": "h4", "approved": True}).status_code == 400                # the live one
    ok = c.post("/api/dev/history/delete", json={"id": "h2", "approved": True})
    assert ok.status_code == 200 and ok.json()["job"] and request(world)["version"] == "h2"


def test_going_back_needs_the_live_site_to_be_what_github_has(world):
    d, r = world.dev, world.repo
    history(world)
    git(r.work, "push", "-q", "origin", f"{r.staging}:refs/heads/main")                                              # main moved past what the history says is live
    with pytest.raises(DevError, match="not what the live site is running"):
        d.rollback("h2", True)
    assert request(world) is None


def test_going_back_waits_for_a_quiet_site(world):
    d, core = world.dev, world.core
    history(world)
    vm = core.create_vm("Desk", 0.01, 256, 1)
    core.runtime.vm = vm["id"]
    with pytest.raises(DevError, match="running"):
        d.rollback("h2", True)
    core.runtime.vm = None
    d.rollback("h2", True)


# ---- the GitHub key ---------------------------------------------------------------------------------------------------------------------------------
def test_the_github_key_is_made_in_the_vault_and_only_its_public_half_is_ever_shown(world):
    d, core = world.dev, world.core
    assert d.key_info() is None
    info = d.make_key()
    assert info["public"].startswith("ssh-ed25519 ") and info["public"].endswith("vmos-hot-staging") and info["fingerprint"].startswith("SHA256:")
    secret = d._key()["private"]
    assert "PRIVATE KEY" in secret
    shown = json.dumps(d.state(), default=str) + json.dumps(info)
    assert secret not in shown and "PRIVATE KEY" not in shown and secret.split("\n")[1] not in shown
    if shutil.which("ssh-keygen"):
        out = subprocess.run(["ssh-keygen", "-lf", "/dev/stdin"], input=info["public"], capture_output=True, text=True).stdout
        assert info["fingerprint"] in out                                                                           # the fingerprint is what GitHub will show
    log = json.dumps(core.audit.read(200), default=str)
    assert secret not in log and "dev.key.created" in log
    d.forget_key()
    assert d.key_info() is None and d._key() is None


def test_the_key_file_exists_only_while_a_git_command_runs_and_is_private(world):
    d = world.dev
    d.make_key()
    seen = {}
    with d._ssh() as env:
        cmd = env["GIT_SSH_COMMAND"]
        kf = cmd.split("-i ")[1].split()[0]
        seen["mode"] = oct(os.stat(kf).st_mode & 0o777)
        seen["has"] = "PRIVATE KEY" in open(kf).read()
        seen["checking"] = "StrictHostKeyChecking=yes" in cmd and "ssh-ed25519" in cmd
        known = cmd.split("UserKnownHostsFile=")[1].split()[0]
        seen["pinned"] = open(known).read().strip() == GITHUB_HOSTKEY
    assert seen == {"mode": "0o600", "has": True, "checking": True, "pinned": True}
    assert not os.path.exists(kf) and not os.path.exists(known)


def test_state_is_complete_and_says_why_publishing_is_not_possible_yet(world):
    d, r = world.dev, world.repo
    history(world)
    s = d.state()
    assert s["can_publish"] is True and s["pending"]["state"] == "ready" and s["pending"]["installed_matches"] and s["pending"]["main_installed"]
    assert s["live"]["commit"] == r.main[4] and s["staging"]["installed"]["commit"] == r.staging and s["staging"]["port"] == world.cfg.staging_port and s["staging"]["running"] is False
    assert s["command"] == "cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan" and s["repo"]["slug"] == "pete-cole/vmos" and s["history"]["current"]["id"] == "h4"
    world.installed(staging_sha=r.main[4])
    s = d.state()
    assert s["can_publish"] is False and "not showing these changes" in s["why_not"] and s["pending"]["installed_matches"] is False
    shutil.rmtree(world.ops / "request")
    assert "helper is not installed" in d.state()["why_not"]


def test_connection_test_reads_the_repository(world):
    r = world.dev.test_connection()
    assert r["ok"] is True and r["read"] is True
    world.dev.c.cfg.devops_dir.joinpath("conf.json").write_text(json.dumps({"origin": "https://github.com/pete-cole/vmos.git", "fetch_url": "/nonexistent/x.git", "push_url": "/nonexistent/x.git"}))
    r = world.dev.test_connection()
    assert r["ok"] is False and r["message"]


# ---- rejecting ----------------------------------------------------------------------------------------------------------------------------------------
def remote_heads(r):
    return git(r.origin, "for-each-ref", "--format=%(refname:short)", "refs/heads").split()


def test_rejecting_deletes_only_the_preview_branch_and_asks_the_helper_to_rebuild_the_staging_zone(world):
    d, r = world.dev, world.repo
    d.sync()
    assert d.pending()["state"] == "ready" and remote_heads(r) == ["main", "staging"]
    out = d.reject(r.staging, True)
    assert remote_heads(r) == ["main"] and r.rev("main") == r.main[4]                                                  # main is exactly as it was
    q = request(world)
    assert q["action"] == "reject" and q["id"] == out["job"] and out["sha"] == r.staging and not q.get("expect")
    assert d.pending()["state"] == "none" and not d._rev("refs/remotes/origin/staging")                                # the page stops showing it at once
    log = json.dumps(world.core.audit.read(50), default=str)
    assert "dev.reject" in log and r.staging in log
    d.sync()
    assert d.pending()["state"] == "none"                                                                              # and it stays gone after the next look at GitHub


def test_rejecting_needs_the_tick_and_the_exact_preview_that_was_looked_at(world):
    d, r = world.dev, world.repo
    with pytest.raises(DevError, match="Tick the box"):
        d.reject(r.staging, False)
    with pytest.raises(DevError, match="Not a known preview"):
        d.reject("nope", True)
    with pytest.raises(DevError, match="not the one you were looking at"):
        d.reject(r.main[3], True)                                                                                      # some other commit is not the preview
    assert remote_heads(r) == ["main", "staging"] and request(world) is None


def test_rejecting_never_throws_away_a_newer_preview_that_arrived_while_the_page_was_open(world):
    d, r = world.dev, world.repo
    d.sync()
    calls, real = [], d._git

    def sneaky(*a, **k):
        if a and a[0] == "push" and not calls:
            calls.append(1)
            r.make_staging(man=manifest(title="A newer preview"))                                                      # Claude sends a corrected preview just now
        return real(*a, **k)
    d._git = sneaky
    with pytest.raises(DevError, match="changed while you were looking"):
        d.reject(r.staging, True)
    d._git = real
    assert remote_heads(r) == ["main", "staging"] and r.rev("staging") != r.staging and request(world) is None
    d.sync()
    assert d.pending()["title"] == "A newer preview"


def test_an_old_preview_that_was_built_on_an_older_main_can_be_removed_too(world):
    d, r = world.dev, world.repo
    git(r.work, "checkout", "-q", "main")
    (r.work / "vmos" / "later.txt").write_text("later\n")
    git(r.work, "add", "-A")
    git(r.work, "commit", "-q", "-m", "Someone changed main")
    git(r.work, "push", "-q", "origin", "main")
    d.sync()
    assert d.pending()["state"] == "stale"
    assert d.state()["can_reject"] is True
    d.reject(r.staging, True)
    assert remote_heads(r) == ["main"] and d.pending()["state"] == "none" and request(world)["action"] == "reject"


def test_rejecting_is_refused_when_nothing_waits_when_the_helper_is_missing_or_busy_and_in_the_staging_zone(world):
    d, r = world.dev, world.repo
    (world.ops / "status.json").write_text(json.dumps({"state": "running", "action": "deploy", "job": "abc", "updated": world.clock["t"], "steps": []}))
    with pytest.raises(DevError, match="already running"):
        d.reject(r.staging, True)
    (world.ops / "status.json").unlink()
    shutil.rmtree(world.ops / "request")
    with pytest.raises(DevError, match="helper is not installed"):
        d.reject(r.staging, True)
    (world.ops / "request").mkdir()
    assert remote_heads(r) == ["main", "staging"]
    d.reject(r.staging, True)
    with pytest.raises(DevError, match="not the one you were looking at"):
        d.reject(r.staging, True)                                                                                      # a second press finds nothing left to throw away
    s = Dev(world.core)
    s.c = type("C", (), {"cfg": dataclasses.replace(world.cfg, staging=True)})()
    with pytest.raises(DevError, match="Hot Staging Zone"):
        s.reject(r.staging, True)


def test_rejecting_does_not_wait_for_a_quiet_site_because_only_the_staging_zone_restarts(world):
    d, r, core = world.dev, world.repo, world.core
    vm = core.create_vm("Desk", 0.01, 256, 1)
    core.runtime.vm = vm["id"]                                                                                         # a machine is awake: publishing would refuse, rejecting does not restart the live site
    assert d.blockers() and d.state()["can_reject"] is True
    d.reject(r.staging, True)
    assert remote_heads(r) == ["main"] and request(world)["action"] == "reject"


def test_a_branch_that_is_protected_on_github_is_explained_and_nothing_is_asked_of_the_helper(world):
    d, r = world.dev, world.repo
    hook = r.origin / "hooks" / "update"
    hook.write_text('#!/bin/sh\n[ "$3" = "0000000000000000000000000000000000000000" ] && { echo "GH006: Protected branch update failed" >&2; exit 1; }\nexit 0\n')
    hook.chmod(0o755)
    with pytest.raises(DevError, match="would not let the key delete"):
        d.reject(r.staging, True)
    assert remote_heads(r) == ["main", "staging"] and request(world) is None


def test_state_says_when_rejecting_is_possible_and_why_not(world):
    d, r = world.dev, world.repo
    history(world)
    s = d.state()
    assert s["can_reject"] is True and s["why_not_reject"] == ""
    world.installed(staging_sha=r.main[4])
    assert d.state()["can_reject"] is True                                                                             # throwing a change away does not need it to have been looked at
    shutil.rmtree(world.ops / "request")
    s = d.state()
    assert s["can_reject"] is False and "helper is not installed" in s["why_not_reject"]
    (world.ops / "request").mkdir()
    git(r.work, "push", "-q", "origin", "--delete", "staging")
    d.sync()
    s = d.state()
    assert s["can_reject"] is False and s["why_not_reject"] == "Nothing is waiting for approval."


# ---- the web API ------------------------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def web(world):
    app = create_app(world.cfg, world.core)
    c = TestClient(app, base_url="https://testserver")
    c.headers.update(H)
    assert c.post("/api/unlock", json={"volume_password": VOL}).status_code == 200
    return c, app.state.dev


def test_the_api_is_closed_until_the_admin_password_is_typed(web, world):
    c, dev = web
    history(world)
    assert c.get("/api/dev/gate").json() == {"open": False, "staging": False, "phone": False}
    for m, u in (("get", "/api/dev/state"), ("post", "/api/dev/refresh"), ("get", "/api/dev/deploy"), ("post", "/api/dev/key"), ("post", "/api/dev/publish"), ("post", "/api/dev/rollback"), ("post", "/api/dev/reject"),
                 ("post", "/api/dev/staging/clone"), ("post", "/api/dev/staging/update"), ("post", "/api/dev/config/backup"), ("post", "/api/dev/config/check"), ("post", "/api/dev/config/restore"),
                 ("get", "/api/dev/pending/shot/0?sha=" + "a" * 40), ("get", "/api/dev/history/h1/shot/0")):
        r = getattr(c, m)(u, **({"json": {"sha": "a" * 40, "approved": True, "id": "h1"}} if m == "post" else {}))
        assert r.status_code == 403 and r.json()["code"] == "dev-locked", (u, r.status_code, r.text)
    assert c.post("/api/dev/enter", json={"admin_password": "wrong"}).status_code in (400, 401, 403)
    assert c.get("/api/dev/state").status_code == 403
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    s = c.get("/api/dev/state")
    assert s.status_code == 200 and s.json()["pending"]["state"] == "ready"
    assert c.post("/api/dev/leave").status_code == 200 and c.get("/api/dev/state").status_code == 403


def test_the_progress_is_readable_without_a_session_because_the_site_restarts_during_an_update(web, world):
    c, dev = web
    (world.ops / "status.json").write_text(json.dumps({"state": "running", "action": "deploy", "job": "j9", "expect": "e" * 40, "steps": [{"title": "Fetch", "state": "running"}], "updated": time.time()}))
    anon = TestClient(c.app, base_url="https://testserver")
    r = anon.get("/api/dev/deploy-status")
    assert r.status_code == 200 and r.json()["state"] == "running" and r.json()["job"] == "j9" and r.json()["steps"][0]["title"] == "Fetch"
    assert set(r.json()) == {"state", "action", "job", "step", "message", "expect", "steps", "started", "updated", "finished", "build"}


def test_publish_and_rollback_over_the_api_and_pictures_are_served(web, world):
    c, dev = web
    r = world.repo
    history(world)
    (world.ops / "history" / "h2").mkdir(parents=True)
    (world.ops / "history" / "h2" / "shot-0.png").write_bytes(PNG)
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.get("/api/dev/state").status_code == 200                                                                # opening the page fetches from GitHub the first time
    g = c.get(f"/api/dev/pending/shot/0?sha={r.staging}")
    assert g.status_code == 200 and g.headers["content-type"] == "image/png" and g.content == PNG
    g = c.get("/api/dev/history/h2/shot/0")
    assert g.status_code == 200 and g.content == PNG
    assert c.get("/api/dev/history/h3/shot/0").status_code == 400 and c.get("/api/dev/history/..%2Fx/shot/0").status_code in (400, 404)
    bad = c.post("/api/dev/publish", json={"sha": r.staging, "approved": False})
    assert bad.status_code == 400 and "Tick the box" in bad.json()["error"]
    assert c.post("/api/dev/publish", json={"sha": "short", "approved": True}).status_code == 422
    ok = c.post("/api/dev/publish", json={"sha": r.staging, "approved": True})
    assert ok.status_code == 200 and ok.json()["sha"] == r.staging and r.rev("main") == r.staging


def test_reject_over_the_api_needs_the_tick_and_removes_the_preview(web, world):
    c, dev = web
    r = world.repo
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.get("/api/dev/state").json()["can_reject"] is True
    bad = c.post("/api/dev/reject", json={"sha": r.staging, "approved": False})
    assert bad.status_code == 400 and "Tick the box" in bad.json()["error"] and git(r.origin, "for-each-ref", "refs/heads/staging")
    assert c.post("/api/dev/reject", json={"sha": "short", "approved": True}).status_code == 422
    ok = c.post("/api/dev/reject", json={"sha": r.staging, "approved": True})
    assert ok.status_code == 200 and ok.json()["sha"] == r.staging and ok.json()["job"] and not git(r.origin, "for-each-ref", "refs/heads/staging")
    st = c.get("/api/dev/state").json()
    assert st["pending"]["state"] == "none" and st["can_reject"] is False


def test_the_staging_zone_shows_the_page_but_cannot_publish(world, cfg, tmp_path):
    scfg = dataclasses.replace(world.cfg, staging=True, vault_dir=tmp_path / "svault", run_dir=tmp_path / "srun", ram_dir=tmp_path / "sram")
    core = VMOS(scfg, runtime=FakeRuntime(scfg))
    core.init(VOL, ADM)
    try:
        app = create_app(scfg, core)
        c = TestClient(app, base_url="https://testserver")
        c.headers.update(H)
        assert c.post("/api/unlock", json={"volume_password": VOL}).status_code == 200
        assert c.get("/api/dev/gate").json()["staging"] is True
        assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
        st = c.get("/api/dev/state").json()
        assert st["staging_mode"] is True and st["can_publish"] is False and "Hot Staging Zone" in st["why_not"]
        for u, b in (("/api/dev/publish", {"sha": "a" * 40, "approved": True}), ("/api/dev/rollback", {"id": "h1", "approved": True}), ("/api/dev/reject", {"sha": "a" * 40, "approved": True}), ("/api/dev/key", {}), ("/api/dev/staging/clone", {}), ("/api/dev/staging/update", {}), ("/api/dev/config/backup", {}),
                     ("/api/dev/config/check", {"file": "AAAAAAAA", "volume_password": "x"}), ("/api/dev/config/restore", {"token": "0" * 16, "approved": True})):
            r = c.post(u, json=b)
            assert r.status_code == 400 and "Hot Staging Zone" in r.json()["error"], u
    finally:
        core.lock()


# ---- the Hot Staging Zone's own name (staging.yado.one: a second route of the same tunnel) ---------------------------------------------------------------------
def test_the_staging_name_is_cleaned_saved_and_refuses_what_cannot_be_a_name(world):
    d = world.dev
    assert d.staging_host() == ""
    assert d.set_staging_host("  HTTPS://Staging.Yado.One/ ") == {"host": "staging.yado.one"}
    assert d.staging_host() == "staging.yado.one" and d.state()["staging"]["host"] == "staging.yado.one"
    for bad in ("staging.yado.one:8444", "staging.yado.one/admin", "192.168.1.5", "ubuntu", "box.local", "a b.example", "-x.example", "x..example", "1.2.3.456"):
        with pytest.raises(DevError):
            d.set_staging_host(bad)
    assert d.staging_host() == "staging.yado.one"                                                          # a refused name changes nothing
    world.core.phone = type("P", (), {"st": {"public_host": "yado.one"}})()                                   # the live site's own name is not the zone's
    with pytest.raises(DevError, match="live site"):
        d.set_staging_host("yado.one")
    assert d.set_staging_host("") == {"host": ""} and d.staging_host() == "" and d.state()["staging"]["host"] == ""


def test_the_staging_check_says_what_is_wrong_in_plain_words(world, monkeypatch):
    import socket as _socket
    d = world.dev
    with pytest.raises(DevError, match="Save the address"):
        d.check_staging_host()
    d.set_staging_host("staging.example.org")
    ok = json.dumps({"staging": True, "build": {"short": "abc1234"}}).encode()
    live = json.dumps({"staging": False}).encode()

    def resolves(*ips):
        monkeypatch.setattr("vmos.dev.socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", (ip, 443)) for ip in ips])

    def answers(status, body=b"", headers=None):
        monkeypatch.setattr(Dev, "_get_info", staticmethod(lambda host, ips: (status, headers or {}, body)))

    def no_name(*a, **k):
        raise _socket.gaierror("no such name")
    monkeypatch.setattr("vmos.dev.socket.getaddrinfo", no_name)
    r = d.check_staging_host()
    assert r["code"] == "dns" and not r["ok"] and "does not exist yet" in r["message"] and "published application route" in r["message"]
    resolves("192.168.1.9")
    assert d.check_staging_host()["code"] == "private"                                                     # only names on the internet are asked: nothing is sent into a private network
    resolves("104.21.1.1", "2606:4700::1")
    answers(200, ok)
    r = d.check_staging_host()
    assert r["ok"] and r["code"] == "ok" and "abc1234" in r["message"]
    answers(200, live)
    r = d.check_staging_host()
    assert r["code"] == "live" and f"https://localhost:{world.cfg.staging_port}" in r["message"]
    answers(530)
    r = d.check_staging_host()
    assert r["code"] == "tunnel" and "530" in r["message"] and "cloudflared" in r["message"]
    answers(302, headers={"location": "https://x.cloudflareaccess.com/cdn-cgi/access/login/staging.example.org"})
    assert d.check_staging_host()["code"] == "access"
    answers(200, b"<html>hello</html>")
    assert d.check_staging_host()["code"] == "other"
    import ssl as _ssl

    def tls(host, ips):
        raise _ssl.SSLError("bad certificate")
    monkeypatch.setattr(Dev, "_get_info", staticmethod(tls))
    assert d.check_staging_host()["code"] == "tls"
    monkeypatch.setattr(Dev, "_get_info", staticmethod(lambda host, ips: (_ for _ in ()).throw(TimeoutError("slow"))))
    assert d.check_staging_host()["code"] == "connect"
