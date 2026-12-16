"""tools/stage.py, the tool that sends a preview to the "staging" branch on GitHub (never to main), run against a bare repository standing in for GitHub.

What is promised: it only ever writes the staging branch; and after the administrator has rejected a preview (the Developers page deletes the staging branch on GitHub), the next preview can
be sent without any clean-up by hand."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t.invalid", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}


def git(cwd, *a, check=True):
    r = subprocess.run(["git", *a], cwd=cwd, env=GENV, capture_output=True, text=True)
    assert not check or r.returncode == 0, r.stderr
    return r.stdout.strip()


def stage(repo, title):
    env = {k: v for k, v in GENV.items() if not k.startswith("GIT_")}
    return subprocess.run([sys.executable, str(repo / "tools" / "stage.py"), "--title", title, "--summary", "A change.", "--change", "Something changed"], capture_output=True, text=True, env=env, cwd=repo)


def test_a_new_preview_can_be_sent_after_the_last_one_was_rejected(tmp_path):
    origin, repo = tmp_path / "origin.git", tmp_path / "repo"
    subprocess.run(["git", "init", "--bare", "-q", "-b", "main", str(origin)], check=True, env=GENV)
    subprocess.run(["git", "clone", "-q", str(origin), str(repo)], check=True, env=GENV, capture_output=True)
    git(repo, "checkout", "-q", "-b", "main")
    (repo / "tools").mkdir()
    shutil.copy(ROOT / "tools" / "stage.py", repo / "tools" / "stage.py")
    (repo / "app.txt").write_text("v0\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "Live version")
    git(repo, "push", "-q", "origin", "main")
    live = git(repo, "rev-parse", "HEAD")

    (repo / "app.txt").write_text("v1\n")
    git(repo, "commit", "-q", "-am", "A change")
    first = stage(repo, "First preview")
    assert first.returncode == 0, first.stderr + first.stdout
    assert git(origin, "rev-parse", "staging") == git(repo, "rev-parse", "HEAD") and git(origin, "rev-parse", "main") == live          # only staging moved

    git(origin, "branch", "-D", "staging")                                                                                           # the administrator pressed Reject
    (repo / "app.txt").write_text("v2\n")
    git(repo, "commit", "-q", "-am", "A corrected change")
    again = stage(repo, "Second preview")
    assert again.returncode == 0, again.stderr + again.stdout
    assert git(origin, "rev-parse", "staging") == git(repo, "rev-parse", "HEAD") and git(origin, "rev-parse", "main") == live


def test_a_picture_of_the_trust_page_shows_a_real_certificate_and_leaves_the_environment_as_it_was(tmp_path):
    """/trust talks about the server's certificate, which the throw-away demo site does not have: the tool makes one (as the installer does) just for the picture."""
    pytest = __import__("pytest")
    pytest.importorskip("PIL.Image")
    pw = pytest.importorskip("playwright.sync_api")
    sys.path.insert(0, str(ROOT / "tools"))
    import stage
    os.environ.pop("VMOS_TLS_CERT", None)
    try:
        shots = stage.shoot([("/trust", "Trust this server")], tmp_path)
    except Exception as e:                                                      # pragma: no cover
        if "Executable doesn't exist" in str(e) or "browser" in str(e).lower():
            pytest.skip(f"no browser: {e}")
        raise
    assert shots == [{"title": "Trust this server", "route": "trust", "shot": "deploy/previews/trust.png"}]
    assert (tmp_path / "trust.png").stat().st_size > 20000
    assert "VMOS_TLS_CERT" not in os.environ
    assert pw
