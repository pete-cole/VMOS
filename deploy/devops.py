#!/usr/bin/env python3
"""VMOS update helper. Runs as root, as its own systemd service (vmos-devops.service), never inside the web program.

The web program (which is not root and cannot see your home folder) never installs anything. When you approve a change on the Developers page it pushes the approved commit
to GitHub and leaves one small request file in /var/lib/vmos-devops/request/. systemd notices the file and starts this program, which does what you would do by hand:

    cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan

then writes down what changed (the Developers page's list of versions to go back to) and says how it went in /var/lib/vmos-devops/status.json for the page to show.

What a request may ask for is fixed here: "deploy" (update the checkout to GitHub's main, optionally insisting on one exact commit, and install it), "clone" (copy the live site's
people, roles and settings into the Hot Staging Zone), "restart-staging", "update-staging" (get GitHub's branches, build the preview waiting there into the Hot Staging Zone and restart it) and "reject"
(after the Developers page has deleted the preview branch on GitHub: forget it here, rebuild the Hot Staging Zone as a copy of the live version and restart it; the live site is never touched). Nothing in a request is ever run as a command: its fields are checked against strict patterns and
used only as data. The folders it works in come from the installer's own conf.json, which only root can write.

Also used by the installer:  devops.py install-record --src DIR   and   devops.py stage-build --src DIR

Standard library only, so it keeps working while VMOS itself is being replaced.
"""
from __future__ import annotations

import collections
import fcntl
import json
import os
import pwd
import re
import shutil
import ssl
import stat
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

E = os.environ.get
DEVOPS = Path(E("VMOS_DEVOPS", "/var/lib/vmos-devops"))
LIVE_APP = Path(E("VMOS_LIVE_APP", "/opt/vmos"))
STAGING_APP = Path(E("VMOS_STAGING_APP", "/opt/vmos-staging"))
LIVE_VAULT = Path(E("VMOS_LIVE_VAULT", "/var/lib/vmos/vault"))
STAGING_DATA = Path(E("VMOS_STAGING_DATA", "/var/lib/vmos-staging"))
STAGING_USER = E("VMOS_STAGING_USER", "vmos-staging")
STAGING_UNIT = E("VMOS_STAGING_UNIT", "vmos-staging")
SYSTEMCTL = E("VMOS_SYSTEMCTL", "systemctl")
LIVE_UNIT = E("VMOS_LIVE_UNIT", "vmos")
TLS_DIR = Path(E("VMOS_TLS_DIR", "/etc/vmos/tls"))                 # the server's certificate and the key of its authority (the key is readable by root only)
SERVICE_USER = E("VMOS_SERVICE_USER", "vmos")
TLS_FILES = ("ca.pem", "ca.key", "cert.pem", "key.pem")
DIR_APP = Path(E("VMOS_DIR_APP", "/opt/vmos/dirimage"))           # the root-owned copy of tools/directory that the directory server's system disc is built from
DIR_STATE = Path(E("VMOS_DIRECTORY", "/var/lib/vmos/directory"))   # where the finished system discs are kept (root-owned; the web program only reads them)
DIR_UID = int(E("VMOS_DIR_UID", "0"))                              # who must own the build files (root; tests use their own user)
DIR_UNIT = E("VMOS_DIR_UNIT", "vmos-dirbuild")
SYSTEMD_RUN = E("VMOS_SYSTEMD_RUN", "systemd-run")
DB_APP = Path(E("VMOS_DB_APP", "/opt/vmos/dbimage"))               # the same for the database server (tools/database)
DB_STATE = Path(E("VMOS_DATABASE", "/var/lib/vmos/database"))      # where the database server's finished system discs are kept
DB_UNIT = E("VMOS_DB_UNIT", "vmos-dbbuild")
DIR_KEEP = 4                                                       # system discs kept: the one in use, the newest, and two spare
INSTALL_ARGS = E("VMOS_INSTALL_ARGS", "")
BASELINE = "a6a5d9a4d634a8b0bc79515b7fdc574771ba027a"          # the last version before the Developers page: where the list of versions begins
KEEP = 6                                                         # versions kept: the live one, four to go back to, and one spare
SHA_RE = re.compile(r"^[0-9a-f]{40}\Z")
ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,60}\Z")
SHOT_RE = re.compile(r"^deploy/previews/[A-Za-z0-9._-]{1,80}\.png\Z")
ROUTE_RE = re.compile(r"^[a-z0-9/_-]{0,40}\Z")
PNG = b"\x89PNG\r\n\x1a\n"
SHOT_MAX = 900 * 1024
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def now() -> int:
    return int(time.time())


# ---- small files -----------------------------------------------------------------------------------------------------------------------------------
def jload(path: Path, default):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return default


def jwrite(path: Path, obj, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(obj, indent=1))
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def clean(x, n) -> str:
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", str(x if x is not None else "")).strip()[:n]


class Failure(Exception):
    """A step that did not work, in words for the administrator."""


class Status:
    """What the page shows while this runs: the steps, which one is going, and how it ended."""

    def __init__(self, job, action, expect="", steps=()):
        self.d = {"job": job, "action": action, "expect": expect, "state": "running", "step": "", "message": "", "started": now(), "updated": now(), "finished": None,
                  "steps": [{"title": t, "state": "pending"} for t in steps]}
        self.write()

    def write(self):
        self.d["updated"] = now()
        jwrite(DEVOPS / "status.json", self.d)

    def step(self, i, title=None, state="running"):
        for j, s in enumerate(self.d["steps"]):
            if j < i and s["state"] in ("pending", "running"):
                s["state"] = "done"
        if i < len(self.d["steps"]):
            if title:
                self.d["steps"][i]["title"] = title
            self.d["steps"][i]["state"] = state
            self.d["step"] = self.d["steps"][i]["title"]
        self.write()

    def note(self, message):
        self.d["message"] = clean(message, 400)
        self.write()

    def finish(self, ok, message):
        for s in self.d["steps"]:
            if s["state"] in ("pending", "running"):
                s["state"] = "done" if ok else ("failed" if s["state"] == "running" else "pending")
        self.d.update(state="done" if ok else "failed", message=clean(message, 400), finished=now())
        self.write()


class Log:
    def __init__(self, job):
        (DEVOPS / "log").mkdir(parents=True, exist_ok=True)
        self.path = DEVOPS / "log" / f"{job}.log"
        self.f = open(self.path, "a")
        os.chmod(self.path, 0o644)
        logs = sorted((DEVOPS / "log").glob("*.log"), key=lambda p: p.stat().st_mtime)
        for p in logs[:-20]:
            p.unlink(missing_ok=True)

    def __call__(self, text):
        self.f.write(ANSI.sub("", str(text)).rstrip("\n") + "\n")
        self.f.flush()


# ---- git, as the person who owns the checkout (root would leave root-owned files in it) -----------------------------------------------------------------------
class Checkout:
    def __init__(self, conf):
        self.dir, self.owner = conf["checkout"], conf.get("owner") or "root"
        if not (Path(self.dir) / ".git").exists():
            raise Failure("The folder VMOS was installed from is not there any more. Run the installer again from your VMOS folder.")

    def _argv(self, argv):
        if os.geteuid() == 0 and self.owner != "root":
            return ["runuser", "-u", self.owner, "--", *argv]
        return list(argv)

    def git(self, *args, check=True, timeout=180, binary=False):
        try:
            home = pwd.getpwnam(self.owner).pw_dir
        except KeyError:
            home = "/root"
        env = {"PATH": E("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": home, "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1"}
        try:
            r = subprocess.run(self._argv(["git", "-C", self.dir, "-c", "core.hooksPath=/dev/null", *args]), capture_output=True, text=not binary, timeout=timeout, env=env)
        except subprocess.TimeoutExpired:
            raise Failure("GitHub did not answer in time.") from None
        if check and r.returncode != 0:
            err = (r.stderr if not binary else r.stderr.decode("utf-8", "replace")).strip().splitlines()
            raise Failure(" ".join(err[-3:])[:300] or "git failed")
        return r

    def out(self, *args, **kw) -> str:
        return (self.git(*args, **kw).stdout or "").strip()

    def rev(self, ref) -> str:
        r = self.git("rev-parse", "--verify", "--quiet", ref + "^{commit}", check=False)
        o = (r.stdout or "").strip()
        return o if SHA_RE.match(o) else ""

    def info(self, sha) -> dict:
        raw = self.out("show", "-s", "--format=%T%x1f%ct%x1f%s", sha)
        t, ct, subj = (raw.split("\x1f") + ["", "", ""])[:3]
        return {"tree": t, "at": int(ct or 0), "subject": subj[:200]}

    def show(self, sha, path, binary=False):
        r = self.git("show", f"{sha}:{path}", check=False, binary=binary)
        return r.stdout if r.returncode == 0 else None


def read_conf() -> dict:
    c = jload(DEVOPS / "conf.json", {})
    if not isinstance(c, dict) or not c.get("checkout"):
        raise Failure("The update helper has not been set up. Run:  cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan")
    return c


def strip_creds(url: str) -> str:
    return re.sub(r"(//)[^@/\s]+@", r"\1", url or "")


# ---- the description that travels with a change -----------------------------------------------------------------------------------------------------------------
def parse_manifest(raw):
    try:
        d = json.loads(raw if isinstance(raw, str) else bytes(raw).decode("utf-8", "replace"))
    except (ValueError, TypeError):
        return None
    if not isinstance(d, dict) or not ID_RE.match(clean(d.get("id"), 60)):
        return None
    pages = []
    for p in (d.get("pages") or [])[:4]:
        if isinstance(p, dict):
            shot, route = str(p.get("shot") or ""), clean(p.get("route"), 40)
            if shot and not SHOT_RE.match(shot):
                continue
            pages.append({"title": clean(p.get("title"), 60) or "Page", "route": route if ROUTE_RE.match(route) else "", "shot": shot})
    return {"id": clean(d["id"], 60), "title": clean(d.get("title"), 120) or "Changes", "summary": clean(d.get("summary"), 600),
            "changes": [clean(c, 300) for c in (d.get("changes") or []) if isinstance(c, str) and clean(c, 300)][:30], "pages": pages}


# ---- the list of versions ---------------------------------------------------------------------------------------------------------------------------------
def history() -> list[dict]:
    raw = jload(DEVOPS / "history.json", {})
    return [e for e in (raw.get("entries") if isinstance(raw, dict) else None) or [] if isinstance(e, dict) and ID_RE.match(str(e.get("id", "")))]


def save_history(entries):
    entries = entries[-KEEP:]
    keep = {e["id"] for e in entries}
    base = DEVOPS / "history"
    if base.is_dir():
        for d in base.iterdir():
            if d.name not in keep:
                shutil.rmtree(d, ignore_errors=True)
    jwrite(DEVOPS / "history.json", {"entries": entries})


def _entry_id(commit):
    return time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + commit[:7]


def add_history(co: Checkout, commit, kind, restored_from="", before=""):
    """Write down the version that is now live: what it added or changed, and the pictures of the pages it touched. Does nothing if this commit is already the newest entry."""
    ent = history()
    if ent and ent[-1].get("commit") == commit:
        return ent[-1]
    inf = co.info(commit)
    man = None
    raw = co.show(commit, "deploy/change.json")
    if raw is not None:
        man = parse_manifest(raw)
    eid = _entry_id(commit)
    out_dir = DEVOPS / "history" / eid
    shots, title, summary, changes = [], inf["subject"] or "Update", "", []
    if kind == "rollback":
        tgt = next((e for e in ent if e.get("id") == restored_from), None)
        if tgt:
            when = time.strftime("%d %b %Y %H:%M", time.localtime(float(tgt.get("at") or 0)))
            title = clean(f"Rolled back to {when}: {tgt.get('title', '')}", 120)
            summary = clean(f"The program is exactly as it was in the version of {when}. Everything deployed after that is undone; it stays available in the list.", 600)
            changes = [clean(c, 300) for c in (tgt.get("changes") or [])][:30]
            src = DEVOPS / "history" / tgt["id"]
            for n, s in enumerate((tgt.get("shots") or [])[:4]):
                f = src / f"shot-{n}.png"
                if f.is_file() and f.stat().st_size <= SHOT_MAX:
                    out_dir.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(f, out_dir / f"shot-{n}.png")
                    shots.append({"title": clean(s.get("title"), 60), "route": clean(s.get("route"), 40)})
    elif man:
        title, summary, changes = man["title"], man["summary"], man["changes"]
        for n, p in enumerate(man["pages"]):
            if not p["shot"]:
                continue
            data = co.show(commit, p["shot"], binary=True)
            if data and data.startswith(PNG) and len(data) <= SHOT_MAX:
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / f"shot-{len(shots)}.png").write_bytes(data)
                shots.append({"title": p["title"], "route": p["route"]})
    else:
        prev = before if SHA_RE.match(before or "") else (ent[-1]["commit"] if ent else "")
        if prev:
            lines = co.out("log", f"{prev}..{commit}", "--format=%s", "-n", "30", check=False).splitlines()
            changes = [clean(x, 300) for x in lines if x.strip()]
    if out_dir.is_dir():
        os.chmod(out_dir, 0o755)
        for f in out_dir.iterdir():
            os.chmod(f, 0o644)
    entry = {"id": eid, "at": now(), "kind": kind, "commit": commit, "tree": inf["tree"], "title": title, "summary": summary, "changes": changes, "shots": shots[:4],
             "restored_from": restored_from, "baseline": False}
    ent.append(entry)
    save_history(ent)
    return entry


def do_forget_version(req, st: Status, log: Log, conf):
    """The Developers page's Delete on an older version: it leaves the list of versions you can go back to, and so do its pictures. Only the record goes. The program on this server, GitHub and the
    machines are not touched. The live (newest) version and the one the Developers page began with are never deleted."""
    st.step(0, "Removing that version from the list")
    vid = req["version"]
    ent = history()
    tgt = next((e for e in ent if e.get("id") == vid), None) if vid else None
    if not tgt:
        raise Failure("That version is no longer in the list.")
    if ent[-1].get("id") == vid:
        raise Failure("The live version cannot be deleted.")
    if tgt.get("baseline"):
        raise Failure("This is where the Developers page began, and it stays in the list.")
    save_history([e for e in ent if e.get("id") != vid])
    log(f"deleted version {vid} ({str(tgt.get('commit', ''))[:7]}): {clean(tgt.get('title'), 120)}")
    return "That version was deleted from the list."


def seed_baseline(co: Checkout, head):
    """The very first time: put the version before the Developers page at the start of the list (it cannot be rolled back to, but it shows where the list began)."""
    if history() or head == BASELINE or not co.rev(BASELINE):
        return
    if co.git("merge-base", "--is-ancestor", BASELINE, head, check=False).returncode != 0:
        return
    inf = co.info(BASELINE)
    save_history([{"id": time.strftime("%Y%m%d-%H%M%S", time.gmtime(inf["at"])) + "-" + BASELINE[:7], "at": inf["at"], "kind": "install", "commit": BASELINE, "tree": inf["tree"], "title": "VMOS before the Developers page",
                   "summary": "Where this list begins. It is not offered for going back to, because going back to it would remove the Developers page itself.", "changes": [], "shots": [], "restored_from": "", "baseline": True}])


# ---- version stamps and the preview's program ------------------------------------------------------------------------------------------------------------------
def write_version(app_dir: Path, co: Checkout, commit, branch, pending=False, dirty=False):
    inf = co.info(commit)
    jwrite(Path(app_dir) / "VERSION.json", {"commit": commit, "subject": inf["subject"], "at": inf["at"], "branch": branch, "pending": bool(pending), "dirty": bool(dirty), "installed": now()})


def cmd_install_record(src: Path):
    """Called by the installer once it has installed the live program from src: remember where the checkout is, stamp the live version, and (when this was a hand-run update) add it to the list."""
    src = Path(src).resolve()
    try:
        owner = pwd.getpwuid(src.stat().st_uid).pw_name
    except KeyError:
        owner = "root"
    co = Checkout({"checkout": str(src), "owner": owner})
    origin = strip_creds(co.out("remote", "get-url", "origin", check=False))
    conf = jload(DEVOPS / "conf.json", {})
    conf.update({"checkout": str(src), "owner": owner, "origin": origin, "staging_port": int(E("VMOS_STAGING_PORT", "8444"))})
    jwrite(DEVOPS / "conf.json", conf)
    head = co.rev("HEAD")
    if not head:
        raise Failure("The folder VMOS is installed from has no commits.")
    dirty = bool(co.out("status", "--porcelain", "--untracked-files=no", check=False))
    write_version(LIVE_APP, co, head, co.out("rev-parse", "--abbrev-ref", "HEAD", check=False) or "main", dirty=dirty)
    seed_baseline(co, head)
    if not E("VMOS_DEVOPS_JOB"):
        add_history(co, head, "update")
    return head


def cmd_stage_build(src: Path) -> dict:
    """Make the Hot Staging Zone's program: the preview branch on GitHub if it carries on from the version installed live, otherwise the same version as the live site."""
    src = Path(src).resolve()
    conf = read_conf() if (DEVOPS / "conf.json").exists() else {"checkout": str(src), "owner": pwd.getpwuid(src.stat().st_uid).pw_name}
    co = Checkout({"checkout": str(src), "owner": conf.get("owner", "root")})
    co.git("fetch", "--quiet", "--prune", "origin", check=False, timeout=90)                    # --prune: a preview branch that was deleted on GitHub (rejected) must not linger here
    head = co.rev("HEAD")
    cand = co.rev("origin/staging")
    use, pending = head, False
    if cand and cand != head and co.git("merge-base", "--is-ancestor", head, cand, check=False).returncode == 0:
        use, pending = cand, True
    new = STAGING_APP.with_name(STAGING_APP.name + ".new")
    shutil.rmtree(new, ignore_errors=True)
    new.mkdir(parents=True)
    arch = subprocess.Popen(co._argv(["git", "-C", co.dir, "archive", "--format=tar", use, "vmos", "deploy", "requirements.txt"]), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    tar = subprocess.run(["tar", "-x", "--no-same-owner", "-C", str(new)], stdin=arch.stdout, capture_output=True)
    arch.stdout.close()
    err = arch.stderr.read().decode("utf-8", "replace")
    if arch.wait() != 0 or tar.returncode != 0:
        shutil.rmtree(new, ignore_errors=True)
        raise Failure("Could not unpack the preview's files: " + (err or tar.stderr.decode("utf-8", "replace"))[-200:])
    write_version(new, co, use, "staging" if pending else "main", pending=pending)
    same_req = (new / "requirements.txt").is_file() and (LIVE_APP / "requirements.txt").is_file() and (new / "requirements.txt").read_bytes() == (LIVE_APP / "requirements.txt").read_bytes()
    old_venv = STAGING_APP / "venv"
    if old_venv.is_dir() and not same_req:
        os.rename(old_venv, new / "venv")                                                         # kept: its packages are the ones the preview needs
    if STAGING_APP.exists():
        old = STAGING_APP.with_name(STAGING_APP.name + ".old")
        shutil.rmtree(old, ignore_errors=True)
        os.rename(STAGING_APP, old)
        os.rename(new, STAGING_APP)
        shutil.rmtree(old, ignore_errors=True)
    else:
        os.rename(new, STAGING_APP)
    for p in [STAGING_APP, *STAGING_APP.rglob("*")]:
        if not p.is_symlink() and not (STAGING_APP / "venv") in p.parents and p != STAGING_APP / "venv":
            try:
                os.chmod(p, 0o755 if p.is_dir() else (0o755 if os.access(p, os.X_OK) else 0o644))
            except OSError:
                pass
    return {"commit": use, "pending": pending, "own_venv": not same_req}


# ---- requests ------------------------------------------------------------------------------------------------------------------------------------------------------
def read_request() -> dict | None:
    f = DEVOPS / "request" / "req.json"
    try:
        if f.stat().st_size > 4096:
            f.unlink(missing_ok=True)
            return {"bad": "too big"}
        raw = f.read_text()
    except OSError:
        return None
    f.unlink(missing_ok=True)
    try:
        d = json.loads(raw)
    except ValueError:
        return {"bad": "not JSON"}
    if not isinstance(d, dict) or not re.match(r"^[0-9a-f]{12}\Z", str(d.get("id", ""))) or d.get("action") not in ("deploy", "clone", "restart-staging", "reject", "update-staging", "config-read", "config-write", "dir-build", "db-build", "forget-version", "host-security-update"):
        return {"bad": "not understood"}
    expect = str(d.get("expect") or "")
    if expect and not SHA_RE.match(expect):
        return {"bad": "bad commit"}
    kind = str(d.get("kind") or "publish")
    if kind not in ("publish", "rollback", "pull"):                                    # pull: the Update button, which takes whatever GitHub's main is now
        return {"bad": "bad kind"}
    rf = str(d.get("restored_from") or "")
    if rf and not ID_RE.match(rf):
        return {"bad": "bad id"}
    ver = str(d.get("version") or "")
    if ver and not ID_RE.match(ver):
        return {"bad": "bad id"}
    out = {"id": d["id"], "action": d["action"], "expect": expect, "kind": kind, "restored_from": rf, "version": ver}
    if d["action"] == "db-build" and d.get("fresh") is True:                           # "build from scratch": the saved base system is not trusted (Reset on the Databases page)
        out["fresh"] = True
    if d["action"] == "host-security-update":                                          # the package names are checked here against a strict pattern and run as argv, never through a shell
        pkgs = d.get("packages")
        if not isinstance(pkgs, list):
            return {"bad": "bad packages"}
        good = [p for p in pkgs if isinstance(p, str) and re.match(r"^[a-z0-9][a-z0-9+.-]{0,120}\Z", p) and not p.startswith("linux-")]
        out["packages"] = sorted(set(good))[:150]
    return out


def systemctl(*args, check=False, log=None):
    r = subprocess.run([SYSTEMCTL, *args], capture_output=True, text=True, timeout=120)
    if log and (r.stdout or r.stderr):
        log(f"systemctl {' '.join(args)}: {(r.stdout + r.stderr).strip()[:300]}")
    if check and r.returncode != 0:
        raise Failure(f"systemctl {' '.join(args)} failed: {(r.stderr or r.stdout).strip()[:200]}")
    return r


def answers(port, want) -> bool:
    """Is the live site answering, and is it the version we just installed?"""
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    for scheme in ("https", "http"):
        try:
            with urllib.request.urlopen(f"{scheme}://127.0.0.1:{port}/api/system/info", timeout=4, context=ctx if scheme == "https" else None) as r:
                d = json.loads(r.read().decode())
            return (d.get("build") or {}).get("commit") == want if want else True
        except Exception:
            continue
    return False


def do_deploy(req, st: Status, log: Log, conf):
    co = Checkout(conf)
    st.step(0, "Getting the latest version from GitHub")
    co.git("fetch", "--quiet", "origin", timeout=180)
    target = co.rev("origin/main")
    if not target:
        raise Failure("GitHub has no main branch to update from.")
    st.step(1, "Checking it is the version you approved")
    if req["expect"] and target != req["expect"]:
        raise Failure("GitHub's main branch is not the version you approved (it has changed since). Nothing was installed.")
    branch = co.out("rev-parse", "--abbrev-ref", "HEAD")
    if branch != "main":
        raise Failure(f"The VMOS folder is on the branch “{branch}”, not “main”, so it cannot be updated automatically.")
    before = co.rev("HEAD")
    st.step(2, "Updating the VMOS folder (git pull)")
    r = co.git("merge", "--ff-only", "origin/main", check=False)
    log(r.stdout + r.stderr)
    if r.returncode != 0:
        raise Failure("The VMOS folder cannot be brought up to date automatically (" + clean((r.stderr or r.stdout).strip().splitlines()[-1] if (r.stderr or r.stdout).strip() else "it has changes of its own", 160) + "). Run the update command by hand to see why.")
    head = co.rev("HEAD")
    if req["expect"] and head != req["expect"]:
        raise Failure("The VMOS folder did not end up on the approved version. Nothing was installed.")
    st.step(3, "Saving a copy of your settings first")
    save_data(log)
    st.step(4, "Installing (the same as the update command)")
    install = Path(conf["checkout"]) / "deploy" / "install.sh"
    if not install.is_file():
        raise Failure("deploy/install.sh is missing from the VMOS folder.")
    env = {**os.environ, "VMOS_DEVOPS_JOB": req["id"], "HOME": "/root", "PATH": E("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")}
    p = subprocess.Popen(["bash", str(install), *INSTALL_ARGS.split()], cwd=conf["checkout"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", stdin=subprocess.DEVNULL)
    tail = []
    for line in p.stdout:
        line = ANSI.sub("", line).rstrip("\n")
        log(line)
        tail = (tail + [line])[-12:]
        m = re.match(r"^\s*(\d)/(\d)\s+(.{3,70})$", line)
        if m:
            st.d["steps"][4]["title"] = f"Installing: {m.group(3).strip()}"
            st.step(4, st.d["steps"][4]["title"])
    if p.wait() != 0:
        raise Failure("The installer stopped with an error: " + " ".join(x.strip() for x in tail[-3:] if x.strip())[:300])
    # No separate "is it back" poll here: install.sh's own systemctl restart (just run, inside "Installing") already
    # blocks until the old process fully stops and the new one starts, so a clean exit from it is itself the
    # confirmation. A step that polled the site afterward was actually deciding success or failure -- install.sh's
    # own check only warns -- and twice tonight it got that wrong for reasons that had nothing to do with whether
    # the site was really up (see the two preceding commits), so it's removed rather than patched a third time.
    st.step(5, "Writing down what changed")
    add_history(co, head, req["kind"], req["restored_from"], before)
    return "The new version is live. Unlock the site with the volume password."


def save_data(log):
    """The live site's own settings (a few KB, encrypted) are copied aside before every update: a cheap way back if an update ever damaged them."""
    try:
        stamp, n = time.strftime("%Y%m%d-%H%M%S", time.gmtime()), 1
        dst = DEVOPS / "data-backup" / stamp
        while dst.exists():                                                                       # two updates in the same second must not share a folder
            n += 1
            dst = DEVOPS / "data-backup" / f"{stamp}-{n}"
        dst.mkdir(parents=True, mode=0o700)
        for n in ("header.json", "index.enc"):
            if (LIVE_VAULT / n).is_file():
                shutil.copy2(LIVE_VAULT / n, dst / n)
        keep = sorted(p for p in (DEVOPS / "data-backup").iterdir() if p.is_dir())
        for old in keep[:-5]:
            shutil.rmtree(old, ignore_errors=True)
    except OSError as e:
        log(f"could not copy the settings aside: {e}")


def chown_tree(path: Path, user):
    try:
        u = pwd.getpwnam(user)
    except KeyError:
        return
    for p in [path, *path.rglob("*")]:
        try:
            os.chown(p, u.pw_uid, u.pw_gid)
        except OSError:
            pass


def do_clone(req, st: Status, log: Log, conf):
    st.step(0, "Checking the live site")
    if not (LIVE_VAULT / "header.json").is_file() or not (LIVE_VAULT / "index.enc").is_file():
        raise Failure("The live site has nothing to copy yet (it has not been set up, or its settings have not been saved).")
    st.step(1, "Stopping the Hot Staging Zone")
    systemctl("stop", STAGING_UNIT, log=log)
    st.step(2, "Copying the live site's people, roles and settings")
    vault = STAGING_DATA / "vault"
    shutil.rmtree(vault, ignore_errors=True)
    for sub in ("backups", "cache", "filter", "fw-in", "fw-run"):
        shutil.rmtree(STAGING_DATA / sub, ignore_errors=True)
    for sub in ("vault", "backups", "cache", "images", "filter", "fw-in", "fw-run"):
        (STAGING_DATA / sub).mkdir(parents=True, exist_ok=True)
    os.chmod(vault, 0o700)
    for n in ("header.json", "index.enc"):
        shutil.copyfile(LIVE_VAULT / n, vault / n)
        os.chmod(vault / n, 0o600)
    live = jload(LIVE_APP / "VERSION.json", {})
    jwrite(vault / ".cloned", {"at": now(), "from_commit": live.get("commit", "")}, 0o600)
    chown_tree(STAGING_DATA, STAGING_USER)
    shutil.rmtree(Path(E("VMOS_STAGING_RAM", "/dev/shm/vmos-staging")), ignore_errors=True)
    jwrite(DEVOPS / "staging.json", {"cloned_at": now(), "from_commit": live.get("commit", "")})
    st.step(3, "Starting the Hot Staging Zone")
    systemctl("reset-failed", STAGING_UNIT, log=log)
    systemctl("start", STAGING_UNIT, check=True, log=log)
    return "The Hot Staging Zone now has a copy of the live site. Open it and unlock it with the same volume password: its machines start empty (their contents are never copied)."


def do_restart_staging(req, st: Status, log: Log, conf):
    st.step(0, "Restarting the Hot Staging Zone")
    systemctl("reset-failed", STAGING_UNIT, log=log)
    systemctl("restart", STAGING_UNIT, check=True, log=log)
    return "The Hot Staging Zone was restarted."


UPDATE_HINT = "  Run the update command on the server to finish:  cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan"


def _rebuild_staging(conf, st: Status, log: Log, label: str):
    """Steps 1 and 2 of "reject" and "update-staging": make the Hot Staging Zone's program from GitHub (the preview if there is one that carries on from the live version, otherwise
    a copy of the live version), put its start-up script back, and restart it when it has been started before. Returns (what was built, whether it was restarted)."""
    st.step(1, label)
    out = cmd_stage_build(Path(conf["checkout"]))
    log(f"built {out['commit'][:7]} pending={out['pending']} own_venv={out['own_venv']}")
    own = STAGING_APP / "venv" / "bin" / "python"
    if out["own_venv"]:
        log("note: this version needs different Python packages than the live site; the Hot Staging Zone keeps the ones it had.")
    py = str(own) if out["own_venv"] and own.exists() else (E("VMOS_LIVEPY") or str(LIVE_APP / "venv" / "bin" / "python"))
    run = STAGING_APP / "run.sh"                                                                  # the installer writes this file after building; building replaces the whole folder
    run.write_text(f"#!/bin/sh\nexec {py} -m vmos serve\n")
    os.chmod(run, 0o755)
    st.step(2, "Restarting the Hot Staging Zone")
    if (STAGING_DATA / "vault" / "header.json").is_file():
        systemctl("reset-failed", STAGING_UNIT, log=log)
        systemctl("restart", STAGING_UNIT, check=True, log=log)
        return out, True
    return out, False


def do_reject(req, st: Status, log: Log, conf):
    """The Developers page has already deleted the preview branch on GitHub. Forget it here, make the Hot Staging Zone's program a copy of the live version, and restart it."""
    co = Checkout(conf)
    st.step(0, "Checking that the preview is gone from GitHub")
    r = co.git("fetch", "--quiet", "--prune", "origin", check=False, timeout=180)
    log(r.stdout + r.stderr)
    if r.returncode != 0:
        raise Failure("This server could not reach GitHub, so the Hot Staging Zone was left as it was." + UPDATE_HINT)
    if co.rev("origin/staging"):
        raise Failure("GitHub has a preview waiting again (a newer one was sent after you rejected the old one). The Hot Staging Zone was left as it was." + UPDATE_HINT)
    out, started = _rebuild_staging(conf, st, log, "Rebuilding the Hot Staging Zone as a copy of the live version")
    if started:
        return "The rejected changes are gone. The Hot Staging Zone is a copy of the live version again."
    return "The rejected changes are gone. The Hot Staging Zone has not been started yet: press “Copy the live site into it” to start it."


def do_update_staging(req, st: Status, log: Log, conf):
    """The "Update the Hot Staging Zone" button: what the update command does for the Hot Staging Zone, without touching the live site. Gets GitHub's branches, builds the preview waiting
    there (if it carries on from the live version) into the Hot Staging Zone and restarts it."""
    co = Checkout(conf)
    st.step(0, "Getting the latest changes from GitHub")
    r = co.git("fetch", "--quiet", "--prune", "origin", check=False, timeout=180)
    log(r.stdout + r.stderr)
    if r.returncode != 0:
        raise Failure("This server could not reach GitHub, so the Hot Staging Zone was left as it was.")
    out, started = _rebuild_staging(conf, st, log, "Building the changes into the Hot Staging Zone")
    notes = []
    if out["pending"]:
        what = f"The Hot Staging Zone is now showing the changes waiting for you ({out['commit'][:7]})."
        if out["own_venv"]:
            notes.append("They need different Python packages than the live site, and this button cannot install packages. If the Hot Staging Zone does not start, run the update command on the server.")
        head = co.rev("HEAD")
        changed = co.out("diff", "--name-only", head, out["commit"], "--", "deploy", ":(exclude)deploy/change.json", ":(exclude)deploy/previews", check=False) if head else ""
        if changed:
            notes.append("They also change the installer's own files, and only the update command applies those.")
    else:
        what = "Nothing new is waiting on GitHub, so the Hot Staging Zone is a copy of the live version."
    if not started:
        notes.append("The Hot Staging Zone has not been started yet: press “Copy the live site into it” to start it.")
    return " ".join([what, *notes])


def _stage() -> Path:
    return DEVOPS / "request"                                     # the one folder of this helper's that the web program can write to: the two sides pass the certificate files through it


def _pem_ok(name: str, data: bytes) -> bool:
    head = data[:64].lstrip()
    if name == "ca.pem" or name == "cert.pem":
        return head.startswith(b"-----BEGIN CERTIFICATE-----")
    return head.startswith(b"-----BEGIN ") and b"PRIVATE KEY-----" in head


def do_config_read(req, st: Status, log: Log, conf):
    """Backup Current Config: the web program can read the certificate and its key but not the key of the authority that signed it (root only). Copy all four where the web program can
    read them, for the few seconds it needs to put them in the file it hands to you. It deletes them again straight away."""
    st.step(0, "Reading the server's certificate")
    out = _stage() / "config-read"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True, mode=0o700)
    n = 0
    for name in TLS_FILES:
        src = TLS_DIR / name
        try:
            if src.is_symlink() or not src.is_file() or src.stat().st_size > 65536:
                continue
            data = src.read_bytes()
        except OSError:
            continue
        if not _pem_ok(name, data):
            continue
        (out / name).write_bytes(data)
        os.chmod(out / name, 0o600)
        n += 1
    chown_tree(out, SERVICE_USER)
    log(f"read {n} certificate files from {TLS_DIR}")
    return f"Read {n} certificate file{'s' if n != 1 else ''}."


# ---- the directory server's system disc ----------------------------------------------------------------------------------------------------------------
def _safe_tree(p: Path) -> bool:
    """The build script, and the folder it lives in, belong to root and nobody else can write to them (and neither is a link): this program runs it as root."""
    try:
        for q in (p, p.parent):
            st = q.lstat()
            if st.st_uid != DIR_UID or st.st_mode & 0o022 or stat.S_ISLNK(st.st_mode):
                return False
        return True
    except OSError:
        return False


def _bk(kind):
    """What differs between the two system discs this helper builds (read when used, so that tests can point the module's folders somewhere else)."""
    if kind == "db":
        return {"app": DB_APP, "state": DB_STATE, "unit": DB_UNIT, "sub": "dbbuild", "glob": "vmos-db-*.iso", "state_env": "VMOS_DB_STATE", "app_env": "VMOS_DB_APP", "dir_env": "VMOS_DATABASE",
                "label": "database server", "cmd": "db-build-run"}
    return {"app": DIR_APP, "state": DIR_STATE, "unit": DIR_UNIT, "sub": "dirbuild", "glob": "vmos-dir-*.iso", "state_env": "VMOS_DIR_STATE", "app_env": "VMOS_DIR_APP", "dir_env": "VMOS_DIRECTORY",
            "label": "directory server", "cmd": "dir-build-run"}


def do_dir_build(req, st: Status, log: Log, conf, kind="dir"):
    """Starts the build of the directory server's system disc (10 to 25 minutes, needs the Internet) as its own systemd unit, so that updates of VMOS are not held up by it, and
    leaves progress in dirbuild/status.json (dbbuild/ for the database server) for its page. This function only starts it."""
    k = _bk(kind)
    st.step(0, f"Starting the build of the {k['label']}'s system")
    script = k["app"] / "build.sh"
    if not script.is_file() or not _safe_tree(script):
        raise Failure(f"The {k['label']}'s build files are missing, or not owned by root, in {k['app']}. Run:  cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan")
    r = subprocess.run([SYSTEMCTL, "is-active", k["unit"]], capture_output=True, text=True, timeout=30)
    if r.stdout.strip() in ("active", "activating"):
        return "A build is already running."
    out = DEVOPS / k["sub"]
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o755)
    jwrite(out / "status.json", {"state": "running", "step": "Starting", "started": now(), "updated": now(), "message": "", "iso": "", "tail": ""})
    subprocess.run([SYSTEMCTL, "reset-failed", k["unit"]], capture_output=True, text=True, timeout=30)
    fresh = [] if not (kind == "db" and req.get("fresh")) else ["--setenv=VMOS_DB_FRESH=1"]
    cmd = [SYSTEMD_RUN, f"--unit={k['unit']}", "--collect", "--no-block", f"--description=VMOS {k['label']}: building the system disc",
           f"--setenv=VMOS_DEVOPS={DEVOPS}", f"--setenv={k['app_env']}={k['app']}", f"--setenv={k['dir_env']}={k['state']}", f"--setenv=VMOS_DIR_UID={DIR_UID}", *fresh,
           "/usr/bin/python3", str(Path(__file__).resolve()), k["cmd"]]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    log(f"systemd-run: rc={r.returncode} {(r.stdout + r.stderr).strip()[:300]}")
    if r.returncode != 0:
        jwrite(out / "status.json", {"state": "failed", "step": "", "started": now(), "updated": now(), "message": "The build could not be started: " + clean(r.stderr, 200), "iso": "", "tail": ""})
        raise Failure("The build could not be started: " + clean(r.stderr or r.stdout, 200))
    return "The build has started. The Directory page shows how far it has got."


def cmd_dir_build_run(kind="dir") -> int:
    """Runs inside the transient unit: the build script, its output read line by line into a log, a heartbeat for the page, and a clear end state."""
    k = _bk(kind)
    out = DEVOPS / k["sub"]
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o755)
    script = k["app"] / "build.sh"
    state = {"state": "running", "step": "Starting", "started": now(), "updated": now(), "message": "", "iso": "", "tail": ""}
    tail = collections.deque(maxlen=14)
    lock = threading.Lock()

    def write():
        with lock:
            state["updated"] = now()
            state["tail"] = "\n".join(tail)[-1200:]
            jwrite(out / "status.json", state)
    if not script.is_file() or not _safe_tree(script):
        state.update(state="failed", message="The build files are missing or not owned by root.")
        write()
        return 1
    env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive", k["state_env"]: str(k["state"]), "HOME": "/root"}
    if kind == "db" and os.environ.get("VMOS_DB_FRESH") == "1":
        env["VMOS_DB_FRESH"] = "1"                                  # the only thing from the unit's own environment that the script is given
    logf = open(out / "build.log", "w")
    os.chmod(out / "build.log", 0o644)
    write()
    proc = subprocess.Popen(["/bin/bash", str(script)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", env=env, cwd="/")
    done = threading.Event()
    killer = threading.Timer(7200, proc.kill)
    killer.start()

    def beat():
        while not done.wait(5):
            write()
    threading.Thread(target=beat, daemon=True).start()
    iso = ""
    for line in proc.stdout:
        line = ANSI.sub("", line.rstrip("\n"))
        logf.write(line + "\n")
        logf.flush()
        step = line.startswith("==> ")
        with lock:
            if step:
                state["step"] = clean(line[4:], 120)
            elif line.startswith("DONE "):
                iso = line[5:].strip()
            if line.strip():
                tail.append(clean(line, 200))
        if step:
            write()                                              # a new stage shows on the page at once, not at the next heartbeat
    rc = proc.wait()
    done.set()
    killer.cancel()
    ok = rc == 0 and iso and Path(iso).is_file() and str(Path(iso).parent) == str(k["state"] / "images")
    if ok:
        for n in (iso, iso + ".json", iso + ".sha256"):
            try:
                os.chmod(n, 0o644)
            except OSError:
                pass
        os.chmod(k["state"] / "images", 0o755)
        discs = sorted((p for p in (k["state"] / "images").glob(k["glob"]) if p.is_file()), reverse=True)
        for old in discs[DIR_KEEP:]:
            for n in (old, Path(str(old) + ".json"), Path(str(old) + ".sha256")):
                n.unlink(missing_ok=True)
        state.update(state="done", step="Done", iso=iso, message="")
    else:
        last = next((x for x in reversed(list(tail)) if re.search(r"error|fail|cannot|could not|need about", x, re.I)), tail[-1] if tail else "")
        state.update(state="failed", message=clean(f"The build stopped (exit {rc}). {last}", 400))
    write()
    return 0 if ok else 1


def do_host_update(req, st: Status, log: Log, conf):
    """Apply ONLY the named security-fix packages to the server, with apt. --only-upgrade never installs a new package or removes one,
    the names are already filtered of kernel packages (a kernel move needs a reboot, done deliberately), and there is no dist-upgrade.
    The names were pattern-checked in read_request and are passed as argv, never through a shell."""
    pkgs = req.get("packages") or []
    if not pkgs:
        raise Failure("No valid security packages were given to update.")
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}
    st.step(0, "Refreshing the package lists")
    r = subprocess.run(["apt-get", "update"], capture_output=True, text=True, timeout=600, env=env)
    log((r.stdout + r.stderr).strip())
    if r.returncode != 0:
        raise Failure("Refreshing the package lists failed; nothing was changed. " + (r.stderr or r.stdout).strip()[:200])
    st.step(1, "Installing the security updates")
    r = subprocess.run(["apt-get", "install", "--only-upgrade", "-y", *pkgs], capture_output=True, text=True, timeout=1800, env=env)
    log((r.stdout + r.stderr).strip())
    if r.returncode != 0:
        raise Failure("Some updates did not install — see the log. " + (r.stderr or r.stdout).strip()[:200])
    st.finish(True, f"Applied security updates for {len(pkgs)} package{'s' if len(pkgs) != 1 else ''}. A service may have restarted; a new kernel, if any, still needs a reboot done deliberately.")


def do_config_write(req, st: Status, log: Log, conf):
    """Restore Config from Backup: the web program has put the saved vault files in place and left the saved certificate for this helper. Install it (the old one is kept aside, root only)
    and restart VMOS, so that it starts with the restored settings."""
    st.step(0, "Installing the saved certificate")
    src = _stage() / "config-write" / "tls"
    files = {}
    if src.is_dir():
        for name in TLS_FILES:
            p = src / name
            try:
                if p.is_symlink() or not p.is_file() or p.stat().st_size > 65536:
                    continue
                data = p.read_bytes()
            except OSError:
                continue
            if _pem_ok(name, data):
                files[name] = data
    if files:
        if TLS_DIR.exists():
            old = TLS_DIR.parent / f"{TLS_DIR.name}.old-{time.strftime('%Y%m%d-%H%M%S')}"
            shutil.copytree(TLS_DIR, old, symlinks=True)
            for q in [old, *old.rglob("*")]:
                try:
                    os.chmod(q, 0o700 if q.is_dir() else 0o600)
                except OSError:
                    pass
            log(f"the old certificate is kept in {old}")
        TLS_DIR.mkdir(parents=True, exist_ok=True)
        try:
            gid = pwd.getpwnam(SERVICE_USER).pw_gid
        except KeyError:
            gid = None
        for name, data in files.items():
            tmp = TLS_DIR / f".{name}.new"
            tmp.write_bytes(data)
            if name == "ca.key":
                os.chmod(tmp, 0o600)                                                   # the authority's key: root only, as the installer makes it
            else:
                os.chmod(tmp, 0o640)
                if gid is not None:
                    os.chown(tmp, 0, gid)
            os.replace(tmp, TLS_DIR / name)
        log(f"installed {', '.join(sorted(files))}")
    shutil.rmtree(_stage() / "config-write", ignore_errors=True)
    st.step(1, "Restarting VMOS")
    systemctl("reset-failed", LIVE_UNIT, log=log)
    systemctl("restart", LIVE_UNIT, check=True, log=log)
    st.step(2, "Checking the site is back")
    port = int(E("VMOS_PORT", "8443"))
    # Same restart, same reasoning as do_deploy's own check above: give it as long as a restart can legitimately take.
    for _ in range(120):
        if answers(port, ""):
            break
        time.sleep(1.5)
    else:
        raise Failure("The configuration is in place, but the site is not answering yet. Look at: journalctl -u vmos -n 40")
    return ("The saved configuration is in place" + (" with its certificate" if files else " (it had no certificate: this server keeps its own)") +
            ". Unlock VMOS with the volume password of the server it came from, or approve on your phone.")


STEPS = {"deploy": ["Getting the latest version from GitHub", "Checking it is the version you approved", "Updating the VMOS folder (git pull)", "Saving a copy of your settings first",
                    "Installing (the same as the update command)", "Writing down what changed"],
         "clone": ["Checking the live site", "Stopping the Hot Staging Zone", "Copying the live site's people, roles and settings", "Starting the Hot Staging Zone"],
         "restart-staging": ["Restarting the Hot Staging Zone"],
         "reject": ["Checking that the preview is gone from GitHub", "Rebuilding the Hot Staging Zone as a copy of the live version", "Restarting the Hot Staging Zone"],
         "update-staging": ["Getting the latest changes from GitHub", "Building the changes into the Hot Staging Zone", "Restarting the Hot Staging Zone"],
         "config-read": ["Reading the server's certificate"],
         "config-write": ["Installing the saved certificate", "Restarting VMOS", "Checking the site is back"],
         "dir-build": ["Starting the build of the directory server's system"],
         "db-build": ["Starting the build of the database server's system"],
         "forget-version": ["Removing that version from the list"],
         "host-security-update": ["Refreshing the package lists", "Installing the security updates"]}


def cmd_run() -> int:
    DEVOPS.mkdir(parents=True, exist_ok=True)
    lock = open(DEVOPS / ".lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return 0                                               # another run is going; it will pick up the request when it loops
    code = 0
    for _ in range(4):
        req = read_request()
        if req is None:
            break
        if "bad" in req:
            st = Status("none", "unknown")
            st.finish(False, f"The request was not understood ({req['bad']}) and was ignored.")
            code = 1
            continue
        st = Status(req["id"], req["action"], req["expect"], STEPS[req["action"]])
        log = Log(req["id"])
        log(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {req['action']} expect={req['expect'] or '-'} kind={req['kind']}")
        try:
            conf = read_conf()
            msg = {"deploy": do_deploy, "clone": do_clone, "restart-staging": do_restart_staging, "reject": do_reject, "update-staging": do_update_staging,
                   "config-read": do_config_read, "config-write": do_config_write, "dir-build": do_dir_build, "forget-version": do_forget_version, "host-security-update": do_host_update,
                   "db-build": lambda *a: do_dir_build(*a, kind="db")}[req["action"]](req, st, log, conf)
            st.finish(True, msg)
        except Failure as e:
            log(f"FAILED: {e}")
            st.finish(False, str(e))
            code = 1
        except Exception as e:                                 # a bug here must still end in a status the page can show
            log(f"ERROR: {type(e).__name__}: {e}")
            st.finish(False, f"The helper hit an unexpected error ({type(e).__name__}). The log is in {DEVOPS}/log/{req['id']}.log")
            code = 1
    return code


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    try:
        if cmd == "run":
            return cmd_run()
        if cmd == "dir-build-run":
            return cmd_dir_build_run()
        if cmd == "db-build-run":
            return cmd_dir_build_run("db")
        if cmd in ("install-record", "stage-build"):
            if len(argv) < 4 or argv[2] != "--src":
                print("usage: devops.py install-record|stage-build --src DIR", file=sys.stderr)
                return 2
            out = cmd_install_record(Path(argv[3])) if cmd == "install-record" else cmd_stage_build(Path(argv[3]))
            print(json.dumps(out) if isinstance(out, dict) else out)
            return 0
    except Failure as e:
        print(f"devops: {e}", file=sys.stderr)
        return 1
    print("usage: devops.py run | dir-build-run | db-build-run | install-record --src DIR | stage-build --src DIR", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
