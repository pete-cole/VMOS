"""The Developers page: review what is waiting in the Hot Staging Zone, publish it to GitHub, and roll the live site back.

How a change travels. Claude never pushes to the live branch ("main"). It pushes a preview to a branch called "staging". Running the usual update command on the server
(cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan) installs the live site from "main" and the Hot Staging Zone from "staging", on a port of its own, with a PREVIEW
layer over every page (see stagemode.py). You use the preview, and when you are happy you press Publish Live on the Developers page: this module moves "main" forward to the
exact commit you reviewed, and asks the root helper (deploy/devops.py, a separate systemd service) to run the same update command on this server. The helper is the only
part that ever runs as root; this program only leaves it a small request file. Rolling back works the same way: it makes a new commit on "main" that has exactly the files of an
earlier deployment (nothing is erased from history, and the next update command stays a simple fast-forward) and asks the helper to install it.
Rejecting a change is the other way out of the Hot Staging Zone: it deletes the "staging" branch on GitHub (only if it is still the preview you were looking at, and never
"main") and asks the helper to rebuild the Hot Staging Zone as a plain copy of the live version, so the rejected code is gone from it.

Secrets: the one secret here is the GitHub deploy key (a key that can write to this one repository and nothing else). It is made inside VMOS, kept in the encrypted index, put in
a private file in RAM only for the few seconds a git command needs it, and never shown again; only its public half is. Nothing here ever holds a GitHub password or token.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from . import backups as _backups, configbak
from .stagemode import build_info

UPDATE_COMMAND = "cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan"
GITHUB_HOSTKEY = "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"       # from docs.github.com ("GitHub's SSH key fingerprints")
GITHUB_HOSTKEY_FPR = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
GATE_S = 1200                       # the Developers page stays open this long after the last thing you did there
STALE_JOB_S = 1800                  # a helper that has said "running" for this long without a word is treated as gone
SHA_RE = re.compile(r"^[0-9a-f]{40}\Z")
ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,60}\Z")
SHOT_RE = re.compile(r"^deploy/previews/[A-Za-z0-9._-]{1,80}\.png\Z")
ROUTE_RE = re.compile(r"^[a-z0-9/_-]{0,40}\Z")
PNG = b"\x89PNG\r\n\x1a\n"
SHOT_MAX = 900 * 1024
STAGING_HOST_KEY = "dev:staging_host"                                       # the name the Hot Staging Zone is reachable by from the internet (a second Cloudflare route), kept in the vault index
HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
NOT_INSTALLED = ("The update helper is not installed on this server yet. Run this once, and then come back:  " + UPDATE_COMMAND)


class DevError(Exception):
    """Something to say to the administrator as it stands. code: dev-locked asks the page to show its password box again."""

    def __init__(self, message, code="error"):
        super().__init__(message)
        self.code = code


# ---- the description that travels with a change (deploy/change.json) -----------------------------------------------------------------------------------
def _txt(x, n) -> str:
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", str(x if x is not None else "")).strip()[:n]


def parse_manifest(text) -> tuple[dict | None, str]:
    """(manifest, '') or (None, why). Every field is cut to a safe length; screenshot paths must be PNG files under deploy/previews/."""
    try:
        d = json.loads(text if isinstance(text, str) else bytes(text).decode("utf-8", "replace"))
    except (ValueError, TypeError):
        return None, "deploy/change.json is not valid JSON."
    if not isinstance(d, dict):
        return None, "deploy/change.json should hold one object."
    cid = _txt(d.get("id"), 60)
    if not ID_RE.match(cid):
        return None, "deploy/change.json needs an id (letters, digits, . _ -)."
    changes = [_txt(c, 300) for c in (d.get("changes") or []) if isinstance(c, str) and _txt(c, 300)][:30]
    pages = []
    for p in (d.get("pages") or [])[:4]:
        if not isinstance(p, dict):
            continue
        shot = str(p.get("shot") or "")
        route = _txt(p.get("route"), 40)
        if shot and not SHOT_RE.match(shot):
            continue
        pages.append({"title": _txt(p.get("title"), 60) or "Page", "route": route if ROUTE_RE.match(route) else "", "shot": shot})
    return {"id": cid, "title": _txt(d.get("title"), 120) or "Changes", "summary": _txt(d.get("summary"), 600), "changes": changes, "pages": pages}, ""


def parse_remote(url: str) -> tuple[str, str] | None:
    m = re.match(r"^(?:https://(?:[^@/]+@)?github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$", (url or "").strip())
    return (m.group(1), m.group(2)) if m else None


def _fingerprint(public_line: str) -> str:
    try:
        blob = base64.b64decode(public_line.split()[1])
        return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    except Exception:
        return ""


class Dev:
    def __init__(self, core, run=subprocess.run, now=time.time):
        self.c, self.run, self.now = core, run, now
        self.mu = threading.RLock()
        self.gate: dict[str, float] = {}               # console cookie -> when the Developers page closes again
        self.last_sync = {"at": 0, "error": ""}
        self.busy = False                              # a publish or a rollback is being started
        self.term = None                               # the in-browser terminal (devterm.DevTerm), attached by devapi
        self.sleep = time.sleep                        # (tests replace it)
        self._pending_cfg = None                       # a configuration file that was opened and is waiting for the person to confirm: {token, opened, exp}
        self._pending_archive = None                   # a backup set that was opened and is waiting for the person to confirm restoring it: {token, path, mk, vh, exp}

    # ---- places -------------------------------------------------------------------------------------------------------------------
    @property
    def cfg(self):
        return self.c.cfg

    @property
    def mirror(self) -> Path:
        return Path(self.cfg.dev_dir) / "mirror.git"

    @property
    def ops(self) -> Path:
        return Path(self.cfg.devops_dir)

    def conf(self) -> dict:
        try:
            d = json.loads((self.ops / "conf.json").read_text())
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def helper_ready(self) -> bool:
        return bool(self.conf()) and (self.ops / "request").is_dir()

    def remote(self) -> dict:
        """Where the code is fetched from and pushed to. Normally both come from the checkout's own "origin" (a GitHub address); a test or a different host can name them in conf.json."""
        c = self.conf()
        slug = parse_remote(c.get("origin", ""))
        fetch = c.get("fetch_url") or (f"https://github.com/{slug[0]}/{slug[1]}.git" if slug else "")
        push = c.get("push_url") or (f"git@github.com:{slug[0]}/{slug[1]}.git" if slug else "")
        return {"fetch": fetch, "push": push, "slug": f"{slug[0]}/{slug[1]}" if slug else "", "ssh": push.startswith(("git@", "ssh://"))}

    # ---- the gate ----------------------------------------------------------------------------------------------------------------
    def enter(self, tok, admin_pw):
        self.c.admin(admin_pw, "dev.enter", strict=True)
        self.open_gate(tok)

    def open_gate(self, tok):
        """Opens the Developers page for this console. The caller has already proved who is asking (the admin password, or the admin approval of a paired phone: both are in the activity log)."""
        with self.mu:
            self.gate[tok] = self.now() + GATE_S
            for t in [t for t, e in self.gate.items() if e < self.now()]:
                self.gate.pop(t, None)

    def ok(self, tok) -> bool:
        with self.mu:
            e = self.gate.get(tok or "")
            if not e or e < self.now():
                self.gate.pop(tok or "", None)
                return False
            self.gate[tok] = self.now() + GATE_S
            return True

    def leave(self, tok):
        with self.mu:
            self.gate.pop(tok or "", None)
        if self.term:
            self.term.close_for(tok, "locked")

    def alive(self, tok) -> bool:
        """Is the Developers page still open for this console? (Looking does not keep it open.)"""
        with self.mu:
            e = self.gate.get(tok or "")
            return bool(e) and e >= self.now()

    def need_live(self, what):
        if self.cfg.staging:
            raise DevError(f"{what} only works on the live site. This is the Hot Staging Zone: it is a preview, and it has no connection to GitHub.")

    # ---- the deploy key ---------------------------------------------------------------------------------------------------------------
    def _key(self) -> dict | None:
        raw = self.c.index.kv_get("dev:key") if self.c.index else None
        try:
            d = json.loads(raw) if raw else None
        except ValueError:
            return None
        return d if isinstance(d, dict) and d.get("private") and d.get("public") else None

    def key_info(self) -> dict | None:
        k = self._key()
        return {"public": k["public"], "fingerprint": _fingerprint(k["public"]), "created": k.get("created")} if k else None

    def make_key(self) -> dict:
        self.need_live("Making the GitHub key")
        from cryptography.hazmat.primitives import serialization as S
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        k = Ed25519PrivateKey.generate()
        pem = k.private_bytes(S.Encoding.PEM, S.PrivateFormat.OpenSSH, S.NoEncryption()).decode()
        pub = k.public_key().public_bytes(S.Encoding.OpenSSH, S.PublicFormat.OpenSSH).decode() + " vmos-hot-staging"
        with self.mu:
            self.c.index.kv_set("dev:key", json.dumps({"private": pem, "public": pub, "created": int(self.now())}))
            self.c.index.save()
        self.c.audit.log("dev.key.created", fingerprint=_fingerprint(pub))
        return self.key_info()

    def forget_key(self):
        self.need_live("Removing the GitHub key")
        self.c.index.kv_del("dev:key")
        self.c.index.save()
        self.c.audit.log("dev.key.removed")

    # ---- git ------------------------------------------------------------------------------------------------------------------------
    def _env(self, extra=None) -> dict:
        home = Path(self.cfg.dev_dir)
        home.mkdir(parents=True, exist_ok=True)
        return {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": str(home), "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_AUTHOR_NAME": "Yado One Developers page", "GIT_AUTHOR_EMAIL": "developers@vmos.invalid",
                "GIT_COMMITTER_NAME": "Yado One Developers page", "GIT_COMMITTER_EMAIL": "developers@vmos.invalid", **(extra or {})}

    def _git(self, *args, env=None, timeout=60, check=True, binary=False, cwd=None):
        cmd = ["git"] + ([] if cwd else ["--git-dir", str(self.mirror)]) + ["-c", "core.hooksPath=/dev/null", *args]
        try:
            r = self.run(cmd, capture_output=True, text=not binary, timeout=timeout, env=self._env(env), cwd=cwd)
        except FileNotFoundError:
            raise DevError("Git is not installed on this server. Run the installer again:  " + UPDATE_COMMAND) from None
        except subprocess.TimeoutExpired:
            raise DevError("GitHub did not answer in time. Check this server's internet connection and try again.") from None
        if check and r.returncode != 0:
            raise DevError(self._explain((r.stderr if not binary else r.stderr.decode("utf-8", "replace")).strip()) or "Git could not do that.")
        return r

    @staticmethod
    def _explain(msg: str) -> str:
        m = msg or ""
        if re.search(r"Permission denied \(publickey\)|Could not read from remote|deploy key|read-only", m, re.I):
            return "GitHub did not accept the key. Check the key is added under the repository's Settings, Deploy keys, with \"Allow write access\" ticked, then try again."
        if re.search(r"non-fast-forward|fetch first|rejected", m, re.I):
            return "GitHub's main branch has moved on since you reviewed. Press Refresh, and review what is waiting again."
        if re.search(r"Could not resolve host|Connection timed out|Network is unreachable|Connection refused", m, re.I):
            return "This server could not reach GitHub. Check its internet connection and try again."
        if re.search(r"Host key verification failed|REMOTE HOST IDENTIFICATION", m, re.I):
            return "The computer that answered is not GitHub (its identity did not match). Nothing was sent."
        lines = [ln for ln in m.splitlines() if ln.strip() and not ln.lstrip().startswith("hint:")]                    # git's own advice ("use git pull") is about a checkout, not this page
        return re.sub(r"\s+", " ", " ".join(lines[-3:])).strip()[:300]

    def _ensure_mirror(self):
        if not (self.mirror / "HEAD").exists():
            self.mirror.parent.mkdir(parents=True, exist_ok=True)
            self._git("init", "--bare", "--quiet", str(self.mirror), cwd=str(self.mirror.parent), check=True)

    @contextmanager
    def _ssh(self):
        """The environment for a command that talks to GitHub over SSH: the deploy key in a private file in RAM (removed straight after) and GitHub's published host key, pinned."""
        key = self._key()
        if not key:
            yield {}
            return
        base = Path(self.cfg.ram_dir) / "dev"
        base.mkdir(parents=True, exist_ok=True)
        os.chmod(base, 0o700)
        d = Path(tempfile.mkdtemp(prefix="k-", dir=base))
        try:
            kf, kh = d / "key", d / "known_hosts"
            fd = os.open(kf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(key["private"] if key["private"].endswith("\n") else key["private"] + "\n")
            kh.write_text(GITHUB_HOSTKEY + "\n")
            yield {"GIT_SSH_COMMAND": f"ssh -i {kf} -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile={kh} -o GlobalKnownHostsFile=/dev/null "
                                      f"-o HostKeyAlgorithms=ssh-ed25519 -o PasswordAuthentication=no -o ConnectTimeout=15 -o LogLevel=ERROR"}
        finally:
            try:
                (d / "key").write_bytes(b"\0" * 512)
            except OSError:
                pass
            shutil.rmtree(d, ignore_errors=True)

    def _rev(self, ref) -> str:
        r = self._git("rev-parse", "--verify", "--quiet", ref + "^{commit}", check=False)
        out = (r.stdout or "").strip()
        return out if SHA_RE.match(out) else ""

    def sync(self) -> dict:
        """Bring this server's copy of the GitHub repository up to date (main and staging). Never raises for a network problem: it records it, and the page says so."""
        with self.mu:
            rm = self.remote()
            if not rm["fetch"]:
                self.last_sync = {"at": self.now(), "error": "The address of the GitHub repository is not known yet. Run the update command once:  " + UPDATE_COMMAND}
                return self.last_sync
            try:
                self._ensure_mirror()
                with self._ssh() as env:
                    urls = [(rm["push"], env)] if (env and rm["ssh"]) else []                      # with the key, read over SSH too (works for a private repository); public HTTPS is the fallback
                    urls.append((rm["fetch"], None))
                    err = ""
                    for u, e in urls:
                        r = self._git("fetch", "--quiet", "--no-tags", u, "+refs/heads/main:refs/remotes/origin/main", env=e, timeout=120, check=False)
                        if r.returncode != 0:
                            err = self._explain((r.stderr or "").strip()) or "GitHub did not answer."
                            continue
                        err = ""
                        ls = self._git("ls-remote", "--heads", u, "refs/heads/staging", env=e, timeout=60, check=False)
                        if ls.returncode == 0 and (ls.stdout or "").strip():
                            self._git("fetch", "--quiet", "--no-tags", u, "+refs/heads/staging:refs/remotes/origin/staging", env=e, timeout=120, check=False)
                        elif ls.returncode == 0:
                            self._git("update-ref", "-d", "refs/remotes/origin/staging", check=False)          # there is no staging branch on GitHub (any more)
                        break
                    self.last_sync = {"at": self.now(), "error": err}
            except DevError as e:
                self.last_sync = {"at": self.now(), "error": str(e)}
            return self.last_sync

    # ---- what is waiting ---------------------------------------------------------------------------------------------------------------
    def _show(self, sha, path, binary=False):
        r = self._git("show", f"{sha}:{path}", check=False, binary=binary)
        return r.stdout if r.returncode == 0 else None

    def pending(self) -> dict:
        main, stg = self._rev("refs/remotes/origin/main"), self._rev("refs/remotes/origin/staging")
        out = {"state": "none", "main": main, "sha": stg, "short": stg[:7]}
        if not main or not stg or main == stg:
            return out
        ahead = int((self._git("rev-list", "--count", f"{main}..{stg}", check=False).stdout or "0").strip() or 0)
        behind = int((self._git("rev-list", "--count", f"{stg}..{main}", check=False).stdout or "0").strip() or 0)
        if ahead == 0:
            return out                                                                       # staging is old news: everything in it is already live
        if behind:
            return {**out, "state": "stale", "message": "The preview on GitHub was built on an older version of the live site. Ask Claude to rebuild the preview on top of the current one."}
        commits = []
        for ln in (self._git("log", f"{main}..{stg}", "--format=%H%x1f%an%x1f%at%x1f%s", "-n", "60", check=False).stdout or "").splitlines():
            p = ln.split("\x1f")
            if len(p) == 4 and SHA_RE.match(p[0]):
                commits.append({"sha": p[0], "short": p[0][:7], "who": p[1][:60], "at": int(p[2] or 0), "subject": p[3][:200]})
        files = []
        for ln in (self._git("diff", "--numstat", main, stg, check=False).stdout or "").splitlines()[:300]:
            p = ln.split("\t", 2)
            if len(p) == 3:
                files.append({"path": p[2][:200], "added": int(p[0]) if p[0].isdigit() else None, "removed": int(p[1]) if p[1].isdigit() else None})
        man, why = (None, "")
        raw = self._show(stg, "deploy/change.json")
        if raw is not None:
            man, why = parse_manifest(raw)
        title = (man or {}).get("title") or (commits[0]["subject"] if commits else "Changes")
        out.update({"state": "ready", "title": title, "summary": (man or {}).get("summary", ""),
                    "changes": (man or {}).get("changes") or [c["subject"] for c in commits][:30], "pages": [], "commits": commits, "files": files,
                    "added": sum(f["added"] or 0 for f in files), "removed": sum(f["removed"] or 0 for f in files), "manifest_error": why if raw is not None else ""})
        for i, p in enumerate((man or {}).get("pages") or []):
            out["pages"].append({"title": p["title"], "route": p["route"], "shot": bool(p["shot"]), "n": i})
        return out

    def pending_shot(self, n: int, sha: str) -> bytes:
        if not SHA_RE.match(sha or ""):
            raise DevError("Not a known preview.")
        raw = self._show(sha, "deploy/change.json")
        man, _ = parse_manifest(raw) if raw is not None else (None, "")
        pages = (man or {}).get("pages") or []
        if not 0 <= n < len(pages) or not pages[n]["shot"]:
            raise DevError("There is no picture for that page.")
        data = self._show(sha, pages[n]["shot"], binary=True)
        if not data or not data.startswith(PNG) or len(data) > SHOT_MAX:
            raise DevError("There is no picture for that page.")
        return data

    # ---- the helper ------------------------------------------------------------------------------------------------------------------
    def deploy_status(self) -> dict:
        try:
            st = json.loads((self.ops / "status.json").read_text())
        except (OSError, ValueError):
            st = {}
        if not isinstance(st, dict):
            st = {}
        out = {"state": str(st.get("state") or "idle"), "action": str(st.get("action") or ""), "job": str(st.get("job") or ""), "step": _txt(st.get("step"), 120),
               "message": _txt(st.get("message"), 400), "started": st.get("started"), "updated": st.get("updated"), "finished": st.get("finished"),
               "expect": str(st.get("expect") or ""), "steps": [{"title": _txt(s.get("title"), 80), "state": str(s.get("state") or "")[:12]} for s in (st.get("steps") or []) if isinstance(s, dict)][:12]}
        if out["state"] == "running" and (self.now() - float(out["updated"] or 0)) > STALE_JOB_S:
            out.update(state="failed", message="The update helper stopped answering. Check it with:  systemctl status vmos-devops")
        return out

    def deploy_log(self, job: str) -> str:
        if not ID_RE.match(job or ""):
            return ""
        try:
            return (self.ops / "log" / f"{job}.log").read_text(errors="replace")[-6000:]
        except OSError:
            return ""

    def _request(self, action, **fields):
        d = self.ops / "request"
        if not self.helper_ready():
            raise DevError(NOT_INSTALLED)
        if self.deploy_status()["state"] == "running":
            raise DevError("An update is already running. Wait for it to finish.")
        payload = {"id": secrets.token_hex(6), "action": action, "at": int(self.now()), **fields}
        tmp = d / ".req.tmp"
        tmp.write_text(json.dumps(payload))
        os.replace(tmp, d / "req.json")
        return payload["id"]

    def host_security_update(self, packages):
        """Apply the named security-fix packages to the server itself, through the root helper (triggered from Vulnerability Patching).
        Only security packages, never the kernel (filtered in the helper too), never a dist-upgrade. Progress shows via deploy_status()."""
        pkgs = [str(p) for p in (packages or [])][:150]
        if not pkgs:
            raise DevError("There are no standard security updates to apply to this server right now.")
        return self._request("host-security-update", packages=pkgs)

    # ---- the configuration file (configbak.py) -------------------------------------------------------------------------------------
    CONFIG_WAIT_S = 25
    CONFIG_TTL_S = 300

    def _tls_direct(self) -> dict:
        out = {}
        for n in configbak.TLS_FILES:
            try:
                p = Path(self.cfg.tls_dir) / n
                if p.is_file() and p.stat().st_size <= 65536:
                    out[n] = p.read_bytes()
            except OSError:
                pass
        return out

    def _read_tls(self) -> tuple[dict, str]:
        """The server's certificate files, and a sentence about what is missing. The root helper reads them (it alone can read the authority's key)."""
        d = self.ops / "request" / "config-read"
        note = ""
        if self.helper_ready() and self.deploy_status()["state"] != "running":
            try:
                job = self._request("config-read")
                end = time.monotonic() + self.CONFIG_WAIT_S
                st = {}
                while time.monotonic() < end:
                    st = self.deploy_status()
                    if st["job"] == job and st["state"] in ("done", "failed"):
                        break
                    self.sleep(0.4)
                if st.get("job") == job and st.get("state") == "done":
                    got = {}
                    for n in configbak.TLS_FILES:
                        try:
                            if (d / n).is_file():
                                got[n] = (d / n).read_bytes()
                        except OSError:
                            pass
                    shutil.rmtree(d, ignore_errors=True)
                    if got:
                        return got, ""
                    note = "This server has no HTTPS certificate (it is set up for this computer only), so there was none to include."
                else:
                    note = "The update helper did not read the certificate in time."
            except DevError as e:
                note = str(e)
            finally:
                shutil.rmtree(d, ignore_errors=True)
        got = self._tls_direct()
        if got:
            return got, "The key of the certificate authority can only be read by the update helper, which did not answer, so it is not in the file."
        return {}, note or "The certificate was not included: the update helper is not installed and the certificate could not be read."

    def config_backup(self) -> tuple[bytes, dict, str]:
        """Backup Current Config: the configuration as one file for the person to keep. Returns its bytes, a summary and its name."""
        self.need_live("Saving the configuration")
        tls, note = self._read_tls()
        data, info = configbak.make(self.c, tls, note, self.now())
        name = time.strftime("vmos-config-%Y%m%d-%H%M%S", time.localtime(self.now())) + ".vmosconf"
        self.c.audit.log("config.backup", files=info["files"], size=info["size"], certificate=info["certificate"])
        return data, info, name

    def _restore_ready(self):
        if not self.helper_ready():
            raise DevError("The update helper is not installed on this server yet, and restoring needs it (to install the certificate and restart Yado One). Run this once, and then come back:  " + UPDATE_COMMAND)
        if self.deploy_status()["state"] == "running":
            raise DevError("An update is already running. Wait for it to finish.")
        n = len(self.c.index.vms())
        if n:
            raise DevError(f"This server already has {n} machine{'s' if n != 1 else ''}. A configuration is restored onto a server that has none (a new one): restoring would replace the list "
                           "of machines and leave their disks behind. Restore it on a fresh deployment instead.")

    def config_check(self, data: bytes, volume_password: str) -> dict:
        """Restore Config from Backup, step one: open the file with the old server's volume password and say what is in it. Nothing is changed yet."""
        self.need_live("Restoring a configuration")
        self._restore_ready()
        try:
            opened = configbak.open_file(data, volume_password)
        except configbak.ConfigError as e:
            raise DevError(str(e)) from None
        token = secrets.token_hex(16)
        with self.mu:
            self._pending_cfg = {"token": token, "opened": opened, "exp": self.now() + self.CONFIG_TTL_S}
        return {"token": token, "summary": configbak.summary(opened)}

    def config_restore(self, token: str, approved: bool) -> dict:
        """Step two: replace this server's configuration with the file's. The vault is locked first (so nothing running can save over it), the files are written, and the update helper
        installs the certificate and restarts VMOS."""
        self.need_live("Restoring a configuration")
        if not approved:
            raise DevError("Tick the box to say you want this server's configuration replaced.")
        with self.mu:
            p = self._pending_cfg
            if not p or not secrets.compare_digest(str(token or ""), p["token"]) or p["exp"] < self.now():
                self._pending_cfg = None
                raise DevError("The file was opened too long ago. Choose it again.")
        self._restore_ready()
        from .core import VMOSError
        try:
            self.c.lock()
        except VMOSError as e:
            raise DevError(str(e)) from None
        opened = p["opened"]
        try:
            done = configbak.apply(self.cfg.vault_dir, opened, self.now())
        except OSError as e:
            raise DevError(f"The files could not be written ({e.strerror or e}). Nothing more was done. The old ones are in the vault folder under config-before-restore-…") from None
        from .audit import Audit
        from .crypto import hkdf
        self.c.audit = Audit(Path(self.cfg.vault_dir) / "audit.log", hkdf(opened["mk"], "audit"))      # anything still running that writes to the log writes to the restored one, with its key
        a = getattr(self.c, "approvals", None)
        if a is not None:
            with a.mu:
                a.conf = a._load()                                                   # what is in memory is the old server's; the helper restarts VMOS in a moment, but nothing may save it over the file meanwhile
        stage = self.ops / "request" / "config-write"
        shutil.rmtree(stage, ignore_errors=True)
        tls = {k[4:]: v for k, v in opened["files"].items() if k.startswith("tls/")}
        if tls:
            (stage / "tls").mkdir(parents=True, mode=0o700)
            for n, v in tls.items():
                fd = os.open(stage / "tls" / n, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(v)
        with self.mu:
            self._pending_cfg = None
        job = self._request("config-write")
        return {"job": job, "kept_in": done["kept_in"], "summary": configbak.summary(opened)}

    # ---- restoring Yado One itself from a weekly backup set (local, or one extracted from an Archive Backups file by core.py's
    # archive_restore_stage()). Unlike Backup/Restore Config above, a set's header.json/index.enc are not wrapped in a configbak file of their
    # own -- they are this server's real vault files, copied as they stood (backup()'s own docstring explains why a set is always safe to restore
    # from on its own: index.enc and header.json are written whole into every set, never diffed). So the volume password asked for here is simply
    # whatever password unlocks that header -- normally this server's own, since a set is usually restored onto the server that made it. ----------
    ARCHIVE_RESTORE_TTL_S = 300

    def _archive_restore_ready(self):
        if not self.helper_ready():
            raise DevError("The update helper is not installed on this server yet, and restoring needs it (to restart Yado One once the files are replaced). "
                            "Run this once, and then come back:  " + UPDATE_COMMAND)
        if self.deploy_status()["state"] == "running":
            raise DevError("An update is already running. Wait for it to finish.")
        if self.c.running_ids():
            raise DevError("Shut every machine down first: restoring replaces who exists, their roles and every setting, and that must not happen while a machine is running.")

    STAGE_RE = re.compile(r"^[0-9a-f]{32}\Z")

    def _restore_source_path(self, source: dict) -> Path:
        """set_path never comes from the browser as a raw path -- just a kind ("local" or "staged"), a set's own folder name, and (for "staged")
        the token archive_restore_stage() handed back. Resolved here, against this server's own folders, and checked against the real set-name
        pattern, so nothing the person's browser sends can point anywhere else on disk."""
        name = str((source or {}).get("name") or "")
        if not _backups.NAME_RE.match(name):
            raise DevError("That is not a backup this server made.")
        kind = (source or {}).get("kind")
        if kind == "local":
            rp = Path(self.cfg.backup_dir) / name
        elif kind == "staged":
            stage = str(source.get("stage") or "")
            if not self.STAGE_RE.match(stage):
                raise DevError("That is not a backup this server made.")
            rp = Path(self.cfg.vault_dir) / "restore-stage" / stage / name
        else:
            raise DevError("That is not a backup this server made.")
        if not (rp / "header.json").is_file():
            raise DevError("That backup could not be found.")
        return rp

    def archive_restore_check(self, source: dict, volume_password: str) -> dict:
        """Restore from a backup, step one: open a chosen set's own header.json + index.enc with its volume password and say what is in it.
        Nothing is changed yet. source: {"kind": "local"|"staged", "name": ..., "stage": ...} as core.py's archive_restore_sources() /
        archive_restore_stage() name things."""
        self.need_live("Restoring a backup")
        self._archive_restore_ready()
        rp = self._restore_source_path(source)
        try:
            vh = json.loads((rp / "header.json").read_text())
        except (OSError, ValueError):
            raise DevError("That backup's header is missing or damaged.") from None
        k = configbak._check_header(vh)
        from cryptography.exceptions import InvalidTag
        from .crypto import derive, hkdf, unwrap
        try:
            mk = unwrap(derive(volume_password, bytes.fromhex(vh["vol_salt"]), k["t"], k["m"], k["p"]), bytes.fromhex(vh["wrapped_mk"]), b"mk")
        except InvalidTag:
            raise DevError("That is not the volume password of the server this backup was made on.") from None
        from .index import Index
        try:
            idx = Index(rp / "index.enc", hkdf(mk, "index"))
        except InvalidTag:
            raise DevError("The backup's data is damaged, or that is not the right volume password.") from None
        try:
            vms = idx.vms()
            people = idx.q("SELECT COUNT(*) n FROM users")[0]["n"]
        finally:
            idx.db.close()
        token = secrets.token_hex(16)
        made = _backups.set_time(rp.name)
        with self.mu:
            self._pending_archive = {"token": token, "path": str(rp), "mk": mk, "vh": vh, "exp": self.now() + self.ARCHIVE_RESTORE_TTL_S}
        return {"token": token, "summary": {"made": made, "people": people, "phones": len(vh.get("phone_slots", {})),
                                             "machines": [{"id": vm["id"], "name": vm["name"]} for vm in vms]}}

    def archive_restore_apply(self, token: str, approved: bool) -> dict:
        """Step two: replace this server's own header.json + index.enc with the backup's. The vault is locked first (so nothing running saves
        over what is written here), the two files are written in place (the old ones kept aside, exactly as Restore Config from Backup does), and
        the update helper restarts Yado One. Machine directories on disk are never touched -- only the vault's own index of them is replaced, so a
        machine the restored index still lists but that has no VM Backup & Disaster Recovery point yet will show as broken until one is restored."""
        self.need_live("Restoring a backup")
        if not approved:
            raise DevError("Tick the box to say you want this server's configuration replaced.")
        with self.mu:
            p = self._pending_archive
            if not p or not secrets.compare_digest(str(token or ""), p["token"]) or p["exp"] < self.now():
                self._pending_archive = None
                raise DevError("The backup was opened too long ago. Choose it again.")
        self._archive_restore_ready()
        from .core import VMOSError
        try:
            self.c.lock()
        except VMOSError as e:
            raise DevError(str(e)) from None
        vault_dir = Path(self.cfg.vault_dir)
        stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(self.now()))
        keep = vault_dir / f"config-before-restore-{stamp}"
        try:
            keep.mkdir(parents=True, mode=0o700, exist_ok=True)
            for n in ("header.json", "index.enc"):
                if (vault_dir / n).is_file():
                    shutil.copy2(vault_dir / n, keep / n)
            src = Path(p["path"])
            configbak._put(vault_dir / "index.enc", (src / "index.enc").read_bytes())
            configbak._put(vault_dir / "header.json", json.dumps(p["vh"], indent=1).encode())
        except OSError as e:
            raise DevError(f"The files could not be written ({e.strerror or e}). Nothing more was done. The old ones are in the vault folder under config-before-restore-…") from None
        from .audit import Audit
        from .crypto import hkdf
        if (vault_dir / "audit.log").is_file():
            shutil.copy2(vault_dir / "audit.log", keep / "audit.log")
            (vault_dir / "audit.log").unlink()                 # a weekly backup never carries the activity log (unlike Restore Config from Backup): rather than
        self.c.audit = Audit(vault_dir / "audit.log", hkdf(p["mk"], "audit"))      # risk entries now unreadable under a different key, the log starts fresh here
        self.c.audit.log("backuparchive.restored", saved_in=Path(p["path"]).name)
        with self.mu:
            self._pending_archive = None
        job = self._request("config-write")
        return {"job": job, "kept_in": keep.name}

    # ---- history ------------------------------------------------------------------------------------------------------------------------
    def _entries(self) -> list[dict]:
        try:
            raw = json.loads((self.ops / "history.json").read_text())
        except (OSError, ValueError):
            return []
        out = []
        for e in (raw.get("entries") if isinstance(raw, dict) else None) or []:
            if not isinstance(e, dict) or not ID_RE.match(str(e.get("id", ""))) or not SHA_RE.match(str(e.get("commit", ""))):
                continue
            out.append({"id": e["id"], "at": e.get("at"), "kind": str(e.get("kind") or "publish")[:12], "commit": e["commit"], "short": e["commit"][:7],
                        "tree": str(e.get("tree") or "") if SHA_RE.match(str(e.get("tree") or "")) else "", "title": _txt(e.get("title"), 120), "summary": _txt(e.get("summary"), 600),
                        "changes": [_txt(c, 300) for c in (e.get("changes") or []) if isinstance(c, str)][:30], "restored_from": _txt(e.get("restored_from"), 60),
                        "baseline": bool(e.get("baseline")), "shots": [{"title": _txt(s.get("title"), 60), "route": _txt(s.get("route"), 40)} for s in (e.get("shots") or []) if isinstance(s, dict)][:4]})
        return out

    def history(self) -> dict:
        ent = self._entries()
        cur = ent[-1] if ent else None
        older = [e for e in reversed(ent[:-1])]
        targets = []
        for e in older:
            e = dict(e)
            e["can_roll_back"] = bool(cur and e["tree"] and e["tree"] != cur["tree"] and not e["baseline"])
            e["why_not"] = "" if e["can_roll_back"] else ("This is where the Developers page began; going back to it would remove the Developers page itself." if e["baseline"] else "This is the same program as the live one.")
            targets.append(e)
        targets = [t for t in targets if t["can_roll_back"] or not t["baseline"]][:4]
        return {"current": cur, "rollbacks": targets}

    def history_shot(self, eid: str, n: int) -> bytes:
        if not ID_RE.match(eid or "") or not 0 <= n < 4:
            raise DevError("There is no picture for that.")
        try:
            data = (self.ops / "history" / eid / f"shot-{n}.png").read_bytes()
        except OSError:
            raise DevError("There is no picture for that.") from None
        if not data.startswith(PNG) or len(data) > SHOT_MAX:
            raise DevError("There is no picture for that.")
        return data

    # ---- what stops a restart --------------------------------------------------------------------------------------------------------
    def running_machines(self) -> list[dict]:
        """The machines that are awake right now: [{id, name}]."""
        out = []
        for vid in self.c.running_ids():
            try:
                nm = self.c.index.vm(vid)["name"]
            except KeyError:
                nm = "A machine"
            out.append({"id": vid, "name": nm})
        return out

    def blockers(self) -> list[str]:
        c, out = self.c, []
        for m in self.running_machines():
            out.append(f"“{m['name']}” is running. Shut it down first: restarting the site would switch it off with no warning.")
        if any(j.get("status") == "copying" for j in c._assigning.values()):
            out.append("A machine is being handed to a person. Wait for it to finish.")
        if c.maint.busy:
            out.append("Files are being written into a switched-off machine. Wait for it to finish.")
        v = c.vuln
        if v and v.patching():
            out.append("Patches are being installed in a machine. Wait for them to finish.")
        return out

    def frozen(self) -> int:
        return sum(1 for v in self.c.index.vms() if v["state"] == "suspended")

    # ---- staging --------------------------------------------------------------------------------------------------------------------------
    def _staging_json(self) -> dict:
        try:
            d = json.loads((self.ops / "staging.json").read_text())
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    # ---- the Hot Staging Zone's own name ----------------------------------------------------------------------------------------------
    @staticmethod
    def staging_name(host: str) -> str:
        """The name typed for the Hot Staging Zone (for example staging.yado.one), cleaned: lower case, no https:// and no trailing slash. "" for none. Raises DevError with a sentence when it cannot be a name."""
        h = (host or "").strip().lower()
        if h.startswith("https://"):
            h = h[8:]
        h = h.rstrip("/")
        if not h:
            return ""
        if "/" in h or ":" in h or "?" in h or "#" in h or " " in h:
            raise DevError("Type only the name, for example staging.yado.one: no port and nothing after it. Cloudflare serves it on the normal secure port.")
        try:
            ipaddress.ip_address(h)
        except ValueError:
            pass
        else:
            raise DevError("That is an IP address. It has to be a name, such as staging.yado.one.")
        parts = h.split(".")
        if len(h) > 253 or len(parts) < 2 or not all(HOST_LABEL.match(p) for p in parts) or parts[-1].isdigit() or h.endswith((".local", ".lan", ".internal", ".home.arpa", ".mshome.net")):
            raise DevError("That is not a name on the internet. Use the one you gave the Hot Staging Zone in Cloudflare, for example staging.yado.one.")
        return h

    def staging_host(self) -> str:
        """The saved name of the Hot Staging Zone, or ""."""
        try:
            return self.staging_name(self.c.index.kv_get(STAGING_HOST_KEY, "") if self.c.index else "")
        except DevError:
            return ""

    def set_staging_host(self, host: str) -> dict:
        self.need_live("Setting the Hot Staging Zone's address")
        name = self.staging_name(host)
        if name and name == self.own_name():
            raise DevError("That is the name of the live site. The Hot Staging Zone needs a name of its own, for example staging.yado.one.")
        with self.mu:
            if name:
                self.c.index.kv_set(STAGING_HOST_KEY, name)
            else:
                self.c.index.kv_del(STAGING_HOST_KEY)
        self.c.audit.log("dev.staging.address", host=name)
        return {"host": name}

    def own_name(self) -> str:
        """The public name the phone app was given for the live site (for example yado.one), if there is one."""
        try:
            ph = getattr(self.c, "phone", None)
            return (ph.st.get("public_host") or "") if ph else ""
        except Exception:                                                                    # noqa: BLE001
            return ""

    @staticmethod
    def _get_info(host: str, ips: list[str]) -> tuple[int, dict, bytes]:
        """GET /api/system/info from https://host, connecting to one of the addresses already checked (so the name cannot change under us). Returns (status, lower-case headers, up to 64 KB of body)."""
        ctx = ssl.create_default_context()
        last: Exception = OSError("no address answered")
        for ip in ips[:3]:
            try:
                raw = socket.create_connection((ip, 443), timeout=8)
            except OSError as e:
                last = e
                continue
            try:
                sock = ctx.wrap_socket(raw, server_hostname=host)
            except Exception:
                raw.close()
                raise
            conn = http.client.HTTPSConnection(host, 443, timeout=8, context=ctx)
            conn.sock = sock
            try:
                conn.request("GET", "/api/system/info", headers={"Host": host, "Accept": "application/json", "User-Agent": "YadoOne-DevCheck", "Connection": "close"})
                r = conn.getresponse()
                return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read(65536)
            finally:
                conn.close()
        raise last

    def check_staging_host(self) -> dict:
        """Does the saved name reach the Hot Staging Zone? Asks it, from here, the way anyone on the internet would, and says in plain words what is wrong when it does not."""
        self.need_live("Checking the Hot Staging Zone's address")
        host = self.staging_host()
        if not host:
            raise DevError("Save the address first.")
        out = self._probe_staging(host)
        self.c.audit.log("dev.staging.check", host=host, result=out["code"])
        return {"host": host, **out}

    def _probe_staging(self, host: str) -> dict:
        def res(level, code, message):
            return {"level": level, "code": code, "ok": level == "ok", "message": message}
        try:
            infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except socket.gaierror:
            return res("bad", "dns", f"The name “{host}” does not exist yet. In Cloudflare, add it as a published application route of your tunnel (the steps are below), wait a minute, then check again.")
        ips = sorted({i[4][0] for i in infos}, key=lambda a: (":" in a, a))
        private = [a for a in ips if not ipaddress.ip_address(a).is_global]
        if not ips or private:
            return res("warn", "private", f"“{host}” points to an address on a private network ({(private or ['nothing'])[0]}). This check only works for names on the internet, so it cannot tell. The link on this page still works if the name reaches this server.")
        try:
            status, headers, body = self._get_info(host, ips)
        except ssl.SSLError:
            return res("bad", "tls", f"The secure certificate shown for “{host}” is not valid for that name. Cloudflare makes it by itself for names of your own domain, a minute or so after the route is added: check the spelling, wait, and try again.")
        except (OSError, http.client.HTTPException):
            return res("bad", "connect", f"“{host}” did not answer within 8 seconds. Check that the tunnel is running on this server (the cloudflared service) and that the route exists.")
        if status in (301, 302, 303, 307, 308) and "cloudflareaccess.com" in headers.get("location", ""):
            return res("ok", "access", f"“{host}” is behind Cloudflare Access (it asks you to sign in first). That is a good gate. This check cannot sign in, so it cannot look further; open the link to see.")
        if status in (502, 503, 504, 520, 521, 522, 523, 524, 530):
            run = "it is running" if self.staging_running() else "it is NOT running: press “Copy the live site into it” first"
            return res("bad", "tunnel", f"Cloudflare answered with {status} but could not pass the request on. Check that the route's service is https://localhost:{self.cfg.staging_port} with certificate verification switched off, that cloudflared is running, and that the Hot Staging Zone is up ({run}).")
        try:
            info = json.loads(body.decode("utf-8", "replace"))
            staging = isinstance(info, dict) and info.get("staging")
        except ValueError:
            info, staging = None, None
        if status == 200 and info is not None:
            if staging:
                b = (info.get("build") or {}).get("short") or ""
                return res("ok", "ok", f"“{host}” reaches the Hot Staging Zone" + (f", showing {b}." if b else "."))
            return res("bad", "live", f"“{host}” reaches the live site, not the Hot Staging Zone. In Cloudflare the route's service for this name must be https://localhost:{self.cfg.staging_port} (the live site's is port {self.cfg.port}).")
        return res("bad", "other", f"“{host}” answered with {status}, which is not Yado One. Check the name and the route in Cloudflare.")

    @staticmethod
    def _lan_addresses() -> list[str]:
        """This server's own addresses on the local network (not tunnels or machine bridges), for a link to the Hot Staging Zone when the page was opened through a public name."""
        try:
            from .phoneapp.service import local_addresses
            return [a["ip"] for a in local_addresses() if a.get("kind") == "lan"][:4]
        except Exception:                                                                    # noqa: BLE001 - a link is a convenience: never let it break the page
            return []

    def staging_running(self) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", self.cfg.staging_port), timeout=0.6):
                return True
        except OSError:
            return False

    def clone_staging(self):
        self.need_live("Copying the live site into the Hot Staging Zone")
        b = self.blockers()
        if b:
            raise DevError(b[0])
        with self.mu:
            self.c.index.save()                                  # so that what the helper copies is the site as it is right now
            jid = self._request("clone")
        self.c.audit.log("dev.clone", job=jid)
        return {"job": jid}

    def restart_staging(self):
        self.need_live("Restarting the Hot Staging Zone")
        jid = self._request("restart-staging")
        self.c.audit.log("dev.staging.restart", job=jid)
        return {"job": jid}

    def update_staging(self):
        """The "Update the Hot Staging Zone" button: have the helper get GitHub's branches, build the preview waiting there into the Hot Staging Zone and restart it. The live site is not touched."""
        self.need_live("Updating the Hot Staging Zone")
        jid = self._request("update-staging")
        self.c.audit.log("dev.staging.update", job=jid)
        return {"job": jid}

    # ---- everything the page shows -------------------------------------------------------------------------------------------------
    def state(self) -> dict:
        cfg, rm = self.cfg, self.remote()
        live, stg = build_info(cfg.live_app), build_info(cfg.staging_app)
        hist = self.history()
        sj = self._staging_json()
        out = {"staging_mode": bool(cfg.staging), "command": UPDATE_COMMAND, "helper": self.helper_ready(), "repo": {"slug": rm["slug"], "ssh": rm["ssh"], "key": self.key_info() if self.c.index else None,
               "tools": {"git": bool(shutil.which("git")), "ssh": bool(shutil.which("ssh"))}},
               "live": live, "staging": {"installed": stg, "running": self.staging_running() if not cfg.staging else True, "port": cfg.staging_port, "addresses": [] if cfg.staging else self._lan_addresses(), "host": "" if cfg.staging else self.staging_host(), "cloned_at": sj.get("cloned_at"), "cloned_from": sj.get("from_commit")},
               "history": hist, "deploy": self.deploy_status(), "blockers": [] if cfg.staging else self.blockers(), "running": [] if cfg.staging else self.running_machines(), "frozen": 0 if cfg.staging else self.frozen(),
               "github": {**self.last_sync, "main": "", "staging": ""}, "pending": {"state": "none"}, "can_publish": False, "why_not": "", "can_reject": False, "why_not_reject": "",
               "update": {"can": False, "why": ""}, "term": self.term.info() if self.term else None,
               "config": {"machines": len(self.c.index.vms()) if self.c.index else 0}}
        if cfg.staging:
            out["why_not"] = out["why_not_reject"] = "This is the Hot Staging Zone: publishing, rejecting and rolling back only work on the live site."
            out["update"]["why"] = "This is the Hot Staging Zone, a preview. Updating only works on the live site."
            return out
        if not (self.mirror / "HEAD").exists() and rm["fetch"]:
            self.sync()
            out["github"].update(self.last_sync)
        if (self.mirror / "HEAD").exists():
            p = self.pending()
            out["pending"] = p
            out["github"].update({"main": p.get("main", ""), "staging": p.get("sha", "")})
            if p["state"] == "ready":
                p["installed_matches"] = bool(stg and stg["commit"] == p["sha"])
                p["main_installed"] = bool(live and live["commit"] == p["main"])
        why = ""
        if not out["helper"]:
            why = NOT_INSTALLED
        elif not rm["ssh"] and not self.conf().get("push_url"):
            why = "This repository is not on GitHub, so the Developers page cannot publish to it."
        elif rm["ssh"] and not out["repo"]["key"]:
            why = "Make the GitHub key first (below), and add it to the repository, so this page may publish."
        elif out["pending"]["state"] != "ready":
            why = "Nothing is waiting for approval."
        elif not out["pending"].get("installed_matches"):
            why = "The Hot Staging Zone is not showing these changes yet. Run the update command on the server, then review them there."
        elif out["pending"].get("main_installed") is False:
            why = "The live site is not on the latest version of GitHub's main branch. Run the update command first."
        elif out["deploy"]["state"] == "running":
            why = "An update is running."
        out["can_publish"] = not why
        out["why_not"] = why
        rwhy = ""                                                                            # rejecting needs the helper and the key, but not a quiet site: only the Hot Staging Zone restarts
        if not out["helper"]:
            rwhy = NOT_INSTALLED
        elif not rm["ssh"] and not self.conf().get("push_url"):
            rwhy = "This repository is not on GitHub, so the Developers page cannot remove the preview from it."
        elif rm["ssh"] and not out["repo"]["key"]:
            rwhy = "Make the GitHub key first (below): it is what lets this page remove the preview from GitHub."
        elif out["pending"]["state"] not in ("ready", "stale"):
            rwhy = "Nothing is waiting for approval."
        elif out["deploy"]["state"] == "running":
            rwhy = "An update is running."
        out["can_reject"] = not rwhy
        out["why_not_reject"] = rwhy
        uwhy = ""                                                                            # updating needs the helper and a quiet site, like publishing, but no GitHub key and nothing waiting
        if not out["helper"]:
            uwhy = NOT_INSTALLED
        elif out["blockers"]:
            uwhy = out["blockers"][0]
        elif out["deploy"]["state"] == "running":
            uwhy = "An update is running."
        out["update"] = {"can": not uwhy, "why": uwhy}
        return out

    # ---- publish ---------------------------------------------------------------------------------------------------------------------
    def _push(self, sha: str, branch: str = "main") -> None:
        rm = self.remote()
        if not rm["push"]:
            raise DevError("The address of the GitHub repository is not known.")
        with self._ssh() as env:
            if rm["ssh"] and not env:
                raise DevError("Make the GitHub key first, and add it to the repository with write access.")
            self._git("push", "--quiet", rm["push"], f"{sha}:refs/heads/{branch}", env=env, timeout=120)

    def publish(self, sha: str, approved: bool) -> dict:
        """Move main forward to exactly the commit that was reviewed (never a force), then have the server update itself."""
        self.need_live("Publishing")
        if not approved:
            raise DevError("Tick the box to say you approve of all these changes.")
        if not SHA_RE.match(sha or ""):
            raise DevError("Not a known preview. Press Refresh and try again.")
        with self.mu:
            if self.busy:
                raise DevError("A publish is already starting.")
            self.busy = True
            try:
                b = self.blockers()
                if b:
                    raise DevError(b[0])
                if not self.helper_ready():
                    raise DevError(NOT_INSTALLED)
                if self.deploy_status()["state"] == "running":
                    raise DevError("An update is already running. Wait for it to finish.")
                st = self.sync()
                if st["error"]:
                    raise DevError(st["error"])
                p = self.pending()
                if p["state"] != "ready" or p["sha"] != sha:
                    raise DevError("The preview on GitHub is not the one you reviewed. Press Refresh, and review what is waiting again.")
                stg = build_info(self.cfg.staging_app)
                if not stg or stg["commit"] != sha:
                    raise DevError("The Hot Staging Zone is not showing these changes. Run the update command on the server, review them there, then publish.")
                live = build_info(self.cfg.live_app)
                if live and live["commit"] != p["main"]:
                    raise DevError("The live site is not on the latest version of GitHub's main branch. Run the update command first.")
                self.c.index.save()
                self.c.audit.log("dev.publish", sha=sha, title=p.get("title", "")[:120], commits=len(p.get("commits", [])))
                self._push(sha)
                jid = self._request("deploy", expect=sha, kind="publish")
                return {"job": jid, "sha": sha}
            finally:
                self.busy = False

    def update(self, approved: bool) -> dict:
        """The update command on this server, from the page: ask the root helper to bring the VMOS folder up to GitHub's main (git pull) and install it (install.sh).
        It is exactly what Publish Live does after it has pushed, minus the pushing, so nothing here can change what is on GitHub."""
        self.need_live("Updating")
        if not approved:
            raise DevError("Tick the box to say you want to update now.")
        with self.mu:
            if self.busy:
                raise DevError("An update is already starting.")
            self.busy = True
            try:
                b = self.blockers()
                if b:
                    raise DevError(b[0])
                if not self.helper_ready():
                    raise DevError(NOT_INSTALLED)
                if self.deploy_status()["state"] == "running":
                    raise DevError("An update is already running. Wait for it to finish.")
                self.c.index.save()
                self.c.audit.log("dev.update")
                return {"job": self._request("deploy", kind="pull")}
            finally:
                self.busy = False

    def _delete_remote(self, branch: str, expect: str) -> None:
        """Remove the preview branch from GitHub, but only if it is still exactly the commit that was looked at (a newer preview that arrived meanwhile is never thrown away).
        Only ever used for "staging": main is never deleted, moved backwards or forced by this page."""
        if branch != "staging" or not SHA_RE.match(expect or ""):
            raise DevError("Only the preview branch can be removed.")
        rm = self.remote()
        if not rm["push"]:
            raise DevError("The address of the GitHub repository is not known.")
        with self._ssh() as env:
            if rm["ssh"] and not env:
                raise DevError("Make the GitHub key first, and add it to the repository with write access.")
            r = self._git("push", "--quiet", f"--force-with-lease=refs/heads/{branch}:{expect}", rm["push"], f":refs/heads/{branch}", env=env, timeout=120, check=False)
        if r.returncode != 0:
            err = (r.stderr or "").strip()
            if re.search(r"stale info|remote ref .* does not exist|no such ref", err, re.I):
                raise DevError("The preview on GitHub changed while you were looking at it. Press Refresh, and look at what is waiting again. Nothing was removed.")
            if re.search(r"protected branch|GH006|GH013|declined to delete|deletion of the current branch", err, re.I):
                raise DevError("GitHub would not let the key delete the preview branch (it may be protected). Delete the branch called staging on GitHub yourself, then press Refresh.")
            raise DevError(self._explain(err) or "Git could not do that.")

    def reject(self, sha: str, approved: bool) -> dict:
        """Throw away the changes waiting for approval: delete the preview branch on GitHub (only if it is still the one that was reviewed), then have the server rebuild the Hot Staging Zone
        as a plain copy of the live version. The live site, GitHub's main branch and the machines are not touched, and only the Hot Staging Zone restarts."""
        self.need_live("Rejecting changes")
        if not approved:
            raise DevError("Tick the box to say you do not approve of these changes and want them thrown away.")
        if not SHA_RE.match(sha or ""):
            raise DevError("Not a known preview. Press Refresh and try again.")
        with self.mu:
            if self.busy:
                raise DevError("Another change is already starting.")
            self.busy = True
            try:
                if not self.helper_ready():
                    raise DevError(NOT_INSTALLED)
                if self.deploy_status()["state"] == "running":
                    raise DevError("An update is already running. Wait for it to finish.")
                st = self.sync()
                if st["error"]:
                    raise DevError(st["error"])
                p = self.pending()
                if p["state"] not in ("ready", "stale") or p["sha"] != sha:
                    raise DevError("The preview on GitHub is not the one you were looking at. Press Refresh, and look at what is waiting again.")
                self._delete_remote("staging", sha)
                self._git("update-ref", "-d", "refs/remotes/origin/staging", check=False)               # this server's own copy forgets it too, so the page stops showing it at once
                self.c.audit.log("dev.reject", sha=sha, title=(p.get("title") or "")[:120], commits=len(p.get("commits", [])), state=p["state"])
                try:
                    jid = self._request("reject")
                except DevError as e:
                    raise DevError(f"The preview was removed from GitHub, but the Hot Staging Zone could not be reset just now ({e}). Run the update command on the server to finish:  {UPDATE_COMMAND}") from None
                return {"job": jid, "sha": sha}
            finally:
                self.busy = False

    def rollback(self, eid: str, approved: bool) -> dict:
        self.need_live("Rolling back")
        if not approved:
            raise DevError("Tick the box to say you understand what will be undone.")
        with self.mu:
            if self.busy:
                raise DevError("A rollback is already starting.")
            self.busy = True
            try:
                b = self.blockers()
                if b:
                    raise DevError(b[0])
                if not self.helper_ready():
                    raise DevError(NOT_INSTALLED)
                if self.deploy_status()["state"] == "running":
                    raise DevError("An update is already running. Wait for it to finish.")
                h = self.history()
                target = next((t for t in h["rollbacks"] if t["id"] == eid), None)
                if not target:
                    raise DevError("That version is no longer in the list. Press Refresh.")
                if not target["can_roll_back"]:
                    raise DevError(target["why_not"] or "That version cannot be restored.")
                cur = h["current"]
                st = self.sync()
                if st["error"]:
                    raise DevError(st["error"])
                tip = self._rev("refs/remotes/origin/main")
                if not tip or tip != cur["commit"]:
                    raise DevError("GitHub's main branch is not what the live site is running. Run the update command first, then roll back.")
                if not self._rev(target["commit"]):
                    raise DevError("This server does not have that version's files any more. Press Refresh and try again.")
                when = time.strftime("%d %b %Y %H:%M", time.localtime(float(target["at"] or 0)))
                msg = (f"Roll back to {when}: {target['title']}\n\nMade by the Yado One Developers page. The files are exactly those of {target['short']} "
                       f"(deployed {when}). Nothing was erased: the later versions stay in the history.")
                tree = target["tree"] if self._git("cat-file", "-e", target["tree"] + "^{tree}", check=False).returncode == 0 else ""
                if not tree:
                    tree = (self._git("rev-parse", target["commit"] + "^{tree}").stdout or "").strip()
                new = (self._git("commit-tree", tree, "-p", tip, "-m", msg).stdout or "").strip()
                if not SHA_RE.match(new):
                    raise DevError("The restore commit could not be made.")
                self.c.index.save()
                self.c.audit.log("dev.rollback", to=target["id"], to_commit=target["short"], new=new[:12])
                self._push(new)
                jid = self._request("deploy", expect=new, kind="rollback", restored_from=target["id"])
                return {"job": jid, "sha": new}
            finally:
                self.busy = False

    def forget_version(self, eid: str, approved: bool) -> dict:
        """Delete one of the older versions from the list of versions you can go back to (the live one cannot be deleted). The list is kept by the root helper, so this asks it to. Nothing but the
        record and its pictures goes: the program on this server, GitHub and the machines are untouched."""
        self.need_live("Deleting a version")
        if not approved:
            raise DevError("Tick the box to say you understand this version will be deleted.")
        with self.mu:
            if self.busy:
                raise DevError("Something is already starting.")
            self.busy = True
            try:
                if not self.helper_ready():
                    raise DevError(NOT_INSTALLED)
                target = next((t for t in self.history()["rollbacks"] if t["id"] == eid), None)
                if not target:
                    raise DevError("That version is no longer in the list. Press Refresh.")
                jid = self._request("forget-version", version=target["id"])
                self.c.audit.log("dev.version_deleted", version=target["id"], commit=target["short"], title=target["title"])
                return {"job": jid, "id": target["id"]}
            finally:
                self.busy = False

    def test_connection(self) -> dict:
        """Can this server read the repository with its key, and would GitHub let it write? (A push that changes nothing, asked not to change anything.)"""
        self.need_live("Testing the GitHub connection")
        rm = self.remote()
        if not rm["push"]:
            raise DevError("The address of the GitHub repository is not known yet. Run the update command once:  " + UPDATE_COMMAND)
        with self.mu:
            self._ensure_mirror()
            with self._ssh() as env:
                if rm["ssh"] and not env:
                    raise DevError("Make the GitHub key first.")
                r = self._git("ls-remote", "--heads", rm["push"], "refs/heads/main", env=env, timeout=60, check=False)
                if r.returncode != 0:
                    return {"ok": False, "read": False, "write": False, "message": self._explain((r.stderr or "").strip()) or "GitHub did not answer."}
                tip = self._rev("refs/remotes/origin/main") or ""
                if not tip:
                    self.sync()
                    tip = self._rev("refs/remotes/origin/main") or ""
                if not tip:
                    return {"ok": True, "read": True, "write": False, "message": "GitHub answered, but this server has no copy of the main branch yet. Press Refresh."}
                w = self._git("push", "--dry-run", "--quiet", rm["push"], f"{tip}:refs/heads/main", env=env, timeout=60, check=False)
                if w.returncode != 0:
                    return {"ok": False, "read": True, "write": False, "message": self._explain((w.stderr or "").strip()) or "GitHub did not allow writing."}
        return {"ok": True, "read": True, "write": True, "message": "The key works: this server can read the repository and GitHub accepted a (test) write."}
