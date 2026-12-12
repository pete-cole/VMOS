"""The installer's part of the Developers page (deploy/staging.sh): the update helper and its two systemd units, and the Hot Staging Zone's program, user, folders and settings.

Run here against a made-up server: every place the script writes to is moved into a temporary folder, and the programs that would change the real machine (adding users, systemctl, the
firewall, chown) are small stand-ins that write down what they were asked. The real devops.py runs for the parts that read and write its own files."""
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t.invalid", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}

FAKE_INSTALL = r'''#!/usr/bin/env python3
# the part of install(1) the script uses: -d makes folders; otherwise copy files to a file or into a folder. Owners and groups are accepted and ignored.
import os, shutil, sys
a, mode, d, pos, i = sys.argv[1:], None, False, [], 0
while i < len(a):
    if a[i] == "-d": d = True
    elif a[i] == "-m": mode = int(a[i + 1], 8); i += 1
    elif a[i] in ("-o", "-g"): i += 1
    else: pos.append(a[i])
    i += 1
if d:
    for p in pos: os.makedirs(p, exist_ok=True); mode and os.chmod(p, mode)
else:
    *srcs, dst = pos
    for s in srcs:
        t = os.path.join(dst, os.path.basename(s)) if os.path.isdir(dst) else dst
        shutil.copyfile(s, t); os.chmod(t, mode if mode is not None else 0o755)
'''


def fake(b: Path, name, body, py=False):
    p = b / name
    p.write_text(body if py else "#!/bin/bash\n" + body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)


@pytest.fixture
def srv(tmp_path):
    t = tmp_path
    b, log = t / "bin", t / "calls.log"
    b.mkdir()
    log.write_text("")
    src = t / "VMOS"
    (src / "deploy").mkdir(parents=True)
    (src / "vmos").mkdir()
    for n in ("staging.sh", "devops.py", "vmos-devops.service", "vmos-devops.path", "vmos-staging.service"):
        shutil.copyfile(ROOT / "deploy" / n, src / "deploy" / n)
    (src / "vmos" / "__init__.py").write_text("x = 1\n")
    (src / "requirements.txt").write_text("fastapi\n")
    subprocess.run(["git", "init", "-q", "-b", "main", str(src)], check=True, env=GENV)
    subprocess.run(["git", "-C", str(src), "add", "-A"], check=True, env=GENV)
    subprocess.run(["git", "-C", str(src), "commit", "-q", "-m", "First"], check=True, env=GENV, capture_output=True)
    etc, live = t / "etc", t / "opt-vmos"
    (etc / "tls").mkdir(parents=True)
    (etc / "tls" / "cert.pem").write_text("CERT")
    (etc / "tls" / "key.pem").write_text("KEY")
    live.mkdir()
    shutil.copyfile(src / "requirements.txt", live / "requirements.txt")
    envf = etc / "vmos.env"
    envf.write_text(f"VMOS_HOST=0.0.0.0\nVMOS_PORT=8443\nVMOS_VAULT={t}/live-vault\nVMOS_TLS_CERT={etc}/tls/cert.pem\nVMOS_KDF_T=3\nVMOS_KDF_M=65536\n")
    fake(b, "install", FAKE_INSTALL, py=True)
    fake(b, "id", f'echo "id $*" >> {log}\nexit 1')                                     # the user does not exist yet
    fake(b, "useradd", f'echo "useradd $*" >> {log}')
    fake(b, "usermod", f'echo "usermod $*" >> {log}')
    fake(b, "getent", "exit 0")
    fake(b, "chgrp", "exit 0")
    fake(b, "systemctl", f'echo "systemctl $*" >> {log}')
    fake(b, "ufw", f'echo "ufw $*" >> {log}\n[ "$1" = status ] && echo "Status: active"\nexit 0')
    env = {"PATH": f"{b}:/usr/bin:/bin", "HOME": str(t), "VMOS_STAGING_DATA": str(t / "stg-data"), "VMOS_STAGING_APP": str(t / "stg-app"), "VMOS_DEVOPS": str(t / "ops"), "VMOS_LIBDIR": str(t / "lib"),
           "VMOS_ETCDIR": str(etc), "VMOS_UNITDIR": str(t / "units"), "VMOS_SYSD": str(t / "systemd-here"), "VMOS_LIVEPY": "/opt/vmos/venv/bin/python", "VMOS_LIVE_APP": str(live), "VMOS_LIVE_VAULT": str(t / "live-vault")}
    (t / "units").mkdir()
    (t / "systemd-here").mkdir()
    return type("S", (), {"t": t, "src": src, "env": env, "log": log, "etc": etc, "envf": envf, "live": live})


def run(s, fn="setup_devops; echo \"devops rc=$?\"; setup_staging; echo \"staging rc=$?\"", **extra):
    script = (f'set -euo pipefail\nok(){{ echo "OK $*"; }}; warn(){{ echo "WARN $*"; }}\nSRC={s.src}; ENVF={s.envf}; MODE=lan; PORT=8443\n. {s.src}/deploy/staging.sh\n{fn}\n')
    r = subprocess.run(["bash", "-c", script], env={**s.env, **extra}, capture_output=True, text=True, timeout=120, cwd=s.t)
    return r.stdout + r.stderr, s.log.read_text()


def test_the_helper_and_its_units_are_put_in_place_without_ever_restarting_the_helper(srv):
    out, log = run(srv)
    assert "devops rc=0" in out and "OK Update helper" in out and "WARN" not in out, out
    lib = srv.t / "lib" / "devops.py"
    assert lib.exists() and os.access(lib, os.X_OK) and lib.read_text() == (ROOT / "deploy" / "devops.py").read_text()
    assert (srv.t / "units" / "vmos-devops.service").exists() and (srv.t / "units" / "vmos-devops.path").exists()
    assert "systemctl enable vmos-devops.path" in log and "systemctl start vmos-devops.path" in log
    assert "restart vmos-devops" not in log and "stop vmos-devops" not in log                      # it may be the very process running this installer
    conf = json.loads((srv.t / "ops" / "conf.json").read_text())
    assert conf["checkout"] == str(srv.src.resolve()) and conf["staging_port"] == 8444
    assert (srv.t / "ops" / "request").is_dir() and (srv.t / "ops" / "history").is_dir()
    v = json.loads((srv.live / "VERSION.json").read_text())
    assert len(v["commit"]) == 40 and v["subject"] == "First"


def test_the_preview_program_user_and_settings_are_separate_from_the_live_site(srv):
    out, log = run(srv)
    assert "staging rc=0" in out and "Hot Staging Zone built" in out and "WARN" not in out, out
    assert "useradd --system --home" in log and "vmos-staging" in log and "usermod -aG kvm vmos-staging" in log
    app = srv.t / "stg-app"
    assert (app / "vmos" / "__init__.py").read_text() == "x = 1\n" and json.loads((app / "VERSION.json").read_text())["pending"] is False
    assert (app / "run.sh").read_text() == "#!/bin/sh\nexec /opt/vmos/venv/bin/python -m vmos serve\n" and os.access(app / "run.sh", os.X_OK)
    env = (srv.etc / "staging.env").read_text()
    lines = dict(ln.split("=", 1) for ln in env.splitlines() if "=" in ln and not ln.startswith("#"))
    assert lines["VMOS_STAGING"] == "1" and lines["VMOS_PORT"] == "8444" and lines["VMOS_HOST"] == "0.0.0.0" and lines["VMOS_NET"] == "none" and lines["VMOS_VULN_AUTO"] == "0"
    assert lines["VMOS_KDF_T"] == "3" and lines["VMOS_KDF_M"] == "65536"                           # the same password strength as the live site, so the same volume password opens the copy
    d = str(srv.t / "stg-data")
    for k in ("VMOS_VAULT", "VMOS_BACKUP", "VMOS_CACHE", "VMOS_IMAGES", "VMOS_FILTER_DIR", "VMOS_FW_DIR", "VMOS_FW_RUN", "VMOS_DEV"):
        assert lines[k].startswith(d), k
    assert "live-vault" not in env and lines["VMOS_RUN"] == "/run/vmos-staging" and lines["VMOS_RAM"] == "/dev/shm/vmos-staging"        # nothing shared with the live site
    assert lines["VMOS_TLS_CERT"] == f"{srv.etc}/staging-tls/cert.pem" and (srv.etc / "staging-tls" / "key.pem").read_text() == "KEY"      # its own copy of the certificate
    assert (srv.t / "units" / "vmos-staging.service").exists() and "systemctl enable vmos-staging" in log
    assert "restart vmos-staging" not in log                                                       # nothing to start until the live site has been copied in
    assert "ufw allow 8444/tcp" in log


def test_with_a_copy_already_in_place_the_preview_is_restarted_so_it_shows_the_newest_changes(srv):
    (srv.t / "stg-data" / "vault").mkdir(parents=True)
    (srv.t / "stg-data" / "vault" / "header.json").write_text("{}")
    out, log = run(srv)
    assert "Hot Staging Zone restarted with the preview" in out and "systemctl restart vmos-staging" in log


def test_a_local_only_install_does_not_open_the_preview_port_or_copy_a_certificate(srv):
    srv.envf.write_text(f"VMOS_HOST=127.0.0.1\nVMOS_PORT=8443\nVMOS_VAULT={srv.t}/live-vault\n")
    out, log = run(srv)
    assert "staging rc=0" in out
    env = (srv.etc / "staging.env").read_text()
    assert "VMOS_TLS_CERT" not in env and "VMOS_HOST=127.0.0.1" in env and "ufw allow" not in log and not (srv.etc / "staging-tls").exists()


def test_it_says_so_instead_of_failing_when_the_folder_is_not_a_git_checkout(srv):
    shutil.rmtree(srv.src / ".git")
    out, log = run(srv, 'setup_devops && echo "devops rc=0" || echo "devops rc=1"')
    assert "devops rc=1" in out and "WARN The Developers page needs the folder you installed from to be a git checkout" in out
    assert not (srv.t / "stg-app").exists()


def test_without_systemd_the_files_are_still_put_in_place_and_nothing_is_started(srv):
    shutil.rmtree(srv.t / "systemd-here")
    out, log = run(srv)
    assert "devops rc=0" in out and "staging rc=0" in out and "systemd is not running here" in out
    assert "systemctl" not in log and (srv.t / "stg-app" / "run.sh").exists()


def test_running_it_again_keeps_the_same_user_and_replaces_the_program_in_place(srv):
    run(srv)
    (srv.t / "stg-app" / "stale.txt").write_text("from the last build")
    out, log = run(srv)
    assert "staging rc=0" in out and not (srv.t / "stg-app" / "stale.txt").exists() and (srv.t / "stg-app" / "run.sh").exists()
    assert not (srv.t / "stg-app.new").exists() and not (srv.t / "stg-app.old").exists()


def test_the_main_installer_runs_the_new_step_last_and_never_stops_because_of_it():
    sh = (ROOT / "deploy/install.sh").read_text()
    assert '. "$SRC/deploy/staging.sh"' in sh and "6/7  The Developers page and the Hot Staging Zone" in sh and "7/7  Done" in sh
    assert "setup_devops && setup_staging || warn" in sh                                            # a problem here is a warning: the live site is already running
    assert sh.index('"$DEVOPS/request"') < sh.index('step "5/7')                                   # the folder for requests exists before VMOS starts (its sandbox is built from it)
    assert "git openssh-client" in sh
    for step in range(1, 8):
        assert f"{step}/7" in sh
    assert "/6 " not in sh and "/6 " not in sh
    un = (ROOT / "deploy/uninstall.sh").read_text()
    for needle in ("vmos-staging", "vmos-devops", "/opt/vmos-staging", "/var/lib/vmos-staging"):
        assert needle in un
    unit = (ROOT / "deploy/vmos.service").read_text()
    assert "/var/lib/vmos-devops/request" in unit                                                   # the web program may leave a request there and nowhere else new
    assert subprocess.run(["bash", "-n", str(ROOT / "deploy/install.sh")]).returncode == 0
    assert subprocess.run(["bash", "-n", str(ROOT / "deploy/uninstall.sh")]).returncode == 0
