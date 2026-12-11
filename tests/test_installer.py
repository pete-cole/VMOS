"""The installer's Tailscale step (deploy/tailscale.sh) and the way install.sh decides what to set up, run with stand-ins for curl, tailscale, systemctl and apt.
Nothing here installs anything: each test builds a folder of small fake programs and puts it first on PATH. The real download from tailscale.com is not exercised."""
import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
INSTALL = ROOT / "deploy/install.sh"
TS = ROOT / "deploy/tailscale.sh"


def fake(bin_dir: Path, name: str, body: str):
    p = bin_dir / name
    p.write_text("#!/bin/bash\n" + body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)


@pytest.fixture
def box(tmp_path):
    """A pretend server: a PATH of fake programs, a log of what was run, and a socket file that appears when the pretend Tailscale service starts."""
    b = tmp_path / "bin"
    b.mkdir()
    log = tmp_path / "log"
    log.write_text("")
    sock = tmp_path / "tailscaled.sock"
    inst = tmp_path / "tailscale-installer.sh"
    state = tmp_path / "installed"
    env = {"PATH": f"{b}:/usr/bin:/bin", "LOG": str(log), "TS_SOCK": str(sock), "TS_SCRIPT_URL": "https://example.invalid/install.sh", "INST": str(inst), "STATE": str(state), "HOME": str(tmp_path)}
    # curl: hands back the pretend installer script (or fails), writing it where -o says
    fake(b, "curl", 'echo "curl $*" >> "$LOG"\n[ -n "$CURL_FAIL" ] && exit 22\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done\ncp "$INST" "$out"\n')
    fake(b, "systemctl", 'echo "systemctl $*" >> "$LOG"\n[ "$1 $2" = "enable --now" ] && [ -z "$NO_SOCKET" ] && python3 -c "import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])" "$TS_SOCK" 2>/dev/null\nexit 0\n')
    fake(b, "sleep", "exit 0")
    fake(b, "seq", 'exec /usr/bin/seq "$@"')
    # the pretend Tailscale package: once the installer ran, a tailscale program exists
    inst.write_text(f'#!/bin/sh\necho installer ran >> "$LOG"\n[ -n "$INSTALL_FAILS" ] && {{ echo "E: Unable to locate package tailscale"; exit 1; }}\ncat > "{b}/tailscale" <<\'EOS\'\n#!/bin/bash\necho "tailscale $*" >> "$LOG"\n[ "$1" = version ] && {{ echo 1.78.1; exit 0; }}\n[ "$1" = set ] && [ -n "$SET_FAILS" ] && exit 1\nexit 0\nEOS\nchmod +x "{b}/tailscale"\n' + "# padding so the script looks like a real one\n" * 80)
    return b, log, env, tmp_path


def run_ts(box, extra_env=None, installed=False):
    b, log, env, tmp = box
    if installed:
        fake(b, "tailscale", 'echo "tailscale $*" >> "$LOG"\n[ "$1" = version ] && { echo 1.76.0; exit 0; }\n[ "$1" = set ] && [ -n "$SET_FAILS" ] && exit 1\nexit 0\n')
    e = {**env, **(extra_env or {})}
    script = f'ok(){{ echo "OK $*"; }}; warn(){{ echo "WARN $*"; }}; mkdir -p /run/systemd/system 2>/dev/null; . {TS}; setup_tailscale; echo "done rc=$?"'
    r = subprocess.run(["bash", "-c", script], env=e, capture_output=True, text=True, timeout=60)
    return r.stdout + r.stderr, log.read_text()


def test_tailscale_is_installed_when_it_is_missing_and_vmos_is_made_its_operator(box):
    out, log = run_ts(box)
    assert "installer ran" in log and "curl -fsSL --max-time 60 -o" in log
    assert "systemctl enable --now tailscaled" in log
    assert "tailscale set --operator=vmos" in log
    assert "OK Tailscale installed (1.78.1)" in out and "OK Tailscale lets VMOS control it (operator: vmos)" in out and "WARN" not in out
    assert out.strip().endswith("done rc=0")


def test_an_existing_tailscale_is_not_installed_again(box):
    out, log = run_ts(box, installed=True)
    assert "installer ran" not in log and "curl" not in log                                  # nothing is downloaded: it is already there
    assert "OK Tailscale is already installed (1.76.0)" in out
    assert "tailscale set --operator=vmos" in log                                            # but it is still made controllable, which is the part people forget


def test_the_account_vmos_runs_as_can_be_other_than_vmos(box):
    out, log = run_ts(box, {"TS_USER": "pete"}, installed=True)
    assert "tailscale set --operator=pete" in log and "operator: pete" in out


def test_no_internet_is_a_warning_with_the_command_to_run_later_not_a_stop(box):
    out, log = run_ts(box, {"CURL_FAIL": "1"})
    assert "WARN Could not download Tailscale's installer" in out and "curl -fsSL https://tailscale.com/install.sh | sh" in out
    assert "WARN The phone app will not work until Tailscale is installed." in out
    assert "installer ran" not in log and out.strip().endswith("done rc=0")


def test_a_failing_package_install_shows_why_and_carries_on(box):
    out, log = run_ts(box, {"INSTALL_FAILS": "1"})
    assert "Tailscale did not install" in out and "Unable to locate package tailscale" in out
    assert out.strip().endswith("done rc=0")


def test_a_download_that_is_not_a_script_is_not_run(box):
    b, log, env, tmp = box
    Path(env["INST"]).write_text("<html>Sign in to continue</html>\n" * 100)                  # a captive portal or error page
    out, logtext = run_ts(box)
    assert "installer ran" not in logtext and "WARN Could not download" in out


def test_a_tailscale_service_that_does_not_start_is_said_plainly(box):
    out, log = run_ts(box, {"NO_SOCKET": "1"}, installed=True)
    assert "WARN The Tailscale service is not answering yet. Run this installer again in a minute." in out
    assert "tailscale set" not in log and out.strip().endswith("done rc=0")


def test_a_refused_operator_setting_gives_the_command_for_later(box):
    out, log = run_ts(box, {"SET_FAILS": "1"}, installed=True)
    assert "WARN Could not give VMOS control of Tailscale. Later:  sudo tailscale set --operator=vmos" in out


# ---- install.sh itself -----------------------------------------------------------------------------------------------------------------------
def test_the_installer_script_has_no_syntax_errors_and_calls_the_tailscale_step_only_for_lan():
    for f in (INSTALL, TS):
        assert subprocess.run(["bash", "-n", str(f)], capture_output=True, text=True).returncode == 0, f
    text = INSTALL.read_text()
    assert '. "$SRC/deploy/tailscale.sh"' in text
    lan = text[text.index('if [ "$MODE" = lan ]; then\n  install -d'):text.index("else\n  setenv VMOS_HOST 127.0.0.1")]
    assert "setup_tailscale" in lan and "VMOS_HOST 0.0.0.0" in lan and "VMOS_TLS_CERT /etc/vmos/tls/cert.pem" in lan and "openssl req" in lan
    local = text[text.index("else\n  setenv VMOS_HOST 127.0.0.1"):text.index("CODE=\"\"")]
    assert "setup_tailscale" not in local                                                    # a computer that only opens VMOS locally gets no VPN software it did not ask for
    assert "--no-tailscale) TAILSCALE=0" in text and 'if [ "$TAILSCALE" = 1 ]; then setup_tailscale' in text


def test_the_installer_help_and_unknown_options():
    r = subprocess.run(["bash", str(INSTALL), "--help"], capture_output=True, text=True)
    assert r.returncode == 0 and "--lan" in r.stdout and "--no-tailscale" in r.stdout and "Tailscale" in r.stdout
    r = subprocess.run(["bash", str(INSTALL), "--nonsense"], capture_output=True, text=True)
    assert r.returncode != 0


@pytest.mark.parametrize("env_text,expect", [
    ("VMOS_HOST=0.0.0.0\nVMOS_TLS_CERT=/etc/vmos/tls/cert.pem\nVMOS_TLS_KEY=/etc/vmos/tls/key.pem\n", "lan"),
    ("VMOS_HOST=127.0.0.1\n#VMOS_TLS_CERT=/etc/vmos/tls/cert.pem\n", ""),
    ("VMOS_HOST=0.0.0.0\n", ""),                                                            # listening but no HTTPS: not a setup to keep
])
def test_running_the_installer_again_keeps_the_setup_it_finds(tmp_path, env_text, expect):
    """The line of install.sh that decides this is run on its own, with a pretend env file."""
    envf = tmp_path / "vmos.env"
    envf.write_text(env_text)
    line = next(ln for ln in INSTALL.read_text().splitlines() if ln.startswith('KEEP=""'))
    r = subprocess.run(["bash", "-c", f'ENVF={envf}; {line}; echo "[$KEEP]"'], capture_output=True, text=True)
    assert r.stdout.strip() == f"[{expect}]"
