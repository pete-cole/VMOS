"""The hub installer (hub/install.sh), run against a made-up server: every place it writes is moved into a temporary folder, and the programs that would change a real machine (adding
users, systemctl, the firewall, the package manager, sshd) are small stand-ins that write down what they were asked. If a real sshd is present (or VMOS_TEST_SSHD points to one) the
SSH settings it writes are also checked by that real sshd, which is the one thing here a stand-in could not vouch for.

NOT exercised here, because the sandbox has none of them: a real systemd, a real iptables or ufw, an Oracle Cloud instance and its network rules."""
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

FAKE_INSTALL = r'''#!/usr/bin/env python3
import os, shutil, sys
a, mode, owner, group, d, pos, i = sys.argv[1:], None, "-", "-", False, [], 0
while i < len(a):
    if a[i] == "-d": d = True
    elif a[i] == "-m": mode = a[i + 1]; i += 1
    elif a[i] == "-o": owner = a[i + 1]; i += 1
    elif a[i] == "-g": group = a[i + 1]; i += 1
    else: pos.append(a[i])
    i += 1
log = open(os.environ["FAKE_LOG"], "a")
if d:
    for p in pos:
        os.makedirs(p, exist_ok=True); mode and os.chmod(p, int(mode, 8)); log.write(f"install-d {owner}:{group} {mode} {p}\n")
else:
    *srcs, dst = pos
    for s in srcs:
        t = os.path.join(dst, os.path.basename(s)) if os.path.isdir(dst) else dst
        shutil.copyfile(s, t); os.chmod(t, int(mode, 8) if mode else 0o755); log.write(f"install {owner}:{group} {mode} {t}\n")
'''

FAKE_ID = r'''#!/usr/bin/env python3
import os, sys
a = sys.argv[1:]
if a == ["-u"]: print(0); sys.exit(0)
sys.exit(0 if a and os.path.exists(os.path.join(os.environ["FAKE_ROOT"], "users", a[-1])) else 1)
'''

FAKE_USERADD = r'''#!/usr/bin/env python3
import os, sys
open(os.environ["FAKE_LOG"], "a").write("useradd " + " ".join(sys.argv[1:]) + "\n")
open(os.path.join(os.environ["FAKE_ROOT"], "users", sys.argv[-1]), "w").write(" ".join(sys.argv[1:]))
'''

FAKE_GROUPADD = r'''#!/usr/bin/env python3
import os, sys
open(os.environ["FAKE_LOG"], "a").write("groupadd " + " ".join(sys.argv[1:]) + "\n")
open(os.path.join(os.environ["FAKE_ROOT"], "groups", sys.argv[-1]), "w").write("")
'''

FAKE_GETENT = r'''#!/usr/bin/env python3
import os, sys
sys.exit(0 if sys.argv[1] == "group" and os.path.exists(os.path.join(os.environ["FAKE_ROOT"], "groups", sys.argv[2])) else 2)
'''

FAKE_DEL = r'''#!/usr/bin/env python3
import os, sys
open(os.environ["FAKE_LOG"], "a").write(os.path.basename(sys.argv[0]) + " " + " ".join(sys.argv[1:]) + "\n")
kind = "users" if os.path.basename(sys.argv[0]) == "userdel" else "groups"
try: os.unlink(os.path.join(os.environ["FAKE_ROOT"], kind, sys.argv[-1]))
except OSError: pass
'''

# an iptables that remembers its rules: Oracle's Ubuntu images start with a REJECT rule at the end of INPUT
FAKE_IPT = r'''#!/usr/bin/env python3
import os, sys
f = os.path.join(os.environ["FAKE_ROOT"], "ipt.rules")
rules = open(f).read().splitlines() if os.path.exists(f) else [
    "-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT", "-A INPUT -p icmp -j ACCEPT", "-A INPUT -i lo -j ACCEPT",
    "-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT", "-A INPUT -j REJECT --reject-with icmp-host-prohibited"]
a = sys.argv[1:]
open(os.environ["FAKE_LOG"], "a").write("iptables " + " ".join(a) + "\n")
def save(): open(f, "w").write("\n".join(rules) + "\n")
if a[:2] == ["-S", "INPUT"]:
    print("-P INPUT ACCEPT"); [print(r) for r in rules]; sys.exit(0)
op, chain, rest = a[0], a[1], a[2:]
if op == "-C": sys.exit(0 if "-A INPUT " + " ".join(rest) in rules else 1)
if op == "-D":
    r = "-A INPUT " + " ".join(rest)
    if r not in rules: sys.exit(1)
    rules.remove(r); save(); sys.exit(0)
if op == "-I": rules.insert(int(rest[0]) - 1, "-A INPUT " + " ".join(rest[1:])); save(); sys.exit(0)
if op == "-A": rules.append("-A INPUT " + " ".join(rest)); save(); sys.exit(0)
sys.exit(2)
'''

FAKE_UFW = r'''#!/bin/bash
echo "ufw $*" >> "$FAKE_LOG"
[ "$1" = status ] && echo "Status: active"
exit 0
'''

FAKE_SSHD = r'''#!/bin/bash
# the real one when asked to be; otherwise: "-t" fails only when FAKE_SSHD_FAIL is set and the hub's new settings (its Match block) are in place
echo "sshd $*" >> "$FAKE_LOG"
if [ -n "${VMOS_TEST_SSHD:-}" ]; then LD_LIBRARY_PATH="${VMOS_TEST_SSHD_LIB:-}" exec "$VMOS_TEST_SSHD" "$@"; fi
if [ -n "${FAKE_SSHD_FAIL:-}" ] && grep -qs "Match User" "$HUB_SSHD_DIR/50-vmos-hub.conf"; then echo "line 3: Bad configuration" >&2; exit 255; fi
exit 0
'''

FAKE_KEYGEN = r'''#!/bin/bash
echo "ssh-keygen $*" >> "$FAKE_LOG"
[ "$1" = -A ] && exit 0
exec /usr/bin/ssh-keygen "$@"
'''

FAKE_DPKG = r'''#!/bin/bash
[ -n "${FAKE_HAS_UNATTENDED:-}" ] && exit 0
exit 1
'''


def fake(b: Path, name, body):
    p = b / name
    p.write_text(body if body.startswith("#!") else "#!/bin/bash\n" + body)
    p.chmod(0o755)


KEY_RE = re.compile(r"^ssh-ed25519 [A-Za-z0-9+/]{68}( [A-Za-z0-9._@-]+)?$")


class Server:
    def __init__(self, t: Path, ufw=False):
        t.mkdir(parents=True, exist_ok=True)
        self.t = t
        self.log = t / "calls.log"
        self.log.write_text("")
        b = t / "bin"
        b.mkdir()
        (t / "users").mkdir(), (t / "groups").mkdir()
        self.src = t / "checkout"
        (self.src / "hub").mkdir(parents=True), (self.src / "vmos").mkdir()
        for n in ("install.sh", "vmos_relay.py", "vmos_hub_ctl.py", "vmos-hub-relay.service"):
            shutil.copyfile(ROOT / "hub" / n, self.src / "hub" / n)
        shutil.copyfile(ROOT / "vmos" / "hubproto.py", self.src / "vmos" / "hubproto.py")
        self.sd = t / "sshd"
        (self.sd / "d").mkdir(parents=True)
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "host", "-f", str(self.sd / "hostkey")], check=True)
        self.main = self.sd / "sshd_config"
        self.main.write_text(f"Include {self.sd}/d/*.conf\nHostKey {self.sd}/hostkey\nX11Forwarding yes\nPasswordAuthentication yes\n")
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "vmos-hub", "-f", str(t / "vmoskey")], check=True)
        self.key = (t / "vmoskey.pub").read_text().strip()
        for n, body in (("install", FAKE_INSTALL), ("id", FAKE_ID), ("useradd", FAKE_USERADD), ("groupadd", FAKE_GROUPADD), ("getent", FAKE_GETENT), ("userdel", FAKE_DEL), ("groupdel", FAKE_DEL),
                        ("usermod", 'echo "usermod $*" >> "$FAKE_LOG"'), ("systemctl", 'echo "systemctl $*" >> "$FAKE_LOG"'), ("iptables", FAKE_IPT), ("sshd", FAKE_SSHD),
                        ("netfilter-persistent", 'echo "netfilter-persistent $*" >> "$FAKE_LOG"'), ("ssh-keygen", FAKE_KEYGEN), ("dpkg", FAKE_DPKG), ("apt-get", 'echo "apt-get $*" >> "$FAKE_LOG"')):
            fake(b, n, body)
        if ufw:
            fake(b, "ufw", FAKE_UFW)
        (t / "sysd").mkdir(), (t / "units").mkdir()
        self.env = {"PATH": f"{b}:/usr/bin:/bin", "HOME": str(t), "FAKE_LOG": str(self.log), "FAKE_ROOT": str(t), "HUB_LIB": str(t / "lib"), "HUB_ETC": str(t / "etc"), "HUB_STATE": str(t / "state"),
                    "HUB_UNITDIR": str(t / "units"), "HUB_SYSD": str(t / "sysd"), "HUB_SSHD_DIR": str(self.sd / "d"), "HUB_SSHD_MAIN": str(self.main), "HUB_HOSTKEY": str(self.sd / "hostkey"),
                    "HUB_PYTHON": sys.executable}

    def run(self, *args, key=True, env=None):
        a = (["--vmos-key", self.key] if key is True else (["--vmos-key", key] if key else [])) + list(args)
        p = subprocess.run(["/bin/bash", str(self.src / "hub" / "install.sh"), *a], capture_output=True, text=True, env={**self.env, **(env or {})}, timeout=60)
        return p.returncode, p.stdout, p.stderr

    def calls(self):
        return self.log.read_text().splitlines()

    @property
    def rules(self):
        f = self.t / "ipt.rules"
        return f.read_text().splitlines() if f.exists() else []


@pytest.fixture
def srv(tmp_path):
    return Server(tmp_path)


def test_the_script_is_valid_bash():
    assert subprocess.run(["bash", "-n", str(ROOT / "hub" / "install.sh")]).returncode == 0


def test_fresh_install(srv):
    rc, out, err = srv.run()
    assert rc == 0, out + err
    c = srv.calls()
    # users: neither can log in with a password; only the control user has a shell (sshd needs one to run the forced command), and the relay's has none
    assert "groupadd --system vmoshub-relay" in c
    assert any(x.startswith("useradd --system --gid vmoshub-relay") and "--shell /usr/sbin/nologin" in x and x.endswith(" vmoshub-relay") for x in c)
    assert any(x.startswith("useradd --system --gid vmoshub-relay") and "--shell /bin/sh" in x and x.endswith(" vmoshub") for x in c)
    assert "usermod -p * vmoshub" in c
    # folders and owners: the program files belong to root; only the control user writes the state, only the relay's group reads it
    assert f"install-d vmoshub:vmoshub-relay 2750 {srv.t / 'state'}" in c
    for f in ("vmos_relay.py", "vmos_hub_ctl.py", "hubproto.py"):
        assert any(x.startswith("install root:root") and x.endswith(str(srv.t / "lib" / f)) for x in c), f
    assert (srv.t / "lib" / "hubproto.py").read_text() == (ROOT / "vmos" / "hubproto.py").read_text()        # one source of truth for the checks
    assert stat.S_IMODE((srv.t / "lib" / "vmos_hub_ctl.py").stat().st_mode) == 0o755 and stat.S_IMODE((srv.t / "lib" / "vmos_relay.py").stat().st_mode) == 0o644
    assert (srv.t / "etc" / "hub.conf").read_text().splitlines()[1:] == ["PORT_MIN=51800", "PORT_MAX=51899", "LANE_PPS=4000"]
    # the key: one line, restricted, can run the control command and nothing else
    ak = (srv.t / "etc" / "authorized_keys").read_text()
    assert ak == f'restrict,command="{sys.executable} -I -B {srv.t / "lib"}/vmos_hub_ctl.py" {srv.key}\n'
    # ssh and the relay
    assert "systemctl reload ssh" in c
    assert {"systemctl daemon-reload", "systemctl enable vmos-hub-relay", "systemctl restart vmos-hub-relay"} <= set(c)
    unit = (srv.t / "units" / "vmos-hub-relay.service").read_text()
    assert "@PYTHON@" not in unit and "@LIB@" not in unit and f"ExecStart={sys.executable} -I -B {srv.t / 'lib'}/vmos_relay.py" in unit
    # the firewall rule went in BEFORE the reject rule, and was saved
    i = next(n for n, r in enumerate(srv.rules) if "--dport 51800:51899" in r)
    j = next(n for n, r in enumerate(srv.rules) if "REJECT" in r)
    assert i < j and srv.rules[i].endswith("-j ACCEPT") and "-p udp" in srv.rules[i]
    assert "netfilter-persistent save" in c
    assert any(x.startswith("apt-get install -y unattended-upgrades") for x in c)
    # what it tells the administrator
    fp = subprocess.run(["/usr/bin/ssh-keygen", "-lf", str(srv.sd / "hostkey.pub"), "-E", "sha256"], capture_output=True, text=True).stdout.split()[1]
    assert fp in out and "51800-51899" in out and "50 phones" in out and "Oracle Cloud" in out and "Security List" in out
    # nothing in the program's own tree was left writable by others
    assert not [p for p in (srv.t / "lib").iterdir() if p.stat().st_mode & 0o022]


def test_running_it_again_changes_nothing_and_keeps_the_key(srv):
    assert srv.run()[0] == 0
    first = {p: p.read_text() for p in (srv.t / "etc" / "authorized_keys", srv.t / "etc" / "hub.conf", srv.sd / "d" / "50-vmos-hub.conf", srv.t / "units" / "vmos-hub-relay.service")}
    n_users = len([x for x in srv.calls() if x.startswith("useradd")])
    rc, out, err = srv.run(key=False)                                                # no key this time: the installed one stays
    assert rc == 0, out + err
    assert {p: p.read_text() for p in first} == first
    assert len([x for x in srv.calls() if x.startswith("useradd")]) == n_users == 2
    assert len([r for r in srv.rules if "VMOS hub" in r]) == 1                       # the rule is not added twice


def test_a_lane_rate_set_by_hand_survives_a_rerun(srv):
    srv.run()
    conf = srv.t / "etc" / "hub.conf"
    conf.write_text(conf.read_text().replace("LANE_PPS=4000", "LANE_PPS=900"))
    srv.run()
    assert "LANE_PPS=900" in conf.read_text()


def test_a_new_port_range_replaces_the_old_one_in_the_firewall(srv):
    srv.run()
    rc, out, err = srv.run("--ports", "52000-52009")
    assert rc == 0, out + err
    assert "PORT_MIN=52000" in (srv.t / "etc" / "hub.conf").read_text()
    assert any("--dport 52000:52009" in r for r in srv.rules) and not any("--dport 51800:51899" in r for r in srv.rules)
    assert "5 phones" in out


@pytest.mark.parametrize("key", [
    "", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7 x", "ssh-ed25519 short", "ssh-ed25519 " + "A" * 67, "ssh-ed25519 " + "A" * 69,
    'command="rm -rf /" ssh-ed25519 ' + "A" * 68, "ssh-ed25519 " + "A" * 68 + " comment\nssh-ed25519 " + "B" * 68, "ssh-ed25519 " + "A" * 68 + ' "; touch /tmp/x',
    "ssh-ed25519 " + "A" * 68 + " a b", "ssh-ed25519 " + "A" * 68 + " c$(id)", "ssh-ed25519 " + "A" * 67 + "!",
])
def test_a_bad_key_stops_everything_before_anything_is_written(srv, key):
    rc, out, err = srv.run(key=key or "x")
    assert rc != 0
    assert not (srv.t / "lib").exists() and not (srv.t / "etc").exists() and not (srv.sd / "d" / "50-vmos-hub.conf").exists()
    assert not any(x.startswith(("useradd", "groupadd", "systemctl", "iptables")) for x in srv.calls())


def test_the_key_is_required_the_first_time(srv):
    rc, out, err = srv.run(key=False)
    assert rc != 0 and "Give the VMOS key" in err and not (srv.t / "lib").exists()


@pytest.mark.parametrize("ports", ["", "abc", "51801-51899", "51899-51800", "51800-51800", "80-90", "1000-2000", "51800-70000", "51800-51899; id", "51800", "-51800-51899", "051800-051899x"])
def test_bad_ports_are_refused(srv, ports):
    rc, out, err = srv.run("--ports", ports)
    assert rc != 0 and not (srv.t / "lib").exists() and not any(x.startswith(("useradd", "iptables")) for x in srv.calls())


def test_unknown_options_are_refused(srv):
    for a in (["--shell"], ["--vmos-key"], ["--ports"], ["extra"]):
        rc, _, _ = srv.run(*a, key=False)
        assert rc != 0


def test_ssh_is_put_back_when_sshd_rejects_the_settings(srv):
    prior = srv.sd / "d" / "50-vmos-hub.conf"
    prior.write_text("# an earlier version\n")
    rc, out, err = srv.run(env={"FAKE_SSHD_FAIL": "1"})
    assert rc != 0 and "SSH is unchanged" in err
    assert prior.read_text() == "# an earlier version\n"
    assert "systemctl reload ssh" not in srv.calls() and not any(x.startswith("iptables") for x in srv.calls())
    prior.unlink()
    rc, out, err = srv.run(env={"FAKE_SSHD_FAIL": "1"})
    assert rc != 0 and not prior.exists()


def test_it_will_not_touch_ssh_when_the_main_file_does_not_read_the_folder(srv):
    srv.main.write_text("HostKey x\n")
    rc, out, err = srv.run()
    assert rc != 0 and "Include" in err and not (srv.sd / "d" / "50-vmos-hub.conf").exists()
    assert "systemctl reload ssh" not in srv.calls()


def test_it_warns_when_ssh_only_lets_named_users_in(srv):
    srv.main.write_text(srv.main.read_text() + "AllowUsers pete\n")
    rc, out, err = srv.run()
    assert rc == 0 and "AllowUsers" in err and "vmoshub" in err


def test_ufw_is_used_when_it_is_the_active_firewall(tmp_path):
    s = Server(tmp_path, ufw=True)
    rc, out, err = s.run()
    assert rc == 0, out + err
    assert "ufw allow 51800:51899/udp comment VMOS hub" in s.calls()
    assert not any(x.startswith("iptables") for x in s.calls())


def test_the_automatic_updates_are_left_alone_when_asked_or_already_on(srv, tmp_path):
    rc, out, err = srv.run("--no-auto-updates")
    assert rc == 0 and not any(x.startswith("apt-get") for x in srv.calls())
    s2 = Server(tmp_path / "two")
    rc, out, err = s2.run(env={"FAKE_HAS_UNATTENDED": "1"})
    assert rc == 0 and not any(x.startswith("apt-get") for x in s2.calls()) and "Automatic security updates are on" in out


def test_without_systemd_it_installs_but_starts_nothing(srv):
    shutil.rmtree(srv.t / "sysd")
    rc, out, err = srv.run()
    assert rc == 0 and not any(x.startswith("systemctl") for x in srv.calls()) and "not started" in out


def test_uninstall_puts_everything_back(srv):
    srv.run()
    rc, out, err = srv.run("--uninstall", key=False)
    assert rc == 0, out + err
    for p in (srv.t / "lib", srv.t / "etc", srv.t / "state", srv.sd / "d" / "50-vmos-hub.conf", srv.t / "units" / "vmos-hub-relay.service"):
        assert not p.exists(), p
    assert not any("VMOS hub" in r for r in srv.rules) and any("REJECT" in r for r in srv.rules)
    c = srv.calls()
    assert "systemctl disable --now vmos-hub-relay" in c and "userdel vmoshub" in c and "userdel vmoshub-relay" in c and "groupdel vmoshub-relay" in c
    assert c.count("systemctl reload ssh") == 2                                      # once for the install, once to take the drop-in out
    assert "Oracle Cloud" in out
    assert srv.run("--uninstall", key=False)[0] == 0                                 # and again: nothing left to do, no error


# ---- the SSH settings, judged by a real sshd -------------------------------------------------------------------------------------------------------------
def real_sshd():
    exe = os.environ.get("VMOS_TEST_SSHD") or shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else "")
    lib = os.environ.get("VMOS_TEST_SSHD_LIB", "")
    return exe, lib


def test_a_real_sshd_accepts_the_settings_and_applies_them_to_the_hub_user_only(tmp_path):
    exe, lib = real_sshd()
    if not exe:
        pytest.skip("no sshd here (set VMOS_TEST_SSHD to try one)")
    run_env = {**os.environ, "LD_LIBRARY_PATH": lib}
    os.makedirs("/run/sshd", exist_ok=True)
    s = Server(tmp_path)
    if subprocess.run([exe, "-t", "-f", str(s.main)], capture_output=True, env=run_env).returncode != 0:
        pytest.skip("this sshd cannot even check a plain file here (it needs its sshd user and /run/sshd)")
    rc, out, err = s.run(env={"VMOS_TEST_SSHD": exe, "VMOS_TEST_SSHD_LIB": lib})
    assert rc == 0, out + err

    def eff(user):
        p = subprocess.run([exe, "-T", "-C", f"user={user},host=h,addr=203.0.113.9", "-f", str(s.main)], capture_output=True, text=True, env=run_env)
        assert p.returncode == 0, p.stderr
        return dict(ln.split(" ", 1) for ln in p.stdout.splitlines() if " " in ln)
    hub, other = eff("vmoshub"), eff("somebody")
    assert hub["permittty"] == "no" and hub["allowtcpforwarding"] == "no" and hub["x11forwarding"] == "no" and hub["passwordauthentication"] == "no"
    assert hub["authenticationmethods"] == "publickey" and hub["permituserrc"] == "no" and hub["maxsessions"] == "2" and hub["allowagentforwarding"] == "no"
    assert hub["forcecommand"] == f"{sys.executable} -I -B {s.t / 'lib'}/vmos_hub_ctl.py"
    assert hub["authorizedkeysfile"] == str(s.t / "etc" / "authorized_keys")
    # everybody else is exactly as they were: the hub's block does not leak into the rest of the file
    assert other["permittty"] == "yes" and other["x11forwarding"] == "yes" and other["passwordauthentication"] == "yes" and other["forcecommand"] == "none" and other["maxsessions"] == "10"


# ---- the relay's systemd unit -----------------------------------------------------------------------------------------------------------------------------
def test_the_relay_unit_is_locked_down():
    unit = (ROOT / "hub" / "vmos-hub-relay.service").read_text()
    lines = {ln.split("=", 1)[0]: ln.split("=", 1)[1] for ln in unit.splitlines() if "=" in ln and not ln.startswith("#")}
    for k, v in {"User": "vmoshub-relay", "NoNewPrivileges": "yes", "CapabilityBoundingSet": "", "ProtectSystem": "strict", "ProtectHome": "yes", "PrivateTmp": "yes", "PrivateDevices": "yes",
                 "MemoryDenyWriteExecute": "yes", "RestrictAddressFamilies": "AF_INET AF_UNIX", "RestrictNamespaces": "yes", "ProtectKernelModules": "yes", "LockPersonality": "yes",
                 "SystemCallArchitectures": "native", "RuntimeDirectory": "vmos-hub-relay", "Restart": "always"}.items():
        assert lines.get(k) == v, k
    assert "AF_INET6" not in unit and "AF_PACKET" not in unit and "AF_NETLINK" not in unit        # IPv4 only, no raw sockets, no network configuration
    assert "~@privileged" in unit and "ReadWritePaths" not in unit                                  # nothing writable but its own runtime folder
    assert int(lines["MemoryMax"].rstrip("M")) <= 256 and int(lines["TasksMax"]) <= 32
