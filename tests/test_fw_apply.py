"""The root helper end to end, in a virtual network: it must create the zone bridges, hand each machine its reserved address over real DHCP,
load the ruleset, keep short-lived port windows across a re-apply, and refuse (and say why) when the policy is wrong."""
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from tests import netlab
from tests.test_fw_traffic import make_state, PUB, M2
from vmos.fw import compile as C, model as M

WHY = netlab.available() or ("needs dnsmasq" if not shutil.which("dnsmasq") else "") or ("needs udhcpc" if not shutil.which("udhcpc") else "")
pytestmark = pytest.mark.skipif(bool(WHY), reason=WHY or "")
ROOT = Path(__file__).resolve().parent.parent


def run_helper(lab, tmp):
    code = ("import sys, json; sys.path.insert(0, %r); from vmos.fw.apply import Applier; "
            "print(json.dumps(Applier(%r, %r, systemd=False).apply()))") % (str(ROOT), str(tmp / "in"), str(tmp / "run"))
    r = lab.sh(sys.executable, "-I", "-c", code, ns="fw", check=False)
    assert r.stdout.strip(), r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def write_desired(tmp, st, version=1):
    (tmp / "in").mkdir(exist_ok=True)
    (tmp / "in" / "desired.json").write_text(json.dumps({"version": version, "state": st}))


def stop_dns(tmp):
    pf = tmp / "run" / "dnsmasq.pid"
    if pf.exists():
        pid = int(pf.read_text().strip() or 0)
        if pid and Path(f"/proc/{pid}/comm").exists() and Path(f"/proc/{pid}/comm").read_text().strip() == "dnsmasq":
            os.kill(pid, signal.SIGTERM)


def dhcp(lab, ns):
    r = lab.sh("udhcpc", "-i", "eth0", "-n", "-q", "-f", "-s", "/bin/true", "-T", "1", "-t", "3", ns=ns, check=False)
    m = re.search(r"lease of ([\d.]+) obtained", r.stdout + r.stderr)
    return m.group(1) if m else None


@pytest.fixture
def tmp_path():
    """The address service drops its privileges, so its files must sit somewhere it can reach (like /run/vmos-fw does): not under pytest's private 0700 folders."""
    d = Path(tempfile.mkdtemp(prefix="vmosfw-"))
    os.chmod(d, 0o755)
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def lab(tmp_path):
    lb = netlab.Lab()
    lb.base()
    try:
        yield lb
    finally:
        stop_dns(tmp_path)
        lb.close()


def test_helper_builds_the_network_and_machines_get_their_reserved_addresses(lab, tmp_path):
    st = make_state()
    write_desired(tmp_path, st)
    res = run_helper(lab, tmp_path)
    assert res["ok"], res
    out = lab.sh("ip", "-br", "addr", ns="fw").stdout
    assert "vmz-machines" in out and "10.77.0.1/24" in out and "vmz-dmz" in out and "10.78.0.1/24" in out
    assert "vmosfw" in lab.sh("nft", "list", "tables", ns="fw").stdout
    for m in st["machines"]:
        z = m["zone"]
        lab.machine(m, f"vmz-{z}")
        assert dhcp(lab, m["name"]) == m["ip"], m["name"]                  # each one gets exactly the address reserved for it
    stranger = {"vid": "f0f0f0f0f0", "name": "stranger", "zone": "machines", "ip": "10.77.0.99", "mac": "52:54:00:12:34:56"}
    lab.machine(stranger, "vmz-machines")
    assert dhcp(lab, "stranger") is None                                    # a device VMOS did not create gets nothing


def test_reapply_keeps_open_windows_and_picks_up_new_machines(lab, tmp_path):
    st = make_state()
    write_desired(tmp_path, st)
    assert run_helper(lab, tmp_path)["ok"]
    lab.sh("nft", "add", "element", "inet", "vmosfw", "windows", f"{{ {netlab.LAN_IP} . tcp . 445 timeout 40s }}", ns="fw")
    new = {"vid": "d4d4d4d4d4", "name": "m9", "zone": "machines", "ip": "10.77.0.19", "role": "", "mac": C.mac_for("d4d4d4d4d4")}
    st2 = dict(st, machines=st["machines"] + [new])
    write_desired(tmp_path, st2, version=2)
    res = run_helper(lab, tmp_path)
    assert res["ok"] and res["version"] == 2, res
    assert "192.168.50.5" in lab.sh("nft", "list", "set", "inet", "vmosfw", "windows", ns="fw").stdout
    lab.machine(new, "vmz-machines")
    assert dhcp(lab, "m9") == "10.77.0.19"


def test_wrong_policy_is_refused_with_a_reason_and_changes_nothing(lab, tmp_path):
    st = make_state()
    write_desired(tmp_path, st)
    assert run_helper(lab, tmp_path)["ok"]
    before = lab.sh("nft", "list", "table", "inet", "vmosfw", ns="fw").stdout
    bad = json.loads(json.dumps(st))
    bad["policy"]["zones"].append({"id": "overlap", "name": "Clash", "kind": "bridge", "subnet": "10.77.0.128/25", "intra": "allow", "host": {}})
    write_desired(tmp_path, bad, version=3)
    res = run_helper(lab, tmp_path)
    assert not res["ok"] and "overlaps" in res["error"]
    assert lab.sh("nft", "list", "table", "inet", "vmosfw", ns="fw").stdout == before
    assert "vmz-overlap" not in lab.sh("ip", "-br", "link", ns="fw").stdout


def test_helper_does_not_trust_text_from_the_service(lab, tmp_path):
    st = make_state()
    st["machines"][0]["name"] = "x\nport=53\ndhcp-script=/tmp/evil\n"          # an attempt to smuggle a dnsmasq option through a machine's name
    st["machines"][0]["role"] = 'staff"; drop; "'
    write_desired(tmp_path, st)
    res = run_helper(lab, tmp_path)
    assert not res["ok"]                                                      # the role is not a valid name, so nothing is built from it
    st["machines"][0]["role"] = "staff"
    write_desired(tmp_path, st, version=2)
    assert run_helper(lab, tmp_path)["ok"]
    allowed = ("# ", "no-resolv", "no-hosts", "bind-interfaces", "except-interface=", "dhcp-authoritative", "pid-file=", "dhcp-hostsfile=", "dhcp-leasefile=", "cache-size=",
               "domain-needed", "bogus-priv", "server=", "host-record=", "listen-address=", "dhcp-range=", "dhcp-option=")
    for ln in (tmp_path / "run" / "dnsmasq.conf").read_text().splitlines():
        assert ln.startswith(allowed), ln
    for ln in (tmp_path / "run" / "hosts").read_text().splitlines():
        assert re.fullmatch(r"52:54:00:[0-9a-f:]{8},set:f\d,[\d.]+,[a-z0-9-]+", ln), ln


def test_no_policy_yet_means_the_old_single_network(lab, tmp_path):
    (tmp_path / "in").mkdir()
    res = run_helper(lab, tmp_path)
    assert res["ok"], res
    out = lab.sh("ip", "-br", "addr", ns="fw").stdout
    assert "vmz-machines" in out and "10.77.0.1/24" in out
