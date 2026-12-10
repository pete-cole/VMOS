"""Web filtering with real packets: a machine under a profile is answered by that profile's name server (blocked names get 0.0.0.0, safe search is forced, allowed
names pass), whatever name server it asks; other machines are untouched; and the profile follows its schedule, its lists and its removal (needs root, ip, nft, dnsmasq)."""
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests import netlab
from tests.test_fw_apply import write_desired, tmp_path, ROOT              # noqa: F401  (fixture)
from tests.test_fw_services import ask
from tests.test_fw_traffic import make_state
from vmos.fw import compile as C, model as M

WHY = netlab.available() or ("needs dnsmasq" if not shutil.which("dnsmasq") else "") or ("needs udhcpc" if not shutil.which("udhcpc") else "")
pytestmark = pytest.mark.skipif(bool(WHY), reason=WHY or "")

UPSTREAM = netlab.UP_NET_IP
ANSWERS = {"bad.example.com": "203.0.113.9", "ok.example.org": "203.0.113.10", "good.bad.example.com": "203.0.113.11", "blocked.example.net": "203.0.113.12",
           "www.blocked.example.net": "203.0.113.13", "allowed.blocked.example.net": "203.0.113.14", "new.example.com": "203.0.113.15", "www.google.com": "142.250.0.1"}
SAFE = {"forcesafesearch.google.com": ["216.239.38.120"]}


@pytest.fixture
def lab(tmp_path):
    lb = netlab.Lab()
    lb.base()
    try:
        yield lb
    finally:
        for pf in tmp_path.glob("run/*.pid"):
            try:
                n = int(pf.read_text().strip() or 0)
                if n and Path(f"/proc/{n}/comm").exists() and Path(f"/proc/{n}/comm").read_text().strip() == "dnsmasq":
                    os.kill(n, signal.SIGTERM)
            except (OSError, ValueError):
                pass
        lb.close()


def helper(lab, tmp):
    code = ("import sys, json; sys.path.insert(0, %r); from vmos.fw.apply import Applier; "
            "print(json.dumps(Applier(%r, %r, systemd=False, filterdir=%r).apply()))") % (str(ROOT), str(tmp / "in"), str(tmp / "run"), str(tmp / "lists"))
    r = lab.sh(sys.executable, "-I", "-c", code, ns="fw", check=False)
    assert r.stdout.strip(), r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def upstream(lab, tmp):
    conf = tmp / "up.conf"
    conf.write_text("no-resolv\nno-hosts\nbind-interfaces\nlisten-address=%s\npid-file=%s/up.pid\n" % (UPSTREAM, tmp) + "".join(f"host-record={n},{ip}\n" for n, ip in ANSWERS.items()))
    p = subprocess.Popen(["ip", "netns", "exec", lab.ns["net"], "dnsmasq", f"--conf-file={conf}", "--keep-in-foreground"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    lab.procs.append(p)
    time.sleep(0.5)
    assert p.poll() is None


def lists(tmp, malware=("bad.example.com", "good.bad.example.com", "allowed.blocked.example.net")):
    d = tmp / "lists"
    d.mkdir(exist_ok=True)
    (d / "malware.lst").write_text("".join(x + "\n" for x in malware))


def state(now="2026-12-10T10:00:00", **prof):
    st = make_state(now=now)
    st["policy"]["dns"] = [UPSTREAM]
    st["policy"]["schedules"] = [{"id": "office", "name": "Office", "windows": [{"days": [0, 1, 2, 3, 4], "start": "08:00", "end": "17:00"}]}]
    st["policy"]["web_profiles"] = [{"id": "p1", "name": "Staff filter", "cats": ["malware"], "who": ["role:staff"], "allow": ["good.bad.example.com", "allowed.blocked.example.net"],
                                     "block": ["blocked.example.net"], "safe": True, "force": True, **prof}]
    st["policy"] = M.clean(st["policy"])
    st["safe"] = SAFE
    return st


def up(lab, tmp, st, version=1):
    write_desired(tmp, st, version=version)
    res = helper(lab, tmp)
    assert res["ok"], res
    return res


def join(lab, m):
    lab.machine(m, "vmz-machines", "10.77.0.1", 24)


def test_a_filtered_machine_is_answered_by_its_profile_and_the_others_are_not(lab, tmp_path):
    st = state()
    m1, m2 = st["machines"][0], st["machines"][1]                      # m1 is in the role "staff": its profile applies; m2 has none
    lists(tmp_path)
    upstream(lab, tmp_path)
    up(lab, tmp_path, st)
    join(lab, m1); join(lab, m2)
    gw = "10.77.0.1"
    for server in (gw, "8.8.8.8", "10.77.0.251"):                       # the server, a name server it chose itself, or the profile's own: the same answer
        assert ask(lab, "m1", server, "bad.example.com") == "ok 0.0.0.0", server
    assert ask(lab, "m1", gw, "ok.example.org") == "ok 203.0.113.10"                              # everything else is looked up as usual
    assert ask(lab, "m1", gw, "good.bad.example.com") == "ok 203.0.113.11"                        # on the allowed list: not blocked although the list has it
    assert ask(lab, "m1", gw, "blocked.example.net") == "ok 0.0.0.0" and ask(lab, "m1", gw, "www.blocked.example.net") == "ok 0.0.0.0"       # your own list covers sub-names
    assert ask(lab, "m1", gw, "allowed.blocked.example.net") == "ok 203.0.113.14"                 # an allowed name under a blocked one
    assert ask(lab, "m1", gw, "www.google.com") == "ok 216.239.38.120"                            # safe search
    assert ask(lab, "m2", gw, "bad.example.com") == "ok 203.0.113.9" and ask(lab, "m2", gw, "blocked.example.net") == "ok 203.0.113.12"
    assert ask(lab, "m2", gw, "www.google.com") == "ok 142.250.0.1"


def test_encrypted_dns_is_blocked_for_a_forcing_profile(lab, tmp_path):
    st = state()
    m1, m2 = st["machines"][0], st["machines"][1]
    lists(tmp_path)
    up(lab, tmp_path, st)
    join(lab, m1); join(lab, m2)
    lab.serve("net", tcp=(853, 443), ips=(netlab.UP_NET_IP,))
    assert lab.probe("m2", UPSTREAM, 853) == "open"                                              # a machine without a profile may
    assert lab.probe("m1", UPSTREAM, 853) == "timeout"                                           # a machine under a forcing profile may not
    assert lab.probe("m1", UPSTREAM, 443) == "open"                                              # ordinary web traffic is not touched


def test_a_gentle_profile_only_hands_out_its_server(lab, tmp_path):
    st = state(force=False)
    m1 = st["machines"][0]
    lists(tmp_path)
    upstream(lab, tmp_path)
    up(lab, tmp_path, st)
    join(lab, m1)
    assert ask(lab, "m1", "10.77.0.251", "bad.example.com") == "ok 0.0.0.0"                        # its own server filters
    assert "filter-dns" not in lab.sh("nft", "list", "ruleset", ns="fw").stdout and "filter-dot" not in lab.sh("nft", "list", "ruleset", ns="fw").stdout
    assert ask(lab, "m1", "10.77.0.1", "bad.example.com") == "ok 203.0.113.9"                      # but it can still ask the plain server: this profile does not force


def test_dhcp_tells_each_machine_its_own_resolver(lab, tmp_path):
    st = state()
    lists(tmp_path)
    up(lab, tmp_path, st)
    script = tmp_path / "udhcpc.sh"
    script.write_text('#!/bin/sh\n[ "$1" = bound ] && echo "$dns" > "%s/dns-$interface-$(cat /proc/self/net/dev | wc -l).txt"\nexit 0\n' % tmp_path)
    script.chmod(0o755)
    got = {}
    for m in st["machines"][:2]:
        lab.machine(m, "vmz-machines")
        for f in tmp_path.glob("dns-*"):
            f.unlink()
        r = lab.sh("udhcpc", "-i", "eth0", "-n", "-q", "-f", "-s", str(script), "-T", "1", "-t", "3", ns=m["name"], check=False)
        files = list(tmp_path.glob("dns-*"))
        got[m["name"]] = files[0].read_text().strip() if files else (r.stdout + r.stderr)
    assert got == {"m1": "10.77.0.251", "m2": "10.77.0.1"}


def running(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/status").read_text().split("State:")[1].split()[0] != "Z"
    except (OSError, IndexError):
        return False


def test_the_profile_follows_its_schedule_its_lists_and_its_removal(lab, tmp_path):
    st = state(schedule="office")
    m1 = st["machines"][0]
    lists(tmp_path)
    upstream(lab, tmp_path)
    up(lab, tmp_path, st)
    join(lab, m1)
    gw = "10.77.0.1"
    assert ask(lab, "m1", gw, "bad.example.com") == "ok 0.0.0.0"                                   # Thursday 10:00: filtering
    up(lab, tmp_path, state(now="2026-12-12T10:00:00", schedule="office"), 2)                      # Saturday: the schedule is off
    assert ask(lab, "m1", gw, "bad.example.com") == "ok 203.0.113.9" and ask(lab, "m1", gw, "www.google.com") == "ok 142.250.0.1"
    up(lab, tmp_path, state(schedule="office"), 3)
    assert ask(lab, "m1", gw, "bad.example.com") == "ok 0.0.0.0"
    assert ask(lab, "m1", gw, "new.example.com") == "ok 203.0.113.15"
    lists(tmp_path, malware=("bad.example.com", "new.example.com"))                                  # a newer download of the list
    up(lab, tmp_path, state(schedule="office"), 4)
    assert ask(lab, "m1", gw, "new.example.com") == "ok 0.0.0.0"
    assert (tmp_path / "run" / "filter-1.conf").exists()
    pid = int((tmp_path / "run" / "filter-1.pid").read_text())
    assert running(pid)
    st2 = state(schedule="office")
    st2["policy"]["web_profiles"] = []                                                               # the profile is taken away
    up(lab, tmp_path, st2, 5)
    assert ask(lab, "m1", gw, "new.example.com") == "ok 203.0.113.15"
    assert ask(lab, "m1", "10.77.0.251", "bad.example.com") == "timeout"                            # and its name server is gone
    assert not (tmp_path / "run" / "filter-1.conf").exists() and not (tmp_path / "run" / "filter-1.pid").exists()
    for _ in range(50):                                                                              # the process itself is stopped, not just left without its address
        if not running(pid):
            break
        time.sleep(0.1)
    assert not running(pid)
    assert "10.77.0.251" not in lab.sh("ip", "-br", "addr", "show", "vmz-machines", ns="fw").stdout


def test_a_planted_list_file_cannot_be_used_to_smuggle_settings(lab, tmp_path):
    st = state()
    d = tmp_path / "lists"
    d.mkdir()
    (d / "malware.lst").write_text("bad.example.com\nport=53\naddress=/ok.example.org/6.6.6.6\n0.0.0.0 x.example.net\ndhcp-script=/tmp/evil\n")
    upstream(lab, tmp_path)
    up(lab, tmp_path, st)
    hosts = (tmp_path / "run" / "filter-1.hosts").read_text().splitlines()
    assert hosts == ["0.0.0.0 bad.example.com", "0.0.0.0 x.example.net"]
    join(lab, st["machines"][0])
    assert ask(lab, "m1", "10.77.0.1", "ok.example.org") == "ok 203.0.113.10"
