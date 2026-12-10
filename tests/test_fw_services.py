"""Round 2 with real packets: local names and domain name servers answered by the address service, a chosen address handed out over DHCP, and speed limits that
really slow a machine down in each direction (needs root, ip, nft, tc, dnsmasq; skipped otherwise)."""
import json
import shutil
import subprocess
import sys
import textwrap
import time

import pytest

from tests import netlab
from tests.test_fw_apply import run_helper, write_desired, stop_dns, dhcp, tmp_path, lab          # noqa: F401  (fixtures)
from tests.test_fw_traffic import make_state
from vmos.fw import apply as A, compile as C, model as M
from vmos.fw.store import Firewall

WHY = netlab.available() or ("needs dnsmasq" if not shutil.which("dnsmasq") else "") or ("needs udhcpc" if not shutil.which("udhcpc") else "") or ("needs tc" if not shutil.which("tc") else "")
pytestmark = pytest.mark.skipif(bool(WHY), reason=WHY or "")

ASK = textwrap.dedent('''
    import random, socket, struct, sys
    server, name = sys.argv[1], sys.argv[2]
    q = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\\0" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    try:
        s.sendto(q, (server, 53)); d = s.recv(1500)
    except socket.timeout:
        print("timeout"); raise SystemExit
    rcode, an = d[3] & 15, struct.unpack(">H", d[6:8])[0]
    i = 12
    while d[i]: i += d[i] + 1
    i += 5; ips = []
    for _ in range(an):
        if d[i] & 0xC0 == 0xC0: i += 2
        else:
            while d[i]: i += d[i] + 1
            i += 1
        t, _, _, ln = struct.unpack(">HHIH", d[i:i + 10]); i += 10
        if t == 1: ips.append(".".join(map(str, d[i:i + 4])))
        i += ln
    print(("ok " if rcode == 0 else "rcode%d " % rcode) + ",".join(ips))
''')


def ask(lab, ns, server, name):
    return lab.sh(sys.executable, "-I", "-c", ASK, server, name, ns=ns).stdout.strip()


def names_state(edit=None):
    st = make_state()
    st["policy"]["names_local"] = [{"id": "n1", "name": "files", "ip": "192.168.50.20", "note": ""}, {"id": "n2", "name": "wiki.example.com", "ip": "10.5.5.5", "note": ""}]
    st["policy"]["names_forward"] = [{"id": "f1", "domain": "corp.example", "server": netlab.INTRANET_IP, "note": ""}]
    if edit:
        edit(st)
    st["policy"] = M.clean(st["policy"])
    return st


def corp_dns(lab, tmp):
    """A name server of the company's own, in the 'Internet/LAN' namespace."""
    conf = tmp / "corp.conf"
    conf.write_text(f"no-resolv\nno-hosts\nport=53\nbind-interfaces\nlisten-address={netlab.INTRANET_IP}\nhost-record=app.corp.example,10.9.9.9\nlocal=/corp.example/\npid-file={tmp}/corp.pid\n")
    p = subprocess.Popen(["ip", "netns", "exec", lab.ns["net"], "dnsmasq", f"--conf-file={conf}", "--keep-in-foreground"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    lab.procs.append(p)
    time.sleep(0.5)
    assert p.poll() is None


def test_local_names_and_domain_servers_are_answered_over_real_dns(lab, tmp_path):
    st = names_state()
    write_desired(tmp_path, st)
    res = run_helper(lab, tmp_path)
    assert res["ok"], res
    corp_dns(lab, tmp_path)
    m1 = st["machines"][0]
    lab.machine(m1, "vmz-machines", "10.77.0.1", 24)
    assert ask(lab, "m1", "10.77.0.1", "files") == "ok 192.168.50.20"                           # a name for equipment on the network
    assert ask(lab, "m1", "10.77.0.1", "wiki.example.com") == "ok 10.5.5.5"
    assert ask(lab, "m1", "10.77.0.1", "app.corp.example") == "ok 10.9.9.9"                     # the company's own domain goes to the company's name server
    assert ask(lab, "m1", "10.77.0.1", "nothing.corp.example").startswith("rcode3")             # ... which says so when the name does not exist
    assert not ask(lab, "m1", "10.77.0.1", "m2").startswith("ok")                                # machine names are not published: zones should not learn each other's machines
    # take the names away again: re-applying must stop answering them
    st2 = names_state(lambda s: s["policy"].update(names_local=[], names_forward=[]))
    write_desired(tmp_path, st2, version=2)
    assert run_helper(lab, tmp_path)["ok"]
    assert not ask(lab, "m1", "10.77.0.1", "files").startswith("ok 192.168.50.20")
    assert not ask(lab, "m1", "10.77.0.1", "app.corp.example").startswith("ok 10.9.9.9")


def test_a_chosen_address_is_what_the_machine_is_given(lab, tmp_path):
    st = make_state()
    st["machines"][1]["ip"] = "10.77.0.77"                                                       # what Firewall.set_machine_ip stores
    write_desired(tmp_path, st)
    assert run_helper(lab, tmp_path)["ok"]
    m2 = st["machines"][1]
    lab.machine(m2, "vmz-machines")
    assert dhcp(lab, m2["name"]) == "10.77.0.77"


# ---- speed limits, measured ------------------------------------------------------------------------------------------------------

RECV = textwrap.dedent('''
    import socket, sys, time
    ip, port, secs = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((ip, port)); s.listen(1); s.settimeout(10)
    print("ready", flush=True)
    c, _ = s.accept(); c.settimeout(2)
    n, t0, warm = 0, None, 2.0                     # the first seconds are not counted: a limiter lets a short burst through before it settles
    t1 = None
    while True:
        try:
            d = c.recv(1 << 16)
        except socket.timeout:
            break
        if not d: break
        now = time.time()
        if t0 is None: t0 = now
        if t1 is None and now - t0 >= warm: t1 = now
        elif t1 is not None: n += len(d)
        if now - t0 >= warm + secs: break
    dt = max(time.time() - (t1 or time.time()), 0.001)
    print(int(n / dt))
''')
SEND = textwrap.dedent('''
    import socket, sys, time
    ip, port, secs = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
    s = socket.socket(); s.settimeout(5); s.connect((ip, port))
    buf = b"x" * 65536; end = time.time() + secs + 0.5
    try:
        while time.time() < end: s.sendall(buf)
    except OSError: pass
''')


def speed(lab, sender_ns, receiver_ns, ip, secs=3.0, port=9000):
    """Bytes per second that get from one namespace to another over one TCP connection."""
    recv = subprocess.Popen(["ip", "netns", "exec", lab.ns[receiver_ns], sys.executable, "-I", "-c", RECV, ip, str(port), str(secs)], stdout=subprocess.PIPE, text=True)
    try:
        assert recv.stdout.readline().strip() == "ready"
        lab.sh(sys.executable, "-I", "-c", SEND, ip, str(port), str(secs), ns=sender_ns, check=False)
        return int(recv.stdout.readline().strip() or 0)
    finally:
        recv.kill()
        recv.wait()


def real_run(lab):
    """Firewall.run, but inside the lab's server namespace."""
    def run(args, inp=None, timeout=15):
        return subprocess.run(["ip", "netns", "exec", lab.ns["fw"], *args], input=inp, text=True, capture_output=True, timeout=timeout)
    return run


def limited_state(down, up):
    st = make_state()
    vid = st["machines"][1]["vid"]
    st["policy"]["bw_classes"] = [{"id": "c1", "name": "Slow", "down": down, "up": up}]
    st["policy"]["bw_assign"] = [{"id": "a1", "class": "c1", "who": f"machine:{vid}"}]
    st["policy"] = M.clean(st["policy"])
    return st


def test_download_speed_is_held_to_the_limit(lab, tmp_path):
    st = limited_state(down=8000, up=0)                                                          # 8 Mbit/s = 1,000,000 bytes per second
    write_desired(tmp_path, st)
    assert run_helper(lab, tmp_path)["ok"]
    built = C.build(st)
    m2 = st["machines"][1]
    lab.machine(m2, "vmz-machines", "10.77.0.1", 24)
    free = speed(lab, "fw", m2["name"], m2["ip"])                                                # before the limit is put on: as fast as the link goes
    fw = Firewall.__new__(Firewall)
    fw.run, fw.c = real_run(lab), type("C", (), {"cfg": type("Cfg", (), {"net_mode": "tap"})()})()
    fw._taps = lambda: [C.tap_name(m2["vid"])]
    assert fw._shape(built) == ""
    limited = speed(lab, "fw", m2["name"], m2["ip"], port=9001)
    assert 600_000 <= limited <= 1_200_000, (limited, free)                                       # about 1 MB/s once it has settled
    assert free > limited * 3, (free, limited)
    built2 = C.build(limited_state(down=0, up=0 + 1))                                              # no download limit: the pacing comes off again
    assert fw._shape(built2) == ""
    assert speed(lab, "fw", m2["name"], m2["ip"], port=9002) > limited * 3
    tc = lab.sh("tc", "qdisc", "show", "dev", C.tap_name(m2["vid"]), ns="fw").stdout
    assert "tbf" not in tc


def test_upload_speed_is_held_to_the_limit_for_that_machine_only(lab, tmp_path):
    st = limited_state(down=0, up=8000)
    write_desired(tmp_path, st)
    assert run_helper(lab, tmp_path)["ok"]
    m1, m2 = st["machines"][0], st["machines"][1]
    for m in (m1, m2):
        lab.machine(m, "vmz-machines", "10.77.0.1", 24)
    slow = speed(lab, m2["name"], "fw", "10.77.0.1", port=443)                                   # port 443 of the server is open to machines in this lab
    fast = speed(lab, m1["name"], "fw", "10.77.0.1", port=443)
    assert 450_000 <= slow <= 1_200_000, (slow, fast)
    assert fast > slow * 3, (fast, slow)
    # the limit is a rule of the bridge table that only matches that machine's port, and it counts what it dropped
    assert lab.counters().get(f"limit-up-{m2['vid']}", 0) > 0
    assert f"limit-up-{m1['vid']}" not in lab.counters()
