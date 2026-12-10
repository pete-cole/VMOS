"""The WireGuard part, with real WireGuard: our keys are the ones `wg` makes, the file the helper loads is one `wg syncconf` accepts, and a device made the way the
screen makes it really connects to the server's interface and gets through the firewall rules to its own machine.

Skipped unless this computer has the `wg` and `wg-quick` tools and its kernel can make a WireGuard interface (any Linux 5.6 or newer, which includes Ubuntu 22.04, normally can). The
sandbox these tests were written in has neither, so they are the one part of the VPN that was not run before it was handed over: run `sudo python3 -m pytest tests/test_fw_vpn_wg.py`
on the server and report anything that fails (the pytest of VMOS's own Python: `sudo /opt/vmos/venv/bin/pip install pytest httpx`, then `sudo /opt/vmos/venv/bin/python -m pytest tests/test_fw_vpn_wg.py -v -rs`)."""
import pathlib
import shutil
import subprocess
import tempfile

import pytest

from tests import netlab
from tests.test_fw_vpn_lab import vpn_state, ALICE, VPN_GW
from vmos.fw import apply as A, compile as C, vpn as V


def available() -> str:
    why = netlab.available()
    if why:
        return why
    if not (shutil.which("wg") and shutil.which("wg-quick")):
        return "needs the wg and wg-quick tools (apt install wireguard-tools)"
    subprocess.run(["ip", "netns", "add", "vlwgprobe"], capture_output=True)
    try:
        r = subprocess.run(["ip", "netns", "exec", "vlwgprobe", "ip", "link", "add", "vlwg0", "type", "wireguard"], capture_output=True, text=True)
    finally:
        subprocess.run(["ip", "netns", "del", "vlwgprobe"], capture_output=True)
    return "" if r.returncode == 0 else "this kernel cannot make a WireGuard interface"


WHY = available()
pytestmark = pytest.mark.skipif(bool(WHY), reason=WHY or "")


def wg(*args, inp=None):
    r = subprocess.run(["wg", *args], input=inp, capture_output=True, text=True, timeout=20)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def test_our_keys_are_the_keys_wg_makes():
    priv, pub = V.new_keypair()
    assert wg("pubkey", inp=priv + "\n") == pub
    k = wg("genkey")
    assert wg("pubkey", inp=k + "\n") == V.pub_of(k)


@pytest.fixture
def lab():
    lb = netlab.Lab()
    try:
        yield lb
    finally:
        lb.close()


def test_a_device_made_like_the_screen_makes_it_connects_and_reaches_only_its_own_machine(lab):
    server_priv, server_pub = V.new_keypair()
    dev_priv, dev_pub = V.new_keypair()
    st = vpn_state(vpn={"port": 51820}, devices=[{"id": "d1", "name": "Alice phone", "person": "alice", "pub": dev_pub, "ip": ALICE, "enabled": True, "created": 1}])
    st["policy"]["vpn"]["sites"] = []
    st["policy"]["rules"] = [r for r in st["policy"]["rules"] if "hq" not in (r["src_zone"], r["dst_zone"])]
    built = C.build(st)
    lab.build(built["zones"], st["machines"])
    lab.add_ns("phone")
    lab.veth("fw", "upvp", "phone", "upfw")
    lab.sh("ip", "addr", "add", "192.0.2.1/24", "dev", "upvp", ns="fw"); lab.sh("ip", "link", "set", "upvp", "up", ns="fw")
    lab.sh("ip", "addr", "add", "192.0.2.2/24", "dev", "upfw", ns="phone"); lab.sh("ip", "link", "set", "upfw", "up", ns="phone")

    def run(args, inp=None, check=True):
        r = lab.sh(*[str(a) for a in args], ns="fw", check=False, inp=inp)
        if check and r.returncode:
            raise RuntimeError(f"{' '.join(map(str, args[:3]))}: {(r.stderr or r.stdout).strip()[:400]}")
        return r

    d = pathlib.Path(tempfile.mkdtemp(prefix="vlwg"))
    ap = A.Applier(d / "in", d / "run", run=run, systemd=False, filterdir=d / "filter")
    info = ap.vpn(built, {"access": server_priv, "sites": {}})
    assert info == {"active": True, "up": ["access"], "errors": {}}, info
    shown = wg_in(lab, "fw", "show", "vmos-wg")
    assert f"public key: {server_pub}" in shown and f"peer: {dev_pub}" in shown and f"allowed ips: {ALICE}/32" in shown and "listening port: 51820" in shown
    assert server_priv not in shown                                                                              # `wg show` never prints a private key
    # the device: the file the screen would give it, loaded the way the WireGuard app does (wg-quick removes its own lines, then wg reads the rest)
    pol = st["policy"]
    dev = pol["vpn"]["devices"][0]
    assert "Endpoint = vpn.example.com:51820" in V.client_conf(pol, dev, dev_priv, server_pub, "192.0.2.1")      # a name the administrator chose wins over the address the page was opened at
    lab_pol = dict(pol, vpn=dict(pol["vpn"], endpoint=""))                                                       # this lab has no public name: the address it is reached at stands in
    conf = V.client_conf(lab_pol, dev, dev_priv, server_pub, "192.0.2.1")
    assert "Endpoint = 192.0.2.1:51820" in conf and f"Address = {ALICE}/32" in conf
    conf_file = d / "wgc.conf"
    conf_file.write_text(conf)
    conf_file.chmod(0o600)
    stripped = subprocess.run(["wg-quick", "strip", str(conf_file)], capture_output=True, text=True, timeout=20)
    assert stripped.returncode == 0, stripped.stderr
    assert "Address" not in stripped.stdout and f"PrivateKey = {dev_priv}" in stripped.stdout and f"PublicKey = {server_pub}" in stripped.stdout
    lab.sh("ip", "link", "add", "wgc", "type", "wireguard", ns="phone")
    lab.sh("wg", "setconf", "wgc", "/dev/stdin", ns="phone", inp=stripped.stdout)                                # wg itself accepts every line of the file the screen makes
    lab.sh("ip", "addr", "add", f"{ALICE}/32", "dev", "wgc", ns="phone"); lab.sh("ip", "link", "set", "wgc", "up", ns="phone")
    lab.sh("ip", "route", "add", "10.77.0.0/24", "dev", "wgc", ns="phone"); lab.sh("ip", "route", "add", "10.99.0.0/24", "dev", "wgc", ns="phone")
    lab.serve("m1", tcp=(22, 80)); lab.serve("m2", tcp=(22, 80))
    lab.serve("fw", tcp=(8443,), ips=(VPN_GW,))
    lab.apply(built["nft"])
    assert lab.ping("phone", VPN_GW) == "open"                                                                   # the handshake happened and the server answers through the tunnel
    hs = wg_in(lab, "fw", "show", "vmos-wg", "latest-handshakes").split()
    assert hs[0] == dev_pub and int(hs[1]) > 0
    assert lab.probe("phone", "10.77.0.10", 22) == "open"                                                         # alice's own machine, the service her role gives
    assert lab.probe("phone", "10.77.0.10", 80) == "timeout" and lab.probe("phone", "10.77.0.11", 22) == "timeout"  # nothing else
    assert lab.probe("phone", VPN_GW, 8443) == "open"
    # a device that was switched off is no longer a peer: nothing gets through even though the phone still has its key
    off = vpn_state(vpn={"port": 51820}, devices=[{"id": "d1", "name": "Alice phone", "person": "alice", "pub": dev_pub, "ip": ALICE, "enabled": False, "created": 1}])
    off["policy"]["vpn"]["sites"] = []
    off["policy"]["rules"] = [r for r in off["policy"]["rules"] if "hq" not in (r["src_zone"], r["dst_zone"])]
    b2 = C.build(off)
    ap.vpn(b2, {"access": server_priv, "sites": {}})
    lab.apply(b2["nft"])
    assert dev_pub not in wg_in(lab, "fw", "show", "vmos-wg")
    assert lab.probe("phone", "10.77.0.10", 22) == "timeout"


def wg_in(lab, ns, *args):
    r = lab.sh("wg", *args, ns=ns)
    return r.stdout.strip()
