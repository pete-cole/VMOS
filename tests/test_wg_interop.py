"""The VPN phone app's WireGuard engine (android/wg) against the real thing: the reference implementation, wireguard-go, built from a pinned commit by tools/wgpeer/build.sh
and talked to over UDP on loopback. The engine plays the phone, the Go program plays VMOS. Covers: handshake as initiator and as responder, with and without a pre-shared key,
packets of many sizes, a burst, replay and junk, rekey, a busy peer (cookie reply), the phone changing network, a clock set back, keepalives.

Needs a JDK, Go, and either network access to GitHub or a clone given in VMOS_WGO_SRC (or a ready program in VMOS_WGPEER). Skipped without them.
Not covered: a real Android phone, a real network, and the Linux kernel module that VMOS itself uses (same protocol, different code)."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(not (shutil.which("javac") and shutil.which("java") and (shutil.which("go") or os.environ.get("VMOS_WGPEER"))), reason="needs a JDK and Go")


@pytest.fixture(scope="module")
def peer(tmp_path_factory):
    ready = os.environ.get("VMOS_WGPEER")
    if ready:
        return ready
    out = tmp_path_factory.mktemp("wgpeer")
    args = ["bash", str(ROOT / "tools/wgpeer/build.sh"), str(out)] + ([os.environ["VMOS_WGO_SRC"]] if os.environ.get("VMOS_WGO_SRC") else [])
    r = subprocess.run(args, capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        pytest.skip("could not build the reference peer (no network to GitHub?): " + r.stderr.strip()[-300:])
    return str(out / "wgpeer")


@pytest.fixture(scope="module")
def build(tmp_path_factory):
    out = tmp_path_factory.mktemp("wgjava")
    srcs = [str(p) for p in (ROOT / "android/wg").rglob("*.java")] + [str(p) for p in (ROOT / "android/test/wg").rglob("*.java")]
    r = subprocess.run(["javac", "-encoding", "UTF-8", "-d", str(out)] + srcs, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return out


def test_the_engine_against_wireguard_go(build, peer):
    r = subprocess.run(["java", "-cp", str(build), "org.vmos.wg.WgInterop", peer], capture_output=True, text=True, timeout=300)
    out = r.stdout
    assert "FAIL" not in out, out
    assert r.returncode == 0, out + r.stderr[-1500:]
    # every scenario ran, not just the first
    for what in ("initiator + psk", "after rekey", "after cookie", "after roaming", "after clock change", "no psk", "responder", "both started", "keepalives", "Tunnel: rebind"):
        assert what in out, f"scenario missing: {what}"
    assert " interop checks passed" in out


def test_the_peer_build_script_is_sound():
    assert subprocess.run(["bash", "-n", str(ROOT / "tools/wgpeer/build.sh")]).returncode == 0
    src = (ROOT / "tools/wgpeer/build.sh").read_text()
    assert "PIN=" in src and "-mod=mod" in src
