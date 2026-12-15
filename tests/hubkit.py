"""Helpers for the cloud-hub tests: the hub programs are loaded the way the installer lays them out on the hub (relay, control command and hubproto.py in one folder), and WireGuard-shaped
packets are made by hand with the right outside (type, length, mac1)."""
import base64
import importlib.util
import os
import shutil
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def pubkey(n: int = 0) -> bytes:
    """A made-up public key (the hub only compares and hashes them)."""
    return bytes([n % 256]) * 31 + bytes([7])


def lay_out(dst: Path) -> Path:
    """Copy the three hub files into one folder, as hub/install.sh does."""
    dst.mkdir(parents=True, exist_ok=True)
    for src, name in (("hub/vmos_relay.py", "vmos_relay.py"), ("hub/vmos_hub_ctl.py", "vmos_hub_ctl.py"), ("vmos/hubproto.py", "hubproto.py")):
        shutil.copyfile(ROOT / src, dst / name)
    return dst


def load(folder: Path, name: str):
    """Import vmos_relay or vmos_hub_ctl from `folder` (a fresh module every time, so each test sets its own folders)."""
    sys.path.insert(0, str(folder))
    try:
        spec = importlib.util.spec_from_file_location(f"_hub_{name}_{id(folder)}", folder / f"{name}.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.path.remove(str(folder))
    return mod


def init_packet(P, receiver_pub: bytes, tag: bytes = b"") -> bytes:
    body = bytes([1, 0, 0, 0]) + (tag + os.urandom(112))[:112]
    return P.with_mac1(body, 1, receiver_pub)


def resp_packet(P, receiver_pub: bytes) -> bytes:
    return P.with_mac1(bytes([2, 0, 0, 0]) + os.urandom(56), 2, receiver_pub)


def data_packet(n: int = 48) -> bytes:
    assert n % 16 == 0 and n >= 32
    return bytes([4, 0, 0, 0]) + os.urandom(n - 4)


def cookie_packet() -> bytes:
    return bytes([3, 0, 0, 0]) + os.urandom(60)


def free_even_block(count: int = 10) -> int:
    """An even port p such that UDP p .. p+count-1 are all free on this computer right now."""
    import random
    for _ in range(200):
        p = random.randrange(30000, 60000) & ~1
        socks = []
        try:
            for q in range(p, p + count):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.bind(("0.0.0.0", q))
                socks.append(s)
            return p
        except OSError:
            continue
        finally:
            for s in socks:
                s.close()
    raise RuntimeError("no free port block")
