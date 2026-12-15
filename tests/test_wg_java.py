"""The WireGuard engine inside the VPN phone app (android/wg), compiled and run on a desktop JDK.
Known answers come from Python (hashlib.blake2s, hmac, cryptography's X25519 and ChaCha20-Poly1305), not from the Java code itself, plus the published test vectors;
then two engines talk to each other in memory with a clock the test moves by hand (handshake both ways, replay, tampering, rekey, expiry, a clock set back, a cookie reply).
Skipped where there is no JDK."""
import base64
import hashlib
import hmac
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(not (shutil.which("javac") and shutil.which("java")), reason="needs a JDK")


def kdf(key, data, n):
    """The key derivation of the WireGuard paper, section 5.4: HKDF with HMAC-BLAKE2s."""
    t0 = hmac.new(key, data, hashlib.blake2s).digest()
    out, prev = [], b""
    for i in range(1, n + 1):
        prev = hmac.new(t0, prev + bytes([i]), hashlib.blake2s).digest()
        out.append(prev)
    return out


def vectors(rng):
    L = []
    h = lambda b: b.hex() if b else "-"
    for n in list(range(0, 200)) + [255, 256, 1000]:           # every length around the 64-byte block edges
        m = rng.randbytes(n)
        L.append(f"blake2s {h(m)} - 32 {hashlib.blake2s(m).hexdigest()}")
    for n in (0, 1, 16, 63, 64, 65, 128, 129):
        for key in (rng.randbytes(1), rng.randbytes(16), rng.randbytes(32)):
            for outlen in (16, 32):
                m = rng.randbytes(n)
                L.append(f"blake2s {h(m)} {key.hex()} {outlen} {hashlib.blake2s(m, key=key, digest_size=outlen).hexdigest()}")
    for kl in (0, 1, 16, 32, 63, 64, 65, 100):
        for ml in (0, 1, 32, 63, 64, 65, 200):
            k, m = rng.randbytes(kl), rng.randbytes(ml)
            L.append(f"hmac {h(k)} {h(m)} {hmac.new(k, m, hashlib.blake2s).hexdigest()}")
    for n in (1, 2, 3):
        for il in (0, 32):
            k, m = rng.randbytes(32), rng.randbytes(il)
            L.append(f"kdf {k.hex()} {h(m)} {n} " + " ".join(o.hex() for o in kdf(k, m, n)))
    for _ in range(25):
        a, b = X25519PrivateKey.generate(), X25519PrivateKey.generate()
        raw = lambda k: k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        pubraw = lambda k: k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        L.append(f"pub {raw(a).hex()} {pubraw(a).hex()}")
        L.append(f"dh {raw(a).hex()} {pubraw(b).hex()} {a.exchange(b.public_key()).hex()}")
    for _ in range(30):
        k = rng.randbytes(32)
        ctr = rng.randrange(0, 2**63)
        aad, pt = rng.randbytes(rng.choice([0, 32, 32])), rng.randbytes(rng.choice([0, 12, 16, 28, 32, 48, 1200]))
        nonce = b"\0\0\0\0" + ctr.to_bytes(8, "little")
        L.append(f"aead {k.hex()} {ctr} {h(aad)} {h(pt)} {ChaCha20Poly1305(k).encrypt(nonce, pt, aad or None).hex()}")
    for n in list(range(0, 70)) + [100, 255]:
        m = rng.randbytes(n)
        L.append(f"b64 {h(m)} {base64.b64encode(m).decode() or '-'}")
    return L


@pytest.fixture(scope="module")
def build(tmp_path_factory):
    out = tmp_path_factory.mktemp("wgjava")
    srcs = [str(p) for p in (ROOT / "android/wg").rglob("*.java")] + [str(p) for p in (ROOT / "android/test/wg").rglob("*.java")]
    r = subprocess.run(["javac", "-Xlint:all", "-encoding", "UTF-8", "-d", str(out)] + srcs, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "warning" not in r.stderr.replace("Picked up", ""), r.stderr
    return out


def test_the_engine_and_its_crypto(build, tmp_path):
    import random
    vec = tmp_path / "vectors.txt"
    vec.write_text("\n".join(vectors(random.Random(7))) + "\n")
    r = subprocess.run(["java", "-cp", str(build), "org.vmos.wg.WgTest", str(vec)], capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
    assert "checks passed" in r.stdout and "FAIL" not in r.stdout


def test_the_engine_has_no_android_only_calls():
    """The engine is plain Java that also runs on the phone: it may use nothing outside java.* and javax.crypto."""
    for p in (ROOT / "android/wg").rglob("*.java"):
        for line in p.read_text().splitlines():
            if line.startswith("import "):
                assert line.startswith(("import java.", "import javax.crypto.", "import org.vmos.wg.")), f"{p.name}: {line}"
