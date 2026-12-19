"""The Yado One VPN phone app ("Connect to Yado One VPN"): the template APK that VMOS stamps and signs for each QR code, and the plain-Java parts of it that run on a desktop JDK.
Not covered here (and not possible without a phone): the screens, the VPN service, the Android keystore. The tunnel code itself is test_wg_java.py and test_wg_interop.py."""
import hashlib
import json
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from vmos.phoneapp import apk as A

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "vmos/phoneapp/vmos-vpn-template.apk"
JSON_JARS = [j for j in ["/usr/share/java/com.android.json.jar", "/usr/share/java/org.json.jar", "/usr/share/java/json.jar"] if Path(j).exists()]
ANDROID_JAR = Path("/usr/lib/android-sdk/platforms/android-23/android.jar")
DX_JAR = Path("/usr/share/java/com.android.dx.jar")


# every permission with the one thing it is for; a new one must be argued for here
PERMISSIONS = {
    "android.permission.INTERNET": "the tunnel, the page and the update check",
    "android.permission.ACCESS_NETWORK_STATE": "notices when the connection changes",
    "android.permission.REQUEST_INSTALL_PACKAGES": "the daily update (Android still asks to confirm)",
    "android.permission.POST_NOTIFICATIONS": "fingerprint approval: the prompt from VMOS",
    "android.permission.FOREGROUND_SERVICE": "fingerprint approval: the listener that stays awake for the prompt",
    "android.permission.RECEIVE_BOOT_COMPLETED": "fingerprint approval: the listener starts again after the phone restarts",
    "android.permission.USE_FULL_SCREEN_INTENT": "fingerprint approval: the prompt over the lock screen",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": "fingerprint approval: lets the person ask Android not to put the listener to sleep",
}


def test_the_manifest_asks_for_no_more_than_it_uses():
    m = (ROOT / "android/vpn/AndroidManifest.xml").read_text()
    perms = sorted(p for p in __import__("re").findall(r'uses-permission android:name="([^"]+)"', m))
    assert perms == sorted(PERMISSIONS)
    assert 'android:minSdkVersion="33"' in m and 'package="org.vmos.vpn"' in m
    assert 'android:allowBackup="false"' in m and 'android:usesCleartextTraffic="false"' in m
    assert 'android:permission="android.permission.BIND_VPN_SERVICE"' in m
    assert m.count('android:exported="true"') == 1                       # the launcher screen only; the VPN service, the update's result receiver, the prompt, the listener and the restart receiver are only for the system or for this app
    assert 'android:name="org.vmos.admin.ApprovalActivity"' in m and 'android:name="org.vmos.admin.ApprovalService"' in m and 'android:name="org.vmos.admin.BootReceiver" android:exported="false"' in m
    assert 'foregroundServiceType' not in m and 'android:targetSdkVersion="33"' in m      # the build tool here cannot write the Android 14 service types; see android/vpn/build.sh
    assert '<receiver android:name="org.vmos.admin.UpdateResult" android:exported="false" />' in m
    assert "com.tailscale" not in m and "<queries" not in m              # it does not even look for the Tailscale app


def test_the_shipped_template_is_a_vpn_app_with_the_tunnel_inside():
    z = zipfile.ZipFile(TEMPLATE)
    assert sorted(z.namelist()) == ["AndroidManifest.xml", "assets/vmos-app.json", "classes.dex", "res/drawable/ic_launcher.png", "res/drawable/ic_stat.png", "resources.arsc"]
    meta = json.loads(z.read("assets/vmos-app.json"))
    assert meta["package"] == "org.vmos.vpn" and meta["code"] >= 1 and meta["name"] and meta["notes"]
    dex = z.read("classes.dex")
    for needed in (b"Lorg/vmos/wg/Wg;", b"Lorg/vmos/wg/Tunnel;", b"Lorg/vmos/wg/Blake2s;", b"Lorg/vmos/admin/VmosVpnService;", b"Lorg/vmos/admin/VpnActivity;", b"Lorg/vmos/admin/Updater;", b"Lorg/vmos/admin/UpdateResult;", b"PackageInstaller", b"Lorg/vmos/admin/ApprovalService;", b"Lorg/vmos/admin/ApprovalActivity;", b"Lorg/vmos/admin/BootReceiver;", b"Lorg/vmos/admin/Seal;", b"Lorg/vmos/admin/Mailbox;",
                   b"X25519", b"ChaCha20-Poly1305", b"AES/GCM/NoPadding", b"AndroidKeyStore", b"addAllowedApplication", b"protect", b"registerNetworkCallback"):
        assert needed in dex, needed
    assert b"com.tailscale" not in dex and b"Lcom/tailscale" not in dex  # it never looks for or opens the Tailscale app
    assert b"MainActivity" not in dex                                    # none of the other app's screen is carried along


@pytest.mark.skipif(not shutil.which("aapt"), reason="needs aapt")
def test_the_shipped_template_declares_what_the_manifest_does():
    out = subprocess.run(["aapt", "dump", "badging", str(TEMPLATE)], capture_output=True, text=True).stdout
    assert "package: name='org.vmos.vpn'" in out and "sdkVersion:'33'" in out and "targetSdkVersion:'33'" in out
    assert sorted(l.split("'")[1] for l in out.splitlines() if l.startswith("uses-permission")) == sorted(PERMISSIONS)
    assert f"versionCode='{json.loads(zipfile.ZipFile(TEMPLATE).read('assets/vmos-app.json'))['code']}'" in out      # the number the server compares is the number Android knows
    tree = subprocess.run(["aapt", "dump", "xmltree", str(TEMPLATE), "AndroidManifest.xml"], capture_output=True, text=True).stdout
    assert "android.permission.BIND_VPN_SERVICE" in tree and "org.vmos.admin.VmosVpnService" in tree


@pytest.mark.skipif(not (shutil.which("javac") and shutil.which("aapt") and shutil.which("zipalign") and ANDROID_JAR.exists() and DX_JAR.exists()), reason="needs the Android build tools")
def test_the_shipped_template_is_what_the_sources_build(tmp_path):
    """Forgetting to run android/vpn/build.sh after a change would hand every QR code an old app: the build is repeatable, so it can be compared."""
    work = tmp_path / "w"
    shutil.copytree(ROOT / "android", work / "android", ignore=shutil.ignore_patterns("build", "test"))
    r = subprocess.run(["bash", str(work / "android/vpn/build.sh")], capture_output=True, text=True, cwd=work)
    assert r.returncode == 0, r.stderr
    built = zipfile.ZipFile(work / "vmos/phoneapp/vmos-vpn-template.apk")
    shipped = zipfile.ZipFile(TEMPLATE)
    for name in ("classes.dex", "AndroidManifest.xml", "res/drawable/ic_launcher.png", "res/drawable/ic_stat.png", "assets/vmos-app.json"):
        assert hashlib.sha256(built.read(name)).hexdigest() == hashlib.sha256(shipped.read(name)).hexdigest(), f"{name} differs: run android/vpn/build.sh"


def test_vmos_can_stamp_and_sign_it_like_the_other_app(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import datetime as dt
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "vmos test")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=3)).sign(k, hashes.SHA256())
    key_pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    out = A.stamp_and_sign(TEMPLATE.read_bytes(), {"assets/vmos-enroll.json": b'{"invite":"x"}'}, key_pem, cert.public_bytes(serialization.Encoding.DER))
    f = tmp_path / "vpn.apk"
    f.write_bytes(out)
    assert zipfile.ZipFile(f).read("assets/vmos-enroll.json") == b'{"invite":"x"}'
    if shutil.which("apksigner"):
        r = subprocess.run(["apksigner", "verify", "-v", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "Verified using v2 scheme (APK Signature Scheme v2): true" in r.stdout


@pytest.mark.skipif(not (shutil.which("javac") and shutil.which("java") and JSON_JARS), reason="needs a JDK and an org.json jar")
def test_the_pairing_answer_is_checked_before_anything_uses_it(tmp_path):
    cp = ":".join(JSON_JARS)
    srcs = [str(ROOT / "android/vpn/src/org/vmos/admin/VpnPairing.java"), str(ROOT / "android/wg/org/vmos/wg/B64.java"), str(ROOT / "android/test/vpn/org/vmos/admin/VpnPairingTest.java")]
    r = subprocess.run(["javac", "-encoding", "UTF-8", "-cp", cp, "-d", str(tmp_path)] + srcs, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    r = subprocess.run(["java", "-cp", f"{tmp_path}:{cp}", "org.vmos.admin.VpnPairingTest"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "checks passed" in r.stdout and "FAIL" not in r.stdout
