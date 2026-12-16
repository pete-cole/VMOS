"""The HTTPS certificates and the "Trust this server" page: deploy/cert.sh makes a small authority of this server (its key root-only) and the server's certificate signed by it,
vmos/trust.py reads them, and the web server hands out the authority's certificate (never a key) at /trust. Run here with the real openssl and a real Chromium (which is shown to accept the
server once its authority is trusted, and not before); what is not run is Windows itself: the PowerShell and the mouse steps are checked for what they say, not by a Windows PC."""
import hashlib
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from cryptography import x509
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parent.parent
CERT_SH = ROOT / "deploy" / "cert.sh"
sys.path.insert(0, str(ROOT / "tools"))

from vmos import trust                                                    # noqa: E402
from vmos.api import create_app                                           # noqa: E402
from vmos.core import VMOS                                                # noqa: E402


def sh(script, env=None, cwd=None):
    e = {**os.environ, **(env or {})}
    return subprocess.run(["bash", "-c", f"set -euo pipefail; . {CERT_SH}; {script}"], capture_output=True, text=True, env=e, cwd=cwd)


@pytest.fixture
def made(tmp_path):
    d = tmp_path / "tls"
    d.mkdir()
    r = sh(f"make_cert {d}", MADE_ENV)
    assert r.returncode == 0, r.stderr
    return d


MADE_ENV = {"VMOS_CERT_HOST": "ubuntu.mshome.net", "VMOS_CERT_IPS": "172.28.151.251 100.64.1.2", "VMOS_CERT_NAMES": "vmos.lan,10.1.1.5"}


def parsed(d, name="cert.pem"):
    return x509.load_pem_x509_certificate((d / name).read_bytes())


def plain_selfsigned(tmp_path, name, ca):
    """A certificate like the ones an older installer made (ca=None: OpenSSL's default, which is an authority) or a self-signed one that is not an authority (ca=False)."""
    d = tmp_path / name
    d.mkdir()
    cmd = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=ubuntu", "-addext", "subjectAltName=DNS:ubuntu,IP:127.0.0.1", "-keyout", str(d / "key.pem"), "-out", str(d / "cert.pem")]
    if ca is False:
        cmd += ["-addext", "basicConstraints=critical,CA:FALSE"]
    subprocess.run(cmd, capture_output=True, check=True)
    return d


# ---- the script ------------------------------------------------------------------------------------------------------------------------------
def test_the_server_certificate_names_this_server_in_every_way_it_is_reached_and_nothing_else(made):
    c = parsed(made)
    san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert set(san.get_values_for_type(x509.DNSName)) == {"ubuntu.mshome.net", "ubuntu", "ubuntu.local", "localhost", "vmos.lan"}
    assert {str(a) for a in san.get_values_for_type(x509.IPAddress)} == {"172.28.151.251", "100.64.1.2", "127.0.0.1", "10.1.1.5"}     # 10.1.1.5 is told from a name by its shape
    assert c.subject.rfc4514_string() == "CN=ubuntu.mshome.net"


def test_the_server_certificate_cannot_sign_anything_and_is_for_web_servers_only(made):
    c = parsed(made)
    bc = c.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc.value.ca is False and bc.critical
    assert [o.dotted_string for o in c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value] == ["1.3.6.1.5.5.7.3.1"]
    ku = c.extensions.get_extension_for_class(x509.KeyUsage).value
    assert ku.digital_signature and ku.key_encipherment and not ku.key_cert_sign


def test_the_authority_can_sign_one_level_only_and_it_really_signed_the_server_certificate(made):
    ca, leaf = parsed(made, "ca.pem"), parsed(made)
    bc = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca is True and bc.path_length == 0                                                              # it cannot make further authorities
    ku = ca.extensions.get_extension_for_class(x509.KeyUsage).value
    assert ku.key_cert_sign and not ku.digital_signature
    leaf.verify_directly_issued_by(ca)
    for check in (["-verify_hostname", "ubuntu.mshome.net"], ["-verify_ip", "172.28.151.251"], ["-verify_hostname", "localhost"]):
        r = subprocess.run(["openssl", "verify", "-CAfile", str(made / "ca.pem"), "-purpose", "sslserver", *check, str(made / "cert.pem")], capture_output=True, text=True)
        assert r.returncode == 0 and "OK" in r.stdout, r.stdout + r.stderr
    r = subprocess.run(["openssl", "verify", "-CAfile", str(made / "ca.pem"), "-verify_hostname", "evil.example", str(made / "cert.pem")], capture_output=True, text=True)
    assert r.returncode != 0                                                                                   # a name that was never put in it does not verify


def test_the_certificates_last_825_days_and_ten_years_and_the_keys_belong_to_them(made):
    for name, days, bits in (("cert.pem", 825, 3072), ("ca.pem", 3650, 3072)):
        c = parsed(made, name)
        end = getattr(c, "not_valid_after_utc", None) or c.not_valid_after.replace(tzinfo=timezone.utc)
        assert days - 5 <= (end - datetime.now(timezone.utc)).days <= days + 1
    key = serialization.load_pem_private_key((made / "key.pem").read_bytes(), None)
    assert key.public_key().public_numbers() == parsed(made).public_key().public_numbers() and key.key_size == 3072
    cakey = serialization.load_pem_private_key((made / "ca.key").read_bytes(), None)
    assert cakey.public_key().public_numbers() == parsed(made, "ca.pem").public_key().public_numbers()


def test_only_root_can_read_the_authoritys_key_and_nothing_is_left_behind(made):
    mode = lambda n: (made / n).stat().st_mode & 0o777
    assert mode("ca.key") == 0o600 and mode("key.pem") == 0o640 and mode("cert.pem") == 0o640 and mode("ca.pem") == 0o640
    assert sorted(p.name for p in made.iterdir()) == ["ca.key", "ca.pem", "cert.pem", "key.pem"]


def test_a_new_server_certificate_keeps_the_authority_so_trusting_pcs_keep_trusting(made):
    ca_before, leaf_before, cakey_before = (made / "ca.pem").read_bytes(), (made / "cert.pem").read_bytes(), (made / "ca.key").read_bytes()
    r = sh(f"make_cert {made}", {**MADE_ENV, "VMOS_CERT_NAMES": "extra.example"})
    assert r.returncode == 0, r.stderr
    assert (made / "ca.pem").read_bytes() == ca_before and (made / "ca.key").read_bytes() == cakey_before          # the same authority: nothing to import again on a PC
    assert (made / "cert.pem").read_bytes() != leaf_before
    san = parsed(made).extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "extra.example" in san.get_values_for_type(x509.DNSName)                                          # and the new name is in it
    parsed(made).verify_directly_issued_by(parsed(made, "ca.pem"))
    assert sorted(p.name for p in made.iterdir()) == ["ca.key", "ca.pem", "cert.pem", "key.pem"]


def test_every_name_appears_once_even_when_given_twice():
    r = sh("cert_san", {"VMOS_CERT_HOST": "box", "VMOS_CERT_IPS": "10.0.0.5 10.0.0.5", "VMOS_CERT_NAMES": "box.local 10.0.0.5, box"})
    assert r.returncode == 0, r.stderr
    parts = r.stdout.strip().split(",")
    assert len(parts) == len(set(parts)) and "DNS:box" in parts and "DNS:box.mshome.net" in parts and parts.count("IP:10.0.0.5") == 1


def test_the_addresses_of_this_computer_are_found_by_itself_and_localhost_is_always_there():
    r = sh("cert_san", {"VMOS_CERT_HOST": "box", "VMOS_CERT_IPS": ""})
    assert r.returncode == 0, r.stderr
    assert "IP:127.0.0.1" in r.stdout and "DNS:localhost" in r.stdout and "DNS:box" in r.stdout


def test_a_failed_attempt_leaves_what_was_there_in_place(tmp_path, made):
    before = {n.name: n.read_bytes() for n in made.iterdir()}
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "openssl").write_text("#!/bin/sh\nexit 1\n")
    (bin_ / "openssl").chmod(0o755)
    r = sh(f"make_cert {made}", {**MADE_ENV, "PATH": f"{bin_}:{os.environ['PATH']}"})
    assert r.returncode != 0 and {n.name: n.read_bytes() for n in made.iterdir()} == before
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    r = sh(f"make_cert {fresh}", {**MADE_ENV, "PATH": f"{bin_}:{os.environ['PATH']}"})
    assert r.returncode != 0 and list(fresh.iterdir()) == []                                                  # a first install that fails leaves nothing half-made


def test_a_server_certificate_from_an_older_installer_is_recognised(tmp_path, made):
    old = plain_selfsigned(tmp_path, "old", None)
    assert sh(f"cert_is_old {old / 'cert.pem'}").returncode == 0                                              # the old way made a certificate that can sign others (CA:TRUE)
    assert sh(f"cert_is_old {made / 'cert.pem'}").returncode != 0


def test_the_fingerprint_is_the_one_windows_and_the_page_show(made):
    r = sh(f"cert_fingerprint {made / 'ca.pem'}")
    want = hashlib.sha256(parsed(made, "ca.pem").public_bytes(serialization.Encoding.DER)).hexdigest().upper()
    assert r.stdout.strip() == ":".join(want[i:i + 2] for i in range(0, 64, 2))
    assert trust.info(made / "cert.pem")["fingerprint"] == r.stdout.strip()                                    # the page shows the authority's: the file a PC is asked to trust
    assert trust.info(made / "cert.pem")["server_fingerprint"] == sh(f"cert_fingerprint {made / 'cert.pem'}").stdout.strip()


# ---- the installer uses it -------------------------------------------------------------------------------------------------------------------
def test_the_installer_makes_the_certificates_only_on_a_first_install_or_when_asked():
    text = (ROOT / "deploy" / "install.sh").read_text()
    assert '. "$SRC/deploy/cert.sh"' in text and "--new-cert) NEWCERT=1" in text
    lan = text[text.index('if [ "$MODE" = lan ]; then\n  install -d'):text.index("else\n  setenv VMOS_HOST 127.0.0.1")]
    assert 'if [ "$NEWCERT" = 1 ] || [ ! -f /etc/vmos/tls/cert.pem ]; then\n    make_cert /etc/vmos/tls' in lan                 # an update keeps the certificate the phones know
    assert "cp -a /etc/vmos/tls " in lan and "paired again" in lan                                                         # the old pair is kept, and the phones are warned
    assert "cert_is_old" in lan                                                                                        # an old certificate is kept, and said to be one not to trust
    last = text[text.index('step "7/7'):]
    assert "/trust" in last and "cert_fingerprint /etc/vmos/tls/ca.pem" in text and "FP" in last                         # the last message points at the page and shows the fingerprint to compare


def test_the_hot_staging_zone_gets_the_authoritys_certificate_but_never_its_key():
    text = (ROOT / "deploy" / "staging.sh").read_text()
    assert "tls/ca.pem $ETCDIR/staging-tls/ca.pem" in text and "ca.key" not in text


# ---- what the program says about the certificates --------------------------------------------------------------------------------------------
def test_the_certificate_is_read_with_its_fingerprint_names_and_end_date(made):
    i = trust.info(made / "cert.pem", "ubuntu.mshome.net:8443")
    assert i["kind"] == "ca" and re.fullmatch(r"([0-9A-F]{2}:){31}[0-9A-F]{2}", i["fingerprint"]) and i["hex"] == i["fingerprint"].replace(":", "")
    assert "ubuntu" in i["names"] and "172.28.151.251" in i["ips"] and i["subject"].startswith("VMOS local authority") and i["fingerprint"] != i["server_fingerprint"]
    assert i["covers"] is True and 820 <= i["days_left"] <= 826
    assert trust.info(made / "nothing.pem") is None and trust.der(made / "nothing.pem") is None


@pytest.mark.parametrize("header,covered", [("ubuntu.mshome.net:8443", True), ("UBUNTU:8443", True), ("172.28.151.251:8443", True), ("[::1]:8443", False), ("127.0.0.1", True),
                                            ("ubuntu.example.com", False), ("172.28.151.9:8443", False), ("localhost:8443", True), ("", None)])
def test_it_says_whether_the_address_in_the_browser_is_one_the_certificate_names(made, header, covered):
    assert trust.info(made / "cert.pem", header)["covers"] is covered


def test_a_host_header_is_split_into_name_and_port():
    assert [trust.host_of(x) for x in ("a.b:8443", "a.b", "[fe80::1]:8443", "[::1]", "10.0.0.1:1")] == ["a.b", "a.b", "fe80::1", "::1", "10.0.0.1"]


def test_what_a_pc_is_asked_to_trust_is_the_authority_only_when_it_really_signed_this_server(tmp_path, made):
    assert trust.der(made / "cert.pem") == parsed(made, "ca.pem").public_bytes(serialization.Encoding.DER)
    other = tmp_path / "other"
    other.mkdir()
    r = sh(f"make_cert {other}", {**MADE_ENV, "VMOS_CERT_HOST": "elsewhere"})
    assert r.returncode == 0
    (other / "ca.pem").write_bytes((made / "ca.pem").read_bytes())                                              # an authority that did NOT sign this certificate sits next to it
    i = trust.info(other / "cert.pem")
    assert i["kind"] == "none" and trust.der(other / "cert.pem") == parsed(other).public_bytes(serialization.Encoding.DER)   # it is not offered as if it vouched for the server


def test_the_three_kinds_of_arrangement_are_told_apart(tmp_path, made):
    assert trust.info(made / "cert.pem")["kind"] == "ca"
    assert trust.info(plain_selfsigned(tmp_path, "old", None) / "cert.pem")["kind"] == "old"
    assert trust.info(plain_selfsigned(tmp_path, "flat", False) / "cert.pem")["kind"] == "none"


def test_a_certificate_close_to_the_end_or_past_it_is_reported_as_such(made):
    later = datetime.now(timezone.utc) + timedelta(days=800)
    assert 20 <= trust.info(made / "cert.pem", now=later)["days_left"] <= 26
    gone = trust.info(made / "cert.pem", now=later + timedelta(days=60))
    assert gone["days_left"] < 0 and "has expired" in trust.page(gone) and "keep trusting it" in trust.page(gone)
    assert "runs out on" in trust.page(trust.info(made / "cert.pem", now=later))
    fine = trust.page(trust.info(made / "cert.pem"))
    assert "runs out" not in fine and "expired" not in fine


def test_the_windows_commands_check_the_file_against_the_fingerprint_before_trusting_it(made):
    i = trust.info(made / "cert.pem")
    lines = trust.powershell(i["hex"]).splitlines()
    assert "vmos-trust.cer" in lines[0] and f"-ne '{i['hex']}'" in lines[1] and "throw" in lines[1]
    assert lines[2] == "Import-Certificate -FilePath $f -CertStoreLocation Cert:\\CurrentUser\\Root"
    assert "LocalMachine" in trust.powershell(i["hex"], "LocalMachine")


def test_the_page_has_the_fingerprint_the_names_the_download_and_the_steps(made):
    i = trust.info(made / "cert.pem", "ubuntu.mshome.net:8443")
    p = trust.page(i)
    for want in (i["fingerprint"], "ubuntu.mshome.net", "172.28.151.251", "/trust/vmos-trust.cer", "Import-Certificate", "Trusted Root Certification Authorities", "certmgr.msc",
                 "security.enterprise_roots.enabled", 'data-copy="ps"', "/static/js/trust.js", "openssl x509 -in /etc/vmos/tls/ca.pem", "only the administrator account (root)"):
        assert want in p, want
    assert "does not list that name" not in p and "Not recommended" not in p and "PRIVATE KEY" not in p


def test_an_address_the_certificate_does_not_name_is_said_with_the_way_to_add_it_and_the_header_cannot_inject_markup(made):
    p = trust.page(trust.info(made / "cert.pem", '"><script>alert(1)</script>.example:8443'))
    assert "does not list that name" in p and "<script>alert(1)" not in p and "&lt;script&gt;" in p
    assert "VMOS_CERT_NAMES=" in p and "--new-cert" in p


def test_a_certificate_from_an_older_installer_is_not_pushed_but_the_steps_stay_behind_a_door(tmp_path):
    i = trust.info(plain_selfsigned(tmp_path, "old", None) / "cert.pem")
    p = trust.page(i)
    assert "Not recommended" in p and "--new-cert" in p and "paired again" in p
    door = p.index("<details")
    assert p.index("Import-Certificate") > door and p.index("/trust/vmos-trust.cer") > door and "I understand" in p             # only after the person says they understand


def test_a_self_signed_certificate_that_is_not_an_authority_is_said_not_to_work_and_offers_nothing_to_trust(tmp_path):
    p = trust.page(trust.info(plain_selfsigned(tmp_path, "flat", False) / "cert.pem"))
    assert "will not accept this certificate" in p and "--new-cert" in p
    assert "Import-Certificate" not in p and "/trust/vmos-trust.cer" not in p and "<details" not in p


def test_without_https_the_page_says_there_is_nothing_to_trust():
    p = trust.page(None)
    assert "not using HTTPS" in p and "install.sh --lan" in p and "Import-Certificate" not in p


# ---- the web server --------------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def web(cfg, made, monkeypatch):
    monkeypatch.setenv("VMOS_TLS_CERT", str(made / "cert.pem"))
    monkeypatch.setenv("VMOS_TLS_KEY", str(made / "key.pem"))
    return TestClient(create_app(cfg, VMOS(cfg))), made


def test_the_page_and_the_file_are_open_without_signing_in_and_the_file_is_the_authoritys_certificate(web):
    cl, d = web
    r = cl.get("/trust", headers={"host": "ubuntu.mshome.net:8443"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html") and "no-store" in r.headers["cache-control"]
    assert trust.info(d / "cert.pem")["fingerprint"] in r.text and "does not list that name" not in r.text
    f = cl.get("/trust/vmos-trust.cer")
    assert f.status_code == 200 and f.headers["content-type"] == "application/x-x509-ca-cert" and 'filename="vmos-trust.cer"' in f.headers["content-disposition"]
    assert f.content == parsed(d, "ca.pem").public_bytes(serialization.Encoding.DER)
    assert hashlib.sha256(f.content).hexdigest().upper() == trust.info(d / "cert.pem")["hex"]                # the file's hash is what the PowerShell compares
    assert x509.load_der_x509_certificate(f.content).subject.rfc4514_string().startswith("CN=VMOS local authority")


def test_no_key_ever_leaves_whatever_the_files_hold(web, monkeypatch, tmp_path):
    cl, d = web
    both = tmp_path / "both" / "cert.pem"
    both.parent.mkdir()
    both.write_bytes((d / "key.pem").read_bytes() + (d / "cert.pem").read_bytes())                        # a key first, then the certificate: how some people store them
    (both.parent / "ca.pem").write_bytes((d / "ca.pem").read_bytes() + (d / "ca.key").read_bytes())      # even a file that wrongly holds the authority's key as well
    monkeypatch.setenv("VMOS_TLS_CERT", str(both))
    for path in ("/trust", "/trust/vmos-trust.cer"):
        r = cl.get(path)
        assert b"PRIVATE KEY" not in r.content and (d / "key.pem").read_bytes()[40:200] not in r.content and (d / "ca.key").read_bytes()[40:200] not in r.content


def test_a_name_the_certificate_does_not_cover_is_flagged_on_the_page_the_browser_opened(web):
    cl, _ = web
    assert "does not list that name" in cl.get("/trust", headers={"host": "somewhere.example:8443"}).text


def test_with_no_certificate_the_page_explains_and_the_file_is_not_found(cfg, monkeypatch):
    monkeypatch.delenv("VMOS_TLS_CERT", raising=False)
    cl = TestClient(create_app(cfg, VMOS(cfg)))
    assert "not using HTTPS" in cl.get("/trust").text
    assert cl.get("/trust/vmos-trust.cer").status_code == 404
    monkeypatch.setenv("VMOS_TLS_CERT", "/nonexistent/cert.pem")
    assert cl.get("/trust/vmos-trust.cer").status_code == 404 and "not using HTTPS" in cl.get("/trust").text


def test_the_page_is_there_before_anything_is_set_up_and_while_the_vault_is_locked(web):
    cl, _ = web
    assert cl.get("/api/system/info").json()["initialised"] is False and cl.get("/trust").status_code == 200       # a new server: the first password is typed over a trusted connection


# ---- a real browser, over real HTTPS ---------------------------------------------------------------------------------------------------------
@pytest.fixture
def browser():
    pw = pytest.importorskip("playwright.sync_api")
    p = pw.sync_playwright().start()
    try:
        b = p.chromium.launch()
    except Exception as e:                                                   # pragma: no cover
        p.stop()
        pytest.skip(f"no browser: {e}")
    yield b
    b.close()
    p.stop()


@pytest.fixture
def https_site(tmp_path, made, monkeypatch):
    """The real program, locked, answering over real HTTPS with the certificate from cert.sh."""
    import uvicorn
    from demosite import Site, free_port
    monkeypatch.setenv("VMOS_TLS_CERT", str(made / "cert.pem"))
    monkeypatch.setenv("VMOS_TLS_KEY", str(made / "key.pem"))
    site = Site(tmp_path / "site", seed=True)
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(site.app, host="127.0.0.1", port=port, log_level="warning", lifespan="off", ssl_certfile=str(made / "cert.pem"), ssl_keyfile=str(made / "key.pem")))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    for _ in range(200):
        if server.started:
            break
        time.sleep(0.05)
    else:                                                                    # pragma: no cover
        raise RuntimeError("the HTTPS site did not start")
    yield f"https://127.0.0.1:{port}"
    server.should_exit = True
    th.join(5)
    site.stop()


def test_chromium_accepts_the_server_once_the_authority_is_trusted_and_not_before(tmp_path, made, https_site):
    """The point of it all: with the authority in the browser's trusted list the warning is gone, without it the page is refused. (Chromium on Linux keeps that list in NSS; on Windows it is the Trusted Root store.)"""
    if not subprocess.run(["which", "certutil"], capture_output=True).stdout:
        pytest.skip("no certutil")
    pw = pytest.importorskip("playwright.sync_api")
    result = {}
    for trusted in (False, True):
        home = tmp_path / f"home-{trusted}"
        (home / ".pki" / "nssdb").mkdir(parents=True)
        subprocess.run(["certutil", "-N", "-d", f"sql:{home}/.pki/nssdb", "--empty-password"], check=True, capture_output=True)
        if trusted:
            subprocess.run(["certutil", "-A", "-d", f"sql:{home}/.pki/nssdb", "-n", "vmos", "-t", "C,,", "-i", str(made / "ca.pem")], check=True, capture_output=True)       # what "Trusted Root" does
        with pw.sync_playwright() as p:
            try:
                b = p.chromium.launch(env={**os.environ, "HOME": str(home)})
            except Exception as e:                                           # pragma: no cover
                pytest.skip(f"no browser: {e}")
            pg = b.new_context(ignore_https_errors=False).new_page()
            try:
                pg.goto(https_site + "/", timeout=20000)
                pg.wait_for_selector(".lockcard", timeout=20000)
                result[trusted] = "opened"
            except Exception as e:
                result[trusted] = str(e).splitlines()[0]
            b.close()
    assert "ERR_CERT_AUTHORITY_INVALID" in result[False]
    assert result[True] == "opened"


def test_the_unlock_page_leads_to_the_trust_page_and_the_download_is_the_authority(browser, made, https_site, tmp_path):
    ctx = browser.new_context(ignore_https_errors=True, accept_downloads=True)
    ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'done'); } catch (e) {}")
    pg = ctx.new_page()
    problems = []
    pg.on("pageerror", lambda e: problems.append(str(e)))
    pg.on("console", lambda m: problems.append(m.text) if m.type == "error" else None)
    pg.goto(https_site + "/")
    pg.wait_for_selector(".lockcard")
    pg.click("a:has-text('Trust this server on your PC')")
    pg.wait_for_url("**/trust")
    pg.wait_for_selector("main.trust h1")
    i = trust.info(made / "cert.pem")
    body = pg.inner_text("main.trust")
    assert "Trust this server on your PC" in body and i["fingerprint"] in body and "Import-Certificate" in body
    assert "does not list that name" not in body                                                              # 127.0.0.1 is one of its names
    with pg.expect_download() as dl:
        pg.click("a:has-text('Download vmos-trust.cer')")
    saved = tmp_path / "got.cer"
    dl.value.save_as(saved)
    assert hashlib.sha256(saved.read_bytes()).hexdigest().upper() == i["hex"]                                 # what the person gets is what the page fingerprints
    pg.click("button:has-text('Copy')")
    for _ in range(40):                                                                                       # the script ran (the page allows its own scripts only)
        if pg.inner_text("[data-copy]") != "Copy":
            break
        time.sleep(0.1)
    assert pg.inner_text("[data-copy]") != "Copy"
    assert not [p for p in problems if "Content Security Policy" in p or "Refused" in p], problems
    pg.screenshot(path=str(tmp_path / "trust.png"), full_page=True)
    assert (tmp_path / "trust.png").stat().st_size > 5000


def test_the_sign_in_pages_over_plain_http_have_no_trust_link():
    from demosite import Site
    s = Site(Path(os.environ.get("TMPDIR", "/tmp")) / f"trust-http-{os.getpid()}", seed=True)
    s.start()
    try:
        pw = pytest.importorskip("playwright.sync_api")
        with pw.sync_playwright() as p:
            try:
                b = p.chromium.launch()
            except Exception as e:                                           # pragma: no cover
                pytest.skip(f"no browser: {e}")
            pg = b.new_page()
            pg.goto(s.url + "/")
            pg.wait_for_selector(".lockcard")
            assert pg.locator("a:has-text('Trust this server')").count() == 0                                  # there is no certificate to trust over plain HTTP
            b.close()
    finally:
        s.stop()
