"""TOTP two-factor end to end: once the administrator enrolls an authenticator, unlocking the vault and opening
the Developers page need the 6-digit code (or a recovery code). Before enrollment nothing changes."""
import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from vmos.api import create_app
from vmos.core import VMOS
from vmos import totp

H = {"X-VMOS": "1"}
BAD = (400, 401, 423)


@pytest.fixture
def app(cfg):
    core = VMOS(cfg)
    cl = TestClient(create_app(cfg, core))
    assert cl.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    return cl, core


def info(cl):
    return cl.get("/api/system/info", headers=H).json()


def enroll(cl):
    r = cl.post("/api/dev/totp/new", json={"admin_password": ADM}, headers=H)
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    assert r.json()["uri"].startswith("otpauth://") and r.json()["secret"]
    e = cl.post("/api/dev/totp/enroll", json={"admin_password": ADM, "secret": secret, "code": totp.code_now(secret)}, headers=H)
    assert e.status_code == 200, e.text
    return secret, e.json()["recovery"]


def test_before_enrollment_nothing_changes(app):
    cl, core = app
    assert info(cl)["totp"] is False
    core.lock()
    assert cl.post("/api/unlock", json={"volume_password": VOL}, headers=H).status_code == 200      # no code needed


def test_enrollment_needs_the_typed_code_to_match(app):
    cl, core = app
    secret = cl.post("/api/dev/totp/new", json={"admin_password": ADM}, headers=H).json()["secret"]
    assert cl.post("/api/dev/totp/enroll", json={"admin_password": ADM, "secret": secret, "code": "000000"}, headers=H).status_code in BAD
    assert core.totp_enrolled() is False                                                            # a bad confirmation never turns it on (no lock-out)
    assert cl.post("/api/dev/totp/enroll", json={"admin_password": ADM, "secret": secret, "code": totp.code_now(secret)}, headers=H).status_code == 200
    assert core.totp_enrolled() is True


def test_unlock_requires_the_code_once_enrolled(app):
    cl, core = app
    secret, _ = enroll(cl)
    assert info(cl)["totp"] is True
    core.lock()
    assert cl.post("/api/unlock", json={"volume_password": VOL}, headers=H).status_code in BAD                       # missing
    core.lock()
    assert cl.post("/api/unlock", json={"volume_password": VOL, "code": "000000"}, headers=H).status_code in BAD     # wrong
    core.lock()
    assert cl.post("/api/unlock", json={"volume_password": VOL, "code": totp.code_now(secret)}, headers=H).status_code == 200


def test_a_recovery_code_works_once(app):
    cl, core = app
    _, recovery = enroll(cl)
    core.lock()
    assert cl.post("/api/unlock", json={"volume_password": VOL, "code": recovery[0]}, headers=H).status_code == 200
    core.lock()
    assert cl.post("/api/unlock", json={"volume_password": VOL, "code": recovery[0]}, headers=H).status_code in BAD  # already used
    core.lock()
    assert cl.post("/api/unlock", json={"volume_password": VOL, "code": recovery[1]}, headers=H).status_code == 200


def test_dev_page_requires_the_code_once_enrolled(app):
    cl, core = app
    secret, _ = enroll(cl)
    assert cl.post("/api/dev/enter", json={"admin_password": ADM}, headers=H).status_code in BAD                      # missing code
    assert cl.post("/api/dev/enter", json={"admin_password": ADM, "code": totp.code_now(secret)}, headers=H).status_code == 200


def test_setup_can_enroll_an_authenticator(cfg):
    core = VMOS(cfg)
    cl = TestClient(create_app(cfg, core))
    secret = totp.new_secret()
    r = cl.post("/api/init", json={"volume_password": VOL, "admin_password": ADM, "totp_secret": secret, "totp_code": totp.code_now(secret)}, headers=H)
    assert r.status_code == 200 and r.json().get("recovery") and core.totp_enrolled() is True
    core.lock()
    assert cl.post("/api/unlock", json={"volume_password": VOL, "code": totp.code_now(secret)}, headers=H).status_code == 200


def test_disable_turns_it_off(app):
    cl, core = app
    enroll(cl)
    assert cl.post("/api/dev/totp/disable", json={"admin_password": ADM}, headers=H).status_code == 200
    assert core.totp_enrolled() is False
    core.lock()
    assert cl.post("/api/unlock", json={"volume_password": VOL}, headers=H).status_code == 200
