"""The /blood pages (vmos/bloodsite.py): the built Blood program gives the same answers as the Python, is kept at arm's length, and its absence never matters to the rest."""
import json
import platform
import re

import pytest
from fastapi.testclient import TestClient

from vmos import bloodsite as B
from vmos.api import create_app
from vmos.core import VMOS
from vmos.fw.store import parse_conntrack

needs = pytest.mark.skipif(not B.binary().is_file(), reason=f"no Blood program for {platform.machine()}")
ODD = """tcp 6 abc SYN_SENT src=10.0.0.1 dst=1.1.1.1 sport=1 dport=2 [UNREPLIED] src=1.1.1.1 dst=9.9.9.9
icmp 1 29 src=10.0.0.1 dst=8.8.8.8 type=8 code=0 id=1 packets=1 bytes=x src=8.8.8.8 dst=10.0.0.1 bytes=84
udp 17 5 src= dst=1.1.1.1 sport=1

too short
tcp 6 5 src=1.1.1.1 dst=2.2.2.2 src=3.3.3.3 dst=4.4.4.4 src=5.5.5.5 dst=6.6.6.6 bytes=1 bytes=2 bytes=3
"""


@pytest.fixture
def blood():
    b = B.Blood()
    yield b
    b.stop()


@needs
def test_every_field_is_the_same_as_the_python(blood):
    blood.text = B.sample(300, seed=7) + ODD
    assert json.loads(blood.ask("/parsed")) == parse_conntrack(blood.text)


@needs
def test_the_race_agrees_and_is_not_run_again_at_once(blood):
    r = blood.race()
    assert r["same"] and r["blood"]["connections"] == B.LINES and len(r["blood"]["ms"]) == len(r["python"]["ms"]) == B.ROUNDS
    assert blood.race() is r


@needs
def test_it_gets_no_environment_and_no_privileges(blood, monkeypatch):
    monkeypatch.setenv("VMOS_SETUP_CODE", "secret")
    blood.ask("/")
    pid = blood.proc.pid
    assert b"secret" not in open(f"/proc/{pid}/environ", "rb").read()
    st = open(f"/proc/{pid}/status").read()
    assert "NoNewPrivs:\t1" in st and "CapAmb:\t0000000000000000" in st


@needs
def test_a_program_that_stopped_is_started_again_but_not_over_and_over(blood):
    blood.ask("/")
    blood.proc.kill()
    blood.proc.wait()
    with pytest.raises(B.BloodDown):
        blood.ask("/")
    blood.tried = -1e9
    assert b"served by Blood" in blood.ask("/")


@needs
def test_the_pages_are_open_and_nothing_else_is(cfg, monkeypatch):
    asked = []
    real = B.Blood.ask
    monkeypatch.setattr(B.Blood, "ask", lambda self, p: asked.append(p) or real(self, p))
    cl = TestClient(create_app(cfg, VMOS(cfg)))
    for p in ("/blood", "/blood/", "/blood?x=../../etc/passwd"):
        r = cl.get(p, headers={"X-Odd": "1"})
        assert r.status_code == 200 and "served by Blood" in r.text and "script-src 'self'" in r.headers["content-security-policy"]
    assert cl.get("/blood/app.js").headers["content-type"].startswith("text/javascript")
    assert cl.get("/blood/race").json()["same"]
    assert cl.get("/blood/parsed").status_code == 404 and cl.get("/blood/..%2fparsed").status_code == 404
    assert set(asked) == {"/", "/app.js", "/race"}


def test_without_the_program_only_this_page_says_so(cfg, monkeypatch, tmp_path):
    monkeypatch.setattr(B, "HERE", tmp_path)
    cl = TestClient(create_app(cfg, VMOS(cfg)))
    assert cl.get("/blood").status_code == 503 and cl.get("/blood/race").status_code == 503
    assert cl.get("/admin").status_code == 200


@needs
def test_the_program_can_be_loaded_by_ubuntu_22_04():
    raw = B.binary().read_bytes()
    assert b"GLIBC_ABI_DT_RELR" not in raw                                            # glibc 2.35 refuses it; vmos/blood/build.sh keeps it out
    assert max(tuple(map(int, v.split(b"."))) for v in re.findall(rb"GLIBC_(\d+\.\d+)", raw)) <= (2, 35)


def test_why_it_would_not_start_is_logged_and_not_shown(monkeypatch, tmp_path, capfd):
    (tmp_path / "bin").mkdir()
    f = tmp_path / "bin" / B.binary().name
    f.write_text("#!/bin/sh\necho the-inside-reason >&2\nexit 3\n")
    f.chmod(0o755)
    monkeypatch.setattr(B, "HERE", tmp_path)
    b = B.Blood()
    with pytest.raises(B.BloodDown) as e:
        b.ask("/")
    b.stop()
    assert "the-inside-reason" in capfd.readouterr().err and "inside" not in str(e.value)
