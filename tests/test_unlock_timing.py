"""Where the time goes when someone unlocks VMOS, and which pages are slow to answer. The unlock event in the activity log says how long the password check and the opening took, and a page that
takes longer than a few seconds to start answering is noted ("slow.request") with its address and how long, at most once a minute for the same address. Nothing about the person is in either."""
import time

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from vmos.api import create_app
from vmos.core import VMOS

H = {"X-VMOS": "1"}


@pytest.fixture
def app(cfg):
    core = VMOS(cfg)
    cl = TestClient(create_app(cfg, core))
    assert cl.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    return cl, core


def events(core, name):
    return [e for e in core.audit.read(500) if e.get("event") == name]


def test_the_unlock_event_says_how_long_the_check_and_the_opening_took(app):
    cl, core = app
    core.lock()
    assert cl.post("/api/unlock", json={"volume_password": VOL}, headers=H).status_code == 200
    e = events(core, "vault.unlock")[-1]
    assert isinstance(e["key_s"], (int, float)) and isinstance(e["open_s"], (int, float)) and 0 <= e["key_s"] < 60 and 0 <= e["open_s"] < 60
    assert e.get("step", "") in core.open_steps or e.get("step", "") == ""


def test_opening_notes_each_step_and_names_the_slowest(app):
    cl, core = app
    core.lock()
    core.unlock(VOL)
    assert {"index", "audit", "phone", "hub", "firewall", "vulnerabilities", "disk server"} <= set(core.open_steps)
    assert all(isinstance(v, float) and v >= 0 for v in core.open_steps.values())


def test_a_slow_page_is_noted_once_a_minute_and_a_fast_one_is_not(app, monkeypatch):
    cl, core = app
    core.cfg.slow_request_s = 0.2
    real = core.pending
    monkeypatch.setattr(core, "pending", lambda: (time.sleep(0.35), real())[1])
    assert cl.get("/api/pending", headers=H).status_code == 200
    got = events(core, "slow.request")
    assert len(got) == 1 and got[0]["path"] == "/api/pending" and 0.2 <= got[0]["secs"] < 5
    assert cl.get("/api/pending", headers=H).status_code == 200
    assert len(events(core, "slow.request")) == 1                                   # the same address again within a minute: not written again
    monkeypatch.setattr(core, "pending", real)
    assert cl.get("/api/pending", headers=H).status_code == 200
    assert len(events(core, "slow.request")) == 1


def test_a_page_asked_with_a_query_is_noted_without_the_query(app, monkeypatch):
    cl, core = app
    core.cfg.slow_request_s = 0.1
    real = core.pending
    monkeypatch.setattr(core, "pending", lambda: (time.sleep(0.2), real())[1])
    cl.get("/api/pending?token=secret-value-123", headers=H)
    got = events(core, "slow.request")
    assert got and "secret-value-123" not in str(got) and got[-1]["path"] == "/api/pending"
