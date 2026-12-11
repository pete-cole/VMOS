"""The phone app's door in the firewall: the plan is checked like any input, the nft text is built from checked data only, and what it says is exactly
"only these Tailscale addresses, on this port, on this interface"."""
import re
import shutil
import subprocess

import pytest

from vmos.crypto import PolicyError
from vmos.fw import phone as P
from vmos.fw.apply import Applier


def plan(*ips, **kw):
    return {"if": "tailscale0", "port": 8443, "devices": [{"id": f"p_{i:08x}", "ip": ip} for i, ip in enumerate(ips)], **kw}


def test_ruleset_names_each_phone_and_drops_everyone_else_on_the_port():
    t = P.ruleset(plan("100.101.102.103", "100.64.0.9"))
    assert "elements = { 100.101.102.103, 100.64.0.9 }" in t
    assert 'iifname "tailscale0" meta nfproto ipv4 tcp dport 8443 ip saddr != @phones4 counter drop' in t        # inbound
    assert 'oifname "tailscale0" meta nfproto ipv4 tcp sport 8443 ip daddr != @phones4 counter drop' in t        # outbound
    assert 'nfproto ipv6 tcp dport 8443' in t and 'nfproto ipv6 tcp sport 8443' in t
    assert "accept" not in t.replace("policy accept", "")                                                         # it only ever drops; it never opens anything
    assert t.startswith("add table inet vmos_phone\ndelete table inet vmos_phone\ntable inet vmos_phone {")


def test_no_phones_is_a_complete_lockdown_not_an_open_door():
    t = P.ruleset(plan())
    assert "elements" not in t and "ip saddr != @phones4" in t


def test_plan_is_checked_like_any_other_input():
    for bad in ({"devices": [{"id": "p_1", "ip": "8.8.8.8"}]}, {"devices": [{"id": "p_1", "ip": "100.64.0.1; flush ruleset"}]}, {"devices": [{"id": "x y", "ip": "100.64.0.1"}]},
                {"if": 'tailscale0" drop', "devices": []}, {"if": "a" * 16, "devices": []}, {"port": 70000, "devices": []}, {"port": "x", "devices": []}, "nope", {"devices": [{"id": "p_1", "ip": "100.128.0.1"}]},
                {"devices": [{"id": "p_1", "ip": "fd7a:115c:a1e0::1"}]}):
        with pytest.raises(PolicyError):
            P.check(bad)
    assert P.check({"devices": [{"id": "p_1", "ip": "100.64.0.1"}, {"id": "p_2", "ip": "100.64.0.1"}]})["devices"] == [{"id": "p_1", "ip": "100.64.0.1"}]      # the same address twice counts once
    assert P.check({"devices": []}, 9000)["port"] == 9000
    with pytest.raises(PolicyError):
        P.check({"devices": [{"id": f"p_{i}", "ip": f"100.64.{i // 250}.{i % 250 + 1}"} for i in range(60)]})


@pytest.mark.skipif(not shutil.which("nft"), reason="needs nft")
def test_nft_accepts_the_text():
    for p in (plan(), plan("100.101.102.103"), plan("100.64.0.1", "100.127.255.254", port=443, **{"if": "ts0"}), {**plan("100.101.102.103"), "enrolling": ["100.101.102.104", "100.101.102.105"]}, {**plan(), "enrolling": ["100.101.102.104"]}):
        r = subprocess.run(["nft", "-c", "-f", "-"], input=P.ruleset(p), text=True, capture_output=True)
        if r.returncode and re.search(r"not permitted|permission denied|netlink", r.stderr, re.I):
            pytest.skip("no permission to check rules here")
        assert r.returncode == 0, r.stderr


class Rec:
    def __init__(self):
        self.calls = []

    def __call__(self, args, inp=None, check=True, **kw):
        self.calls.append((list(args), inp))
        return subprocess.CompletedProcess(args, 0, "", "")


def test_helper_applies_the_table_and_removes_it_when_told_nothing(tmp_path):
    rec = Rec()
    a = Applier(tmp_path / "in", tmp_path / "run", run=rec, systemd=False)
    assert a.phone(plan("100.101.102.103"), 8443) == {"devices": 1}
    kinds = [(c[0][:3], "100.101.102.103" in (c[1] or "")) for c in rec.calls]
    assert kinds == [(["nft", "-c", "-f"], True), (["nft", "-f", "-"], True)]                  # checked first, then loaded
    rec.calls.clear()
    assert a.phone(None, 8443) == {"devices": 0}
    assert rec.calls[0][1] == P.remove_text()


def test_helper_without_any_wishes_locks_the_door(tmp_path, monkeypatch):
    """Before VMOS has ever been unlocked after a start there is no desired.json: the phone door must be shut, not absent."""
    rec = Rec()
    a = Applier(tmp_path / "in", tmp_path / "run", run=rec, systemd=False)
    seen = {}
    monkeypatch.setattr(a, "bridges", lambda b: None)
    monkeypatch.setattr(a, "firewall", lambda b: None)
    monkeypatch.setattr(a, "dns", lambda b, d: None)
    monkeypatch.setattr(a, "filters", lambda b, d: None)
    monkeypatch.setattr(a, "threat", lambda b: {})
    monkeypatch.setattr(a, "vpn", lambda b, k: {})
    orig = a.phone
    monkeypatch.setattr(a, "phone", lambda p, port: seen.setdefault("plan", p) and orig(p, port))
    r = a.apply()
    assert r["ok"], r
    assert seen["plan"] == {"if": "tailscale0", "port": 8443, "devices": [], "enrolling": []}


def test_install_window_addresses_are_checked_and_join_the_same_set():
    from vmos.fw import phone as P
    ok_ = P.check({"if": "tailscale0", "port": 8443, "devices": [{"id": "p_1", "ip": "100.100.0.1"}], "enrolling": ["100.100.0.2", "100.100.0.1", "100.100.0.2"]})
    assert ok_["enrolling"] == ["100.100.0.2"]                                       # an address that already has its own rule, or is listed twice, is not repeated
    assert P.check({"devices": []})["enrolling"] == []
    for bad in (["192.168.1.5"], ["not-an-ip"], ["100.100.0.1; drop"], ["fd7a:115c:a1e0::1"]):
        with pytest.raises(PolicyError):
            P.check({"devices": [], "enrolling": bad})
    with pytest.raises(PolicyError):
        P.check({"devices": [], "enrolling": [f"100.100.1.{i}" for i in range(1, 30)]})
    text = P.ruleset({"devices": [{"id": "p_1", "ip": "100.100.0.1"}], "enrolling": ["100.100.0.2"]})
    assert "elements = { 100.100.0.1, 100.100.0.2 }" in text
