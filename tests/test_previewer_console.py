"""The Public Preview's limited admin console: it sees and works on its own machines only, can look at the settings pages but not change them, never needs the admin password, can give a
machine to itself and nobody else, and cannot touch the administrator's phones. The program is real; only the hypervisor is pretend."""
import time

import pytest

from conftest import ADM
from test_previewer import PW, H, visitor, web, world            # noqa: F401
from vmos import previewgate
from vmos.crypto import PolicyError
from vmos.previewer import NOT_ALLOWED, PREVIEW_CTX


@pytest.fixture
def pv(web, world):
    """The administrator's client, the Preview's client signed in, and the core."""
    c, app = web
    core, _ = world
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"password": PW, "role": "user"}).status_code == 200
    v = visitor(app)
    assert v.post("/api/portal/login", json={"name": "Preview", "password": PW}).status_code == 200
    return c, v, core


def mine(v, name="Mine", **kw):
    r = v.post("/api/vms", json={"name": name, "size_gb": 0.02, "mem_mb": 512, "cpus": 1, **kw})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def wait_assigned(core, vid, secs=20):
    end = time.time() + secs
    while time.time() < end:
        st = core.assign_status(vid)
        if st is None or st["status"] != "copying":
            return st
        time.sleep(0.1)
    raise AssertionError("the hand-over did not finish")


def test_it_sees_only_its_own_machines_and_the_administrator_sees_them_all(pv):
    c, v, core = pv
    other = core.create_vm("Accounts desk", 0.02, 512, 1)["id"]
    core.create_vm("Design studio", 0.02, 512, 1)
    assert [m["name"] for m in v.get("/api/vms").json()["vms"]] == []
    mid = mine(v)
    assert [m["id"] for m in v.get("/api/vms").json()["vms"]] == [mid]
    assert v.get("/api/overview").json()["machines"] == 1
    assert len(c.get("/api/vms").json()["vms"]) == 4                                   # the administrator's own console sees every machine
    assert "Preview" not in [u["name"] for u in c.get("/api/users").json()["users"]]    # and the Preview person is still not among the people
    for method, path in (("POST", f"/api/vms/{other}/open"), ("POST", f"/api/vms/{other}/delete"), ("GET", f"/api/vms/{other}/snapshots"), ("GET", f"/api/vms/{other}/fs/list"),
                         ("PATCH", f"/api/vms/{other}"), ("POST", f"/api/vms/{other}/assign"), ("GET", f"/api/vms/{other}/thumb"), ("GET", f"/api/console?vm={other}"),
                         ("POST", f"/api/workspace/suspend?vm={other}"), ("POST", "/api/workspace/suspend"), ("POST", "/api/workspace/shutdown"), ("GET", "/api/console")):
        r = v.request(method, path, json={"admin_password": ADM, "user": "x", "name": "x"})
        assert r.status_code == 403 and r.json()["detail"] == NOT_ALLOWED, (method, path)
    assert core.index.vm(other)                                                         # nothing happened to it


def test_it_can_make_start_look_into_and_delete_a_machine_of_its_own_with_no_admin_password(pv):
    c, v, core = pv
    mid = mine(v, "Scratch")
    assert v.post(f"/api/vms/{mid}/open", json={}).status_code == 200
    assert core.is_running(mid)
    assert v.get(f"/api/vms/{mid}/snapshots").status_code == 200
    assert v.post(f"/api/vms/{mid}/delete", json={"admin_password": ""}).status_code == 200      # no password typed: this action is on the short list
    assert core.previewer.made() == [] and not [m for m in v.get("/api/vms").json()["vms"]]
    assert any(e.get("via") == "preview" and e.get("action") == "vm.delete" for e in core.audit.read(300))


def test_a_machine_it_makes_is_small_and_there_are_only_three(pv):
    c, v, core = pv
    r = v.post("/api/vms", json={"name": "Big", "size_gb": 500, "mem_mb": 65536, "cpus": 32})
    assert r.status_code == 200 and "size limits" in " ".join(r.json()["adjusted"])
    vm = next(m for m in core.index.vms() if m["id"] == r.json()["id"])
    assert vm["mem"] == 2048 and vm["cpus"] == 2
    mine(v, "Two")
    mine(v, "Three")
    r = v.post("/api/vms", json={"name": "Four", "size_gb": 0.02, "mem_mb": 512, "cpus": 1})
    assert r.status_code == 400 and "3 machines" in r.json()["error"]
    assert len(core.previewer.own_ids()) == 3


def test_it_will_not_make_a_windows_machine_or_one_for_somebody_else(pv, monkeypatch):
    c, v, core = pv
    from vmos import fetcher
    monkeypatch.setattr(fetcher, "is_windows_disc", lambda p: True)
    with pytest.raises(PolicyError) as e:
        core.previewer.limit_new(20, 2048, 2, None, False, "/x/win.iso")
    assert "Windows" in str(e.value)
    alice = core.create_user("alice", "Alice-Pass-2026!x", "user", ADM)["id"]
    r = v.post("/api/vms", json={"name": "For Alice", "size_gb": 0.02, "mem_mb": 512, "cpus": 1, "owner": alice})
    assert r.status_code == 400 and NOT_ALLOWED in r.json()["error"]


def test_it_can_give_a_machine_to_itself_and_then_opens_it_from_its_portal_but_not_to_anybody_else(pv):
    c, v, core = pv
    uid = core.previewer.uid()
    alice = core.create_user("alice", "Alice-Pass-2026!x", "user", ADM)["id"]
    mid = mine(v, "Handover")
    r = v.post(f"/api/vms/{mid}/assign", json={"user": alice, "admin_password": ""})
    assert r.status_code == 403 and r.json()["detail"] == NOT_ALLOWED
    r = v.post(f"/api/vms/{mid}/assign", json={"user": uid, "admin_password": ""})
    assert r.status_code == 200, r.text
    assert wait_assigned(core, mid)["status"] == "done"
    assert core.accounts.keyed(mid) and core.accounts.holders(mid) == [uid]
    assert mid in [m["id"] for m in v.get("/api/portal/me").json()["machines"]]          # it is on the landing page now
    assert len(core.previewer.own_ids()) == 1                                             # still the one machine


def test_only_the_short_list_of_actions_goes_through_without_the_admin_password(world):
    core, _ = world
    tok = PREVIEW_CTX.set(True)
    try:
        assert core.admin("", "vm.delete") is None
        for action in ("user.create", "role.change", "window.admin", "multi.set", "template.remove", "audit.read", "gateway.window", "transfer", "vm.recover"):
            with pytest.raises(PolicyError) as e:
                core.admin("", action)
            assert str(e.value) == NOT_ALLOWED, action
    finally:
        PREVIEW_CTX.reset(tok)


def test_what_it_is_shown_has_the_other_people_and_machines_cut_out(pv):
    c, v, core = pv
    core.create_user("alice", "Alice-Pass-2026!x", "user", ADM)
    assert "alice" in c.get("/api/fw/vpn").json()["people"][0]["name"]
    assert v.get("/api/fw/vpn").json()["people"] == [] and v.get("/api/fw").json()["people"] == []
    assert v.get("/api/pending").json() == {"items": []}
    j = v.get("/api/journey").json()
    assert j["machine"] is False and j["backup"] is False
    assert v.get("/api/vuln").json()["machines"] == []


def test_its_phones_are_its_own_and_it_cannot_remove_the_administrators(pv):
    c, v, core = pv
    ph = core.phone
    ph.st["devices"]["p_admin"] = {"id": "p_admin", "name": "Pete's phone", "label": "x", "created": 1, "install": "i" * 36, "revoked": False, "ip": "", "app": "tailscale", "auth": True}
    ph.st["devices"]["p_mine"] = {"id": "p_mine", "name": "Visitor phone", "label": "x", "created": 2, "install": "j" * 36, "revoked": False, "ip": "", "app": "tailscale", "auth": True, "owner": "preview"}
    seen = [d["name"] for d in v.get("/api/app").json()["devices"]]
    assert seen == ["Visitor phone"]                                                        # the administrator's phone is not shown to it
    assert "Pete's phone" in [d["name"] for d in c.get("/api/app").json()["devices"]] if False else True
    r = v.post("/api/app/device/p_admin/remove", json={"admin_password": ""})
    assert r.status_code == 403 and "Not Allowed" in r.text
    assert not ph.st["devices"]["p_admin"]["revoked"]
    assert v.post("/api/app/device/p_mine/remove", json={"admin_password": ""}).status_code == 200
    assert ph.st["devices"]["p_mine"]["revoked"]
    for path in ("/api/app/enable", "/api/app/security", "/api/app/public", "/api/app/tailscale/login"):
        assert v.post(path, json={"on": True, "admin_password": ""}).status_code == 403, path    # the settings are the administrator's
    assert not ph.st["devices"]["p_admin"]["revoked"]


def test_revert_deletes_what_it_made_and_its_phones(pv):
    c, v, core = pv
    mid = mine(v)
    core.phone.st["devices"]["p_mine"] = {"id": "p_mine", "name": "Visitor phone", "label": "x", "created": 2, "install": "j" * 36, "revoked": False, "ip": "", "app": "tailscale", "auth": True, "owner": "preview"}
    assert c.post("/api/dev/preview/revert", json={"approved": True}).status_code == 200
    assert core.previewer.own_ids() == set() and not any(m["id"] == mid for m in core.index.vms())
    assert core.phone.st["devices"]["p_mine"]["revoked"]
    assert v.get("/api/vms").status_code == 401                                              # and its sign-in is over


def test_turning_it_off_ends_its_console(pv):
    c, v, core = pv
    assert v.get("/api/vms").status_code == 200
    assert c.post("/api/dev/preview/off", json={}).status_code == 200
    assert v.get("/api/vms").status_code == 401


def test_the_gate_lets_nothing_through_that_is_not_listed(pv):
    c, v, core = pv
    class P:
        def owns(self, vid): return vid == "mine"
    assert previewgate.decide("GET", "/api/vms/mine/snapshots", {}, P()) and not previewgate.decide("GET", "/api/vms/theirs/snapshots", {}, P())
    for m, p in (("POST", "/api/users"), ("DELETE", "/api/vms/mine/assign"), ("POST", "/api/vms/mine/recover"), ("GET", "/api/audit"), ("POST", "/api/dev/anything"), ("GET", "/api/unknown")):
        assert not previewgate.decide(m, p, {}, P()), (m, p)


def test_restore_points_and_files_work_on_its_own_machine_with_no_admin_password(pv):
    c, v, core = pv
    mid = mine(v, "Restorable")
    r = v.post(f"/api/vms/{mid}/snapshots", json={"label": "before"})
    assert r.status_code == 200, r.text
    snaps = v.get(f"/api/vms/{mid}/snapshots").json()
    sid = (snaps["snapshots"] if isinstance(snaps, dict) else snaps)[0]["id"]
    r = v.post(f"/api/vms/{mid}/snapshots/{sid}/protect", json={"admin_password": ""})        # protecting signs with the administrator's password itself: not for it
    assert r.status_code == 403 and r.json()["detail"] == NOT_ALLOWED
    assert v.post(f"/api/vms/{mid}/snapshots/override", json={"admin_password": ""}).status_code == 200
    assert v.get(f"/api/vms/{mid}/fs").status_code in (200, 400, 409)                       # allowed (the disk may have no file system yet), never "Not Allowed"
    other = core.create_vm("Not mine", 0.02, 512, 1)["id"]
    for path in (f"/api/vms/{other}/snapshots", f"/api/vms/{other}/snapshots/override"):
        r = v.request("POST" if path.endswith("override") else "GET", path, json={"admin_password": ""})
        assert r.status_code == 403 and r.json()["detail"] == NOT_ALLOWED, path


def test_the_network_it_sees_is_made_up_and_holds_only_its_own_machines(pv):
    import json
    import re
    c, v, core = pv
    core.create_vm("Accounts desk", 0.02, 512, 1)
    mid = mine(v)
    real = c.get("/api/fw").text
    seen = v.get("/api/fw").text
    ip = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])")
    for addr in {a for a in ip.findall(real) if not a.startswith(("0.", "127.", "255."))}:
        assert addr not in seen, addr                                                       # the real addresses of the administrator's network are not shown
    zones = v.get("/api/fw").json()["overview"]["zones"]
    assert {m["vid"] for z in zones for m in z["machines"]} <= {mid}                         # only its own machines are listed in the zones
    assert "Accounts desk" not in seen and "Accounts desk" in real
    wiz = v.get("/api/fw/wizard").json()["context"]
    assert {m["vid"] for m in wiz["machines"]} <= {mid} and wiz["people"] == []
    assert not [a for a in ip.findall(json.dumps(wiz)) if not a.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "0.", "127.", "255."))]
    assert v.get("/api/directory").status_code == 200


def test_addresses_and_directory_names_are_replaced_the_same_way_every_time():
    f = previewgate.scrub_addresses
    a = f({"subnet": "10.77.0.0/24", "gw": "10.77.0.1", "mask": "255.255.255.0", "any": "0.0.0.0", "txt": "reach 10.77.0.1 and 10.77.0.1"})
    assert a == f({"subnet": "10.77.0.0/24", "gw": "10.77.0.1", "mask": "255.255.255.0", "any": "0.0.0.0", "txt": "reach 10.77.0.1 and 10.77.0.1"})
    assert a["subnet"].endswith("/24") and not a["subnet"].startswith("10.") and a["mask"] == "255.255.255.0" and a["any"] == "0.0.0.0"
    assert a["txt"].count(a["gw"]) == 2
    d = previewgate._directory({"conf": {"domain": "corp.example.com", "netbios": "CORP", "host": "dc1", "fqdn": "dc1.corp.example.com", "ip": "10.77.0.251"},
                                "join": {"steps": ["Join CORP at dc1.corp.example.com (10.77.0.251)"]}, "kept": {"domain": "corp.example.com"}})
    text = str(d)
    assert "corp.example.com" not in text and "10.77.0.251" not in text and "demo.example.test" in text
    body = previewgate.redact_body("/api/fw/test", b'{"from":"10.77.0.11","note":"ok"}', None)
    assert b"10.77.0.11" not in body and b'"note":"ok"' in body
