"""The Public Preview's limited admin console: it sees and works on the one machine the administrator gave it, can look at the settings pages but not change them, never needs the admin
password for the short list of actions that are its, and cannot touch the administrator's phones, delete its machine, or seal it to itself. The program is real; only the hypervisor is
pretend."""
import pytest

from conftest import ADM
from test_previewer import H, PW, join, visitor, web, world            # noqa: F401
from vmos import previewgate
from vmos.crypto import PolicyError
from vmos.previewer import NOT_ALLOWED, PREVIEW_CTX


@pytest.fixture
def pv(web, world):
    """The administrator's client, a visitor who joined by e-mail and is signed in, the one machine the administrator gave it, and the core."""
    c, app = web
    core, _ = world
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    assert c.post("/api/dev/preview/on", json={"role": "user"}).status_code == 200
    mid = core.create_vm("Shared demo", 0.02, 512, 1)["id"]
    core.give_to_preview(mid, ADM)
    v = visitor(app)
    join(core, "visitor@example.com", PW)
    assert v.post("/api/portal/login", json={"name": "visitor@example.com", "password": PW}).status_code == 200
    return c, v, core, mid


def test_it_sees_only_its_given_machine_and_the_administrator_sees_them_all(pv):
    c, v, core, mid = pv
    other = core.create_vm("Accounts desk", 0.02, 512, 1)["id"]
    core.create_vm("Design studio", 0.02, 512, 1)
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


def test_it_can_start_and_look_into_its_given_machine_but_never_delete_it(pv):
    c, v, core, mid = pv
    assert v.post(f"/api/vms/{mid}/open", json={}).status_code == 200
    assert core.is_running(mid)
    assert v.get(f"/api/vms/{mid}/snapshots").status_code == 200
    r = v.post(f"/api/vms/{mid}/delete", json={"admin_password": ""})
    assert r.status_code == 400 and r.json()["error"] == NOT_ALLOWED                    # a machine the administrator gave it is never its to delete
    assert core.index.vm(mid)                                                           # still there


def test_it_cannot_make_a_machine_of_its_own_at_all(pv):
    c, v, core, mid = pv
    r = v.post("/api/vms", json={"name": "Mine", "size_gb": 0.02, "mem_mb": 512, "cpus": 1})
    assert r.status_code == 403 and r.json()["detail"] == NOT_ALLOWED
    assert core.previewer.made() == []                                                  # every visitor shares the one machine it was given


def test_the_given_machine_cannot_be_assigned_to_anybody_and_is_on_its_portal_already(pv):
    c, v, core, mid = pv
    alice = core.create_user("alice", "Alice-Pass-2026!x", "user", ADM)["id"]
    uid = next(iter(core.previewer.members()))                                          # the signed-in visitor's own account
    r = v.post(f"/api/vms/{mid}/assign", json={"user": alice, "admin_password": ""})
    assert r.status_code == 403 and r.json()["detail"] == NOT_ALLOWED                    # refused before it is even tried: it may never give a machine to somebody else
    r = v.post(f"/api/vms/{mid}/assign", json={"user": uid, "admin_password": ""})
    assert r.status_code == 400 and r.json()["error"] == NOT_ALLOWED                     # and a machine the administrator gave it can never be sealed to itself either
    assert mid in [m["id"] for m in v.get("/api/portal/me").json()["machines"]]          # it is on the landing page already, with no assignment needed
    assert not core.accounts.keyed(mid)                                                  # still the administrator's: never sealed to the visitor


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
    c, v, core, mid = pv
    core.create_user("alice", "Alice-Pass-2026!x", "user", ADM)
    assert "alice" in c.get("/api/fw/vpn").json()["people"][0]["name"]
    assert v.get("/api/fw/vpn").json()["people"] == [] and v.get("/api/fw").json()["people"] == []
    assert v.get("/api/pending").json() == {"items": []}
    j = v.get("/api/journey").json()
    assert j["machine"] is True and j["backup"] is False                                # it has the one machine it was given, but never a backup of its own
    assert [m["vid"] for m in v.get("/api/vuln").json()["machines"]] == [mid]            # only its own given machine, never anybody else's


def _phone(did, **kw):
    return {"id": did, "name": did, "label": "x", "created": 1, "install": "i" * 36, "revoked": False, "ip": "", "app": "tailscale", "auth": True, **kw}


def test_the_phone_app_is_closed_to_it_altogether(pv):
    c, v, core, mid = pv
    ph = core.phone
    ph.st["devices"]["p_admin"] = _phone("p_admin")
    ph.st["devices"]["p_mine"] = _phone("p_mine", owner="preview")
    assert v.get("/api/app").status_code == 403                                             # it cannot even look at the page's data
    for path in ("invite", "invite/i_1/cancel", "device/p_mine/remove", "device/p_mine/bind", "device/p_admin/remove", "enable", "security", "public", "tailscale/login"):
        r = v.post("/api/app/" + path, json={"on": True, "label": "x", "admin_password": ""})
        assert r.status_code == 403 and r.json()["detail"] == NOT_ALLOWED, path
    tok = PREVIEW_CTX.set(True)                                                             # and the service refuses by itself, if a route were ever missed
    try:
        for call in (lambda: ph.new_invite("x", ""), lambda: ph._own_only(ph.st["devices"]["p_mine"])):
            with pytest.raises(Exception, match="Not Allowed"):
                call()
    finally:
        PREVIEW_CTX.reset(tok)
    assert c.get("/api/app").status_code == 200                                             # the administrator keeps it


def test_a_phone_or_code_a_visitor_made_before_is_refused_and_cleared_away(pv):
    from vmos.phoneapp.service import PhoneError, _h
    c, v, core, mid = pv
    ph = core.phone
    ph.st["enabled"] = True
    ph.st["devices"]["p_admin"] = _phone("p_admin")
    ph.st["devices"]["p_0000aaaa"] = _phone("p_0000aaaa", owner="preview")
    ph.st["invites"]["i_1"] = {"id": "i_1", "hash": _h("tok"), "label": "x", "created": ph.now(), "expires": ph.now() + 600, "state": "waiting", "install": "k", "host": "h", "device": "", "app": "tailscale", "owner": "preview"}
    with pytest.raises(PhoneError):
        ph.landing("tok")
    with pytest.raises(PhoneError):
        ph.challenge({"device": "p_0000aaaa"}, "100.64.0.9")
    core.previewer.tick()
    assert ph.st["invites"]["i_1"]["state"] == "revoked" and not ph.has_owned("preview")
    assert not ph.st["devices"]["p_admin"]["revoked"]                                        # the administrator's phone is untouched


def test_revert_deletes_its_phones_but_leaves_a_given_machine_alone(pv):
    c, v, core, mid = pv
    core.phone.st["devices"]["p_mine"] = {"id": "p_mine", "name": "Visitor phone", "label": "x", "created": 2, "install": "j" * 36, "revoked": False, "ip": "", "app": "tailscale", "auth": True, "owner": "preview"}
    assert c.post("/api/dev/preview/revert", json={"approved": True}).status_code == 200
    assert core.index.vm(mid)                                                            # a machine the administrator gave it is left alone
    assert core.phone.st["devices"]["p_mine"]["revoked"]
    assert v.get("/api/vms").status_code == 401                                          # and its sign-in is over


def test_turning_it_off_ends_its_console(pv):
    c, v, core, mid = pv
    assert v.get("/api/vms").status_code == 200
    assert c.post("/api/dev/preview/off", json={}).status_code == 200
    assert v.get("/api/vms").status_code == 401


def test_the_gate_lets_nothing_through_that_is_not_listed(pv):
    c, v, core, mid = pv
    class P:
        def owns(self, vid): return vid == "mine"
    assert previewgate.decide("GET", "/api/vms/mine/snapshots", {}, P()) and not previewgate.decide("GET", "/api/vms/theirs/snapshots", {}, P())
    for m, p in (("POST", "/api/users"), ("DELETE", "/api/vms/mine/assign"), ("POST", "/api/vms/mine/recover"), ("GET", "/api/audit"), ("POST", "/api/dev/anything"), ("GET", "/api/unknown")):
        assert not previewgate.decide(m, p, {}, P()), (m, p)


def test_restore_points_and_files_work_on_its_given_machine_but_never_an_override_rotate(pv):
    c, v, core, mid = pv
    r = v.post(f"/api/vms/{mid}/snapshots", json={"label": "before"})
    assert r.status_code == 200, r.text
    snaps = v.get(f"/api/vms/{mid}/snapshots").json()
    sid = (snaps["snapshots"] if isinstance(snaps, dict) else snaps)[0]["id"]
    r = v.post(f"/api/vms/{mid}/snapshots/{sid}/protect", json={"admin_password": ""})        # protecting signs with the administrator's password itself: not for it
    assert r.status_code == 403 and r.json()["detail"] == NOT_ALLOWED
    r = v.post(f"/api/vms/{mid}/snapshots/override", json={"admin_password": ""})
    assert r.status_code == 400 and r.json()["error"] == NOT_ALLOWED                    # a machine the administrator gave it never has its restore points force-rotated from here
    assert v.get(f"/api/vms/{mid}/fs").status_code in (200, 400, 409)                       # allowed (the disk may have no file system yet), never "Not Allowed"
    other = core.create_vm("Not mine", 0.02, 512, 1)["id"]
    for path in (f"/api/vms/{other}/snapshots", f"/api/vms/{other}/snapshots/override"):
        r = v.request("POST" if path.endswith("override") else "GET", path, json={"admin_password": ""})
        assert r.status_code == 403 and r.json()["detail"] == NOT_ALLOWED, path


def test_the_network_it_sees_is_made_up_and_holds_only_its_given_machine(pv):
    import json
    import re
    c, v, core, mid = pv
    core.create_vm("Accounts desk", 0.02, 512, 1)
    real = c.get("/api/fw").text
    seen = v.get("/api/fw").text
    ip = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])")
    for addr in {a for a in ip.findall(real) if not a.startswith(("0.", "127.", "255."))}:
        assert addr not in seen, addr                                                       # the real addresses of the administrator's network are not shown
    zones = v.get("/api/fw").json()["overview"]["zones"]
    assert {m["vid"] for z in zones for m in z["machines"]} <= {mid}                         # only its own machine is listed in the zones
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
