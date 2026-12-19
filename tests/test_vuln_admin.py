"""Ignoring, settings, notifications, the web API and the small building blocks (plan, store, notifier)."""
import json
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import vulnkit as K
from conftest import ADM
from vmos.vault import AuthError
from vmos.vuln import notify as N, plan as P
from vmos.vuln.service import HOST, VulnError
from vmos.vuln.store import Store
from vulnkit import H


def checked(lab, awake=True):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))
    return a


# ------------------------------------------------------------------------------------------------------------ ignoring
def test_a_weakness_can_be_set_aside_for_one_machine_for_a_while_and_comes_back_by_itself(lab):
    a = checked(lab)
    assert lab.svc.summary()["cves"] == 2
    with pytest.raises(AuthError):
        lab.svc.ignore("wrong-Admin-1!zz", "CVE-2024-0002", a)
    lab.svc.ignore(ADM, "CVE-2024-0002", a, days=7, reason="Not reachable from outside\n(firewalled)")
    g = next(g for g in lab.svc.groups() if g["cve"] == "CVE-2024-0002")
    m = next(m for m in g["machines"] if m["vid"] == a)
    assert m["state"] == "ignored" and m["ignore"]["reason"] == "Not reachable from outside (firewalled)" and m["ignore"]["until"] > lab.clock() and m["ignore"]["vid"] == a
    assert g["ignored"] == 1 and g["open"] == 1                                                                 # the server itself is still open
    assert lab.svc.summary()["cves"] == 2
    row = next(r for r in lab.svc.machines() if r["vid"] == a)
    assert sum(row["sev"].values()) == 1                                                                        # Alpha now has only the openssl problem
    lab.clock.advance(8 * 86400)
    g = next(g for g in lab.svc.groups() if g["cve"] == "CVE-2024-0002")
    assert next(m for m in g["machines"] if m["vid"] == a)["state"] == "open"                                   # the pause ran out


def test_ignoring_everywhere_needs_no_machine_and_unignore_restores_it(lab):
    a = checked(lab)
    lab.svc.ignore(ADM, "CVE-2024-0001")
    g = next(g for g in lab.svc.groups() if g["cve"] == "CVE-2024-0001")
    assert {m["state"] for m in g["machines"]} == {"ignored"} and g["open"] == 0
    assert lab.svc.plan_preview([a])["machines"][0]["plan"]["debs"] == []
    assert lab.svc.summary()["fixable"] == 0
    lab.svc.unignore(ADM, "CVE-2024-0001")
    g = next(g for g in lab.svc.groups() if g["cve"] == "CVE-2024-0001")
    assert g["open"] == 2 and lab.svc.plan_preview([a])["machines"][0]["plan"]["debs"] == ["libssl3", "openssl"]


def test_ignore_refuses_nonsense(lab):
    a = checked(lab)
    for bad in ("", "cve-2024-1", "CVE-2024-0001; drop", "CVE-24-1234", None):
        with pytest.raises(VulnError, match="not a CVE"):
            lab.svc.ignore(ADM, bad, a)
    with pytest.raises(KeyError):
        lab.svc.ignore(ADM, "CVE-2024-0001", "nosuchmachine")
    for d in (-1, 4000, True, 1.5, "7"):
        with pytest.raises(VulnError, match="how many days"):
            lab.svc.ignore(ADM, "CVE-2024-0001", a, days=d)
    assert lab.svc._get("ignores", []) == []
    lab.svc.ignore(ADM, "CVE-2024-0001", HOST)                                                                  # the server itself can be named too
    assert len(lab.svc._get("ignores", [])) == 1
    lab.svc.ignore(ADM, "CVE-2024-0001", HOST, reason="again")
    assert len(lab.svc._get("ignores", [])) == 1                                                                # replaced, not duplicated


def test_an_ignored_weakness_is_not_patched(lab):
    a = checked(lab)
    lab.svc.ignore(ADM, "CVE-2024-0001", a)
    with pytest.raises(VulnError, match="nothing to patch"):
        lab.svc.patch(ADM, [a])
    assert lab.rt.machines[a].pkgs["openssl"]["v"] == "3.0.2-0ubuntu1.12"


# ------------------------------------------------------------------------------------------------------------ settings
def test_settings_need_the_password_and_the_nvd_key_is_never_shown_again(lab):
    key = "0123456789abcdef-0123456789abcdef"
    with pytest.raises(AuthError):
        lab.svc.save_settings("wrong-Admin-1!zz", {"hour": 4})
    assert lab.svc.settings()["hour"] == 3
    out = lab.svc.save_settings(ADM, {"hour": 4, "nvd_key": key, "min_notify": "high", "daily": True, "restart_after": False, "restore_point": False})
    assert out["hour"] == 4 and out["nvd_key_set"] is True and "nvd_key" not in out and out["min_notify"] == "high" and "rolling" not in out
    for blob in (json.dumps(lab.svc.public_settings()), json.dumps(lab.svc.overview(), default=str), json.dumps(lab.cl.get("/api/vuln", headers=H).json()), json.dumps(lab.cl.get("/api/vuln/summary", headers=H).json())):
        assert key not in blob
    assert lab.svc.settings()["nvd_key"] == key                                                                 # kept for use
    lab.svc.save_settings(ADM, {"hour": 5})
    assert lab.svc.settings()["nvd_key"] == key                                                                 # an unrelated change does not lose it
    lab.svc.save_settings(ADM, {"clear_nvd_key": True})
    assert lab.svc.settings()["nvd_key"] == "" and lab.svc.public_settings()["nvd_key_set"] is False
    for bad in ("short", "has space in it 0123456789abcdef", "x" * 90, "key;rm -rf /0123456789abcdef"):
        with pytest.raises(VulnError, match="NVD API key"):
            lab.svc.save_settings(ADM, {"nvd_key": bad})
    ev = [e for e in lab.core.audit.read(80) if e["event"] == "vuln.settings"]
    assert ev and all(key not in json.dumps(e) for e in ev)                                                     # never written to the activity log either


def test_settings_refuse_odd_values_and_change_nothing(lab):
    before = lab.svc.settings()
    for raw in ({"hour": 24}, {"hour": -1}, {"hour": True}, {"hour": "3"}, {"min_notify": "urgent"}, {"aliases": "x"}, {"aliases": [{"match": "", "vendor": "a", "product": "b"}]},
                {"aliases": [{"match": "x", "vendor": "a b", "product": "c"}]}, {"aliases": [5]}, {"email": {"on": True, "host": "bad host!", "to": ["a@example.org"]}},
                {"email": {"on": True, "host": "mail.example.org", "to": []}}, {"email": {"host": "m.example.org", "port": 70000}}, {"email": {"host": "m.example.org", "security": "plain"}},
                {"email": {"host": "m.example.org", "to": ["not an address"]}}, {"hook": {"on": True, "url": "ftp://x"}}, {"hook": {"on": True, "url": ""}}):
        with pytest.raises((VulnError, ValueError)):
            lab.svc.save_settings(ADM, raw)
    assert lab.svc.settings() == before


def test_the_mail_password_is_kept_but_never_returned(lab):
    mail = {"on": True, "host": "mail.example.org", "port": 587, "security": "starttls", "user": "vmos", "password": "S3cret-mail-pw", "to": ["admin@example.org"], "from": "vmos@example.org"}
    pub = lab.svc.save_settings(ADM, {"email": mail})
    assert pub["email"]["password_set"] is True and "password" not in pub["email"] and "S3cret-mail-pw" not in json.dumps(pub)
    lab.svc.save_settings(ADM, {"email": dict(mail, password="")})
    assert lab.svc.settings()["email"]["password"] == "S3cret-mail-pw"                                           # blank = keep
    lab.svc.save_settings(ADM, {"email": dict(mail, password="", clear_password=True)})
    assert lab.svc.settings()["email"]["password"] == ""


def test_software_names_can_be_taught_and_are_then_looked_up(lab):
    sim = K.SimWindows()
    sim.extra_apps = {"Some Unknown Tool": "1.0"}
    w = lab.machine("Web", sim)
    lab.open(w)
    lab.run(lambda: lab.svc.check("awake"))
    assert not any("acme" in u for u, *_ in lab.http.calls)
    lab.svc.save_settings(ADM, {"aliases": [{"match": "Some Unknown Tool", "vendor": "acme", "product": "unknown_tool"}]})
    assert lab.svc.public_settings()["aliases"] == [{"match": "some unknown tool", "vendor": "acme", "product": "unknown_tool"}]
    lab.run(lambda: lab.svc.check("awake"))
    assert any("cpe:2.3:a:acme:unknown_tool" in u for u, *_ in lab.http.calls)


# ------------------------------------------------------------------------------------------------------------ notes
def test_notifications_can_be_marked_read_one_by_one_or_all_at_once(lab):
    checked(lab)
    lab.http.st["hits"]["bash"] = ["USN-9001-1"]
    lab.http.st["records"]["USN-9001-1"] = K.usn("USN-9001-1", "CVE-2024-9001", "bash", "5.1-6ubuntu1.2")
    lab.clock.advance(86400)
    lab.run(lambda: lab.svc.check("awake"))
    notes = lab.svc._get("notes", [])
    assert len(notes) == 2 and lab.svc.summary()["unread"] == 2
    assert lab.svc.notes_read([notes[0]["id"]]) == {"unread": 1}
    assert lab.svc.notes_read(["nosuch"]) == {"unread": 1}
    assert lab.svc.notes_read() == {"unread": 0}


def test_only_what_the_administrator_asked_for_is_sent_out_and_a_failing_channel_does_not_stop_the_check(lab):
    lab.svc.notifier = N.Notifier(smtp=lambda *a, **k: (_ for _ in ()).throw(OSError("connection refused")), opener=type("O", (), {"open": lambda s, r, timeout=0: (_ for _ in ()).throw(OSError("no route"))})())
    lab.svc.save_settings(ADM, {"email": {"on": True, "host": "mail.example.org", "to": ["admin@example.org"], "security": "none", "port": 25}, "hook": {"on": True, "url": "https://hooks.example.org/x"}})
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    j = lab.run(lambda: lab.svc.check("awake"))
    assert j["state"] == "done"
    n = lab.svc._get("notes", [])[0]
    assert "connection refused" in n["sent"]["email"]["message"] and not n["sent"]["email"]["ok"] and not n["sent"]["hook"]["ok"] and "no route" in n["sent"]["hook"]["message"]


def test_the_test_buttons_say_what_happened(lab):
    with pytest.raises(AuthError):
        lab.svc.test_notify("wrong-Admin-1!zz", "email")
    assert lab.svc.test_notify(ADM, "email") == {"ok": True, "message": "Sent."} and lab.out.sent[-1]["subject"] == "Yado One: test notification"
    assert lab.svc.test_notify(ADM, "hook")["ok"] and lab.out.sent[-1]["title"] == "Test notification"
    with pytest.raises(VulnError):
        lab.svc.test_notify(ADM, "carrier-pigeon")


# ------------------------------------------------------------------------------------------------------------ the server itself
def test_this_server_is_read_and_given_commands_to_copy_never_patched(lab):
    j = lab.run(lambda: lab.svc.check("awake"))
    assert j["state"] == "done"
    h = lab.svc.host_commands()
    assert h["commands"] == ["sudo apt-get update", "sudo apt-get install --only-upgrade libssl3 openssl"] and h["packages"] == 2 and h["other"] == 1
    assert HOST not in {r["vid"] for r in lab.svc.plan_preview()["machines"]}
    with pytest.raises(VulnError, match="nothing to patch"):
        lab.svc.patch(ADM)
    j = lab.run(lambda: lab.svc.scan(HOST))
    assert j["state"] == "done" and lab.svc._mdoc(HOST)["report"]["at"] > 0


def test_a_machine_that_was_deleted_stops_counting(lab):
    a = lab.machine("Alpha", K.SimLinux())
    b = lab.machine("Bravo", K.SimLinux())
    lab.open(a)
    lab.run(lambda: lab.svc.check("awake"))
    assert "Bravo" in {m["name"] for g in lab.svc.groups() for m in g["machines"]}
    lab.core.delete_vm(b, ADM)
    lab.svc._forget_gone()
    assert "Bravo" not in {m["name"] for g in lab.svc.groups() for m in g["machines"]}
    assert b not in {m["vid"] for m in lab.svc.machines()}


# ------------------------------------------------------------------------------------------------------------ the quiet reading of the awake machine
def test_the_machine_that_is_awake_is_read_again_now_and_then_without_anyone_asking(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.svc.db.set_meta("last_check", lab.clock())                                                              # the daily check is not due
    lab.open(a)
    lab.svc.tick()                                                                                              # just noticed it
    assert lab.svc.job is None
    lab.clock.advance(41)
    lab.svc.tick()
    j = lab.wait()
    assert j["state"] == "done" and j["detail"]["scope"] == "awake" and lab.svc._mdoc(a)["scanned"] > 0
    runs = len(lab.svc._get("runs", []))
    lab.clock.advance(3600)
    lab.svc.tick()
    assert lab.svc.job["id"] == j["id"] and len(lab.svc._get("runs", [])) == runs                               # read an hour ago: leave it
    lab.clock.advance(7 * 3600)
    lab.svc.tick()
    assert lab.wait()["id"] != j["id"]


def test_a_failed_quiet_reading_is_not_repeated_every_half_minute(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.svc.db.set_meta("last_check", lab.clock())
    lab.open(a)
    lab.rt.machines[a].fail_scan = "disk is read-only"
    lab.svc.tick()
    lab.clock.advance(41)
    lab.svc.tick()
    j = lab.wait()
    n = len(lab.svc._get("runs", []))
    lab.svc.tick()
    lab.svc.tick()
    assert lab.svc.job["id"] == j["id"] and len(lab.svc._get("runs", [])) == n
    lab.clock.advance(31 * 60)
    lab.svc.tick()
    assert lab.wait()["id"] != j["id"]


def test_nothing_is_read_while_the_self_test_has_the_machine_bay(lab):
    a = lab.machine("Alpha", K.SimLinux())
    lab.open(a)
    lab.core.selftest_job = {"done": False}
    lab.clock.advance(86400 * 2)
    lab.svc.tick()
    assert lab.svc.job is None
    lab.core.selftest_job = None


# ------------------------------------------------------------------------------------------------------------ the pop-up on Home
def test_the_summary_names_the_machines_for_the_pop_up_on_home(lab):
    a = checked(lab)
    al = lab.svc.summary()["alert"]
    assert al["total"] == len(al["machines"]) >= 1
    row = next(r for r in al["machines"] if r["vid"] == a)
    assert row["name"] == "Alpha" and not row["host"] and (row["exploited"], row["critical"], row["high"]) == (1, 0, 1)          # one is being exploited, the other is rated high: each counted once
    assert a in al["patchable"] and al["fixable"] == 1 and al["newest"] > 0
    assert [r["name"] for r in al["machines"]] == ["Alpha", "This server (Yado One)"]                                # worst first; equal, so by name
    assert HOST not in al["patchable"]                                                                           # the server itself is never offered for one-click patching
    assert lab.cl.get("/api/vuln/summary", headers=H).json()["alert"]["total"] == al["total"]


def test_the_pop_up_has_nothing_to_say_once_the_weaknesses_are_set_aside(lab):
    a = checked(lab)
    for cve in ("CVE-2024-0001", "CVE-2024-0002"):
        lab.svc.ignore(ADM, cve)
    al = lab.svc.summary()["alert"]
    assert al["machines"] == [] and al["total"] == 0 and al["patchable"] == [] and al["fixable"] == 0 and al["newest"] == 0
    lab.svc.unignore(ADM, "CVE-2024-0001")
    assert [r["vid"] for r in lab.svc.summary()["alert"]["machines"] if r["vid"] == a] == [a]                      # and speaks up again when one comes back


# ------------------------------------------------------------------------------------------------------------ the web API
def test_the_web_api_reports_overview_machines_and_plan(lab):
    a = checked(lab)
    d = lab.cl.get("/api/vuln", headers=H).json()
    assert d["summary"]["level"] == "act" and [g["cve"] for g in d["cves"]] == ["CVE-2024-0001", "CVE-2024-0002"] and d["job"]["state"] == "done"
    assert lab.cl.get("/api/vuln/summary", headers=H).json()["exploited"] == 1
    assert lab.cl.get("/api/vuln/job", headers=H).json()["job"]["state"] == "done"
    m = lab.cl.get(f"/api/vuln/machine/{a}", headers=H).json()
    assert m["name"] == "Alpha" and any(i["n"] == "openssl" for i in m["items"]) and len(m["findings"]) == 2
    assert lab.cl.get("/api/vuln/machine/nosuch", headers=H).status_code == 404
    assert lab.cl.get("/api/vuln/host", headers=H).json()["commands"][0] == "sudo apt-get update"
    p = lab.cl.post("/api/vuln/plan", json={"vids": [a]}, headers=H).json()
    assert p["work"] == 1 and p["machines"][0]["plan"]["debs"] == ["libssl3", "openssl"]


def test_the_web_api_patches_with_the_password_and_explains_every_refusal(lab):
    a = checked(lab)
    r = lab.cl.post("/api/vuln/patch", json={"admin_password": "wrong-Admin-1!zz", "vids": [a]}, headers=H)
    assert r.status_code in (400, 401, 403) and r.status_code != 200
    r = lab.cl.post("/api/vuln/patch", json={"vids": [a]}, headers=H)                                               # none typed, and no admin window open
    assert r.status_code == 401 and "admin password" in r.json()["error"].lower()
    r = lab.cl.post("/api/vuln/patch", json={"admin_password": ADM, "vids": [a], "restore_point": False}, headers=H)
    assert r.status_code == 200 and r.json()["job"] == lab.svc.job["id"]
    j = lab.wait()
    assert j["state"] == "done" and lab.rt.machines[a].pkgs["openssl"]["v"] == "3.0.2-0ubuntu1.18"
    r = lab.cl.post("/api/vuln/patch", json={"admin_password": ADM, "vids": [a]}, headers=H)
    assert r.status_code == 400 and "nothing to patch" in r.text.lower()
    assert lab.cl.post("/api/vuln/cancel", headers=H).status_code == 400
    assert lab.cl.post("/api/vuln/check", json={"scope": "everything"}, headers=H).status_code == 422
    assert lab.cl.post("/api/vuln/check", json={"scope": "all"}, headers=H).status_code == 422                    # the old "wake every machine" check is gone


def test_the_web_api_needs_a_signed_in_administrator_and_the_request_marker(lab):
    from fastapi.testclient import TestClient
    anon = TestClient(lab.app)
    for method, url in (("get", "/api/vuln"), ("get", "/api/vuln/summary"), ("get", "/api/vuln/job"), ("get", "/api/vuln/host"), ("post", "/api/vuln/check"), ("post", "/api/vuln/plan"), ("post", "/api/vuln/cancel")):
        r = getattr(anon, method)(url, headers=H) if method == "get" else anon.post(url, json={}, headers=H)
        assert r.status_code in (401, 403), (url, r.status_code)
    r = lab.cl.post("/api/vuln/ignore", json={"cve": "CVE-2024-0001", "admin_password": ADM})                  # without the X-VMOS marker: refused (cross-site requests cannot send it)
    assert r.status_code in (400, 403)
    assert lab.cl.post("/api/vuln/ignore", json={"cve": "CVE-2024-0001", "admin_password": ADM}, headers=H).status_code == 200
    assert lab.cl.post("/api/vuln/unignore", json={"cve": "CVE-2024-0001", "admin_password": ADM}, headers=H).status_code == 200
    assert lab.cl.post("/api/vuln/ignore", json={"cve": "CVE-2024-0001", "days": 99999, "admin_password": ADM}, headers=H).status_code == 422
    assert lab.cl.post("/api/vuln/settings", json={"admin_password": ADM, "settings": {"hour": 99}}, headers=H).status_code == 400
    assert lab.cl.post("/api/vuln/settings", json={"admin_password": ADM, "settings": {"hour": 6}}, headers=H).json()["hour"] == 6
    assert lab.cl.post("/api/vuln/notes/read", json={}, headers=H).json() == {"unread": 0}


def test_while_the_vault_is_locked_the_api_says_so(lab):
    lab.core.lock()
    r = lab.cl.get("/api/vuln", headers=H)
    assert r.status_code in (401, 403, 400, 409, 423)


# ------------------------------------------------------------------------------------------------------------ small parts
def finding(cve="CVE-2024-1", name="openssl", have="1.0", fixed="1.1", how="apt", pkgs=("openssl",), kb="", kind="deb"):
    return {"cve": cve, "item": {"k": kind, "n": name, "v": have}, "fixed": fixed, "how": how, "kb": kb, "pkgs": list(pkgs)}


LIN = {"os": {"family": "linux"}, "items": [], "reboot_required": False}
WIN = {"os": {"family": "windows"}, "items": [], "reboot_required": False}


def test_the_plan_takes_only_what_can_be_installed_and_says_what_it_leaves(lab):
    fs = [finding("CVE-1"), finding("CVE-2", "curl", fixed="", how="none", pkgs=()), finding("CVE-3", "Chrome", fixed="9.9", how="manual", pkgs=(), kind="win"), finding("CVE-4", "libssl3", pkgs=("libssl3",)),
          finding("CVE-5", "linux-image-5.15.0-91-generic", pkgs=("linux-image-generic",))]
    pl = P.build(LIN, fs)
    assert pl["debs"] == ["libssl3", "linux-image-generic", "openssl"] and pl["kbs"] == [] and [r["cve"] for r in pl["nofix"]] == ["CVE-2"] and [r["cve"] for r in pl["manual"]] == ["CVE-3"]
    assert pl["restart_advised"] is True and not pl["empty"]
    assert P.build(LIN, fs, cves=["CVE-4"])["debs"] == ["libssl3"] and P.build(LIN, fs, cves=["CVE-4"])["restart_advised"] is False
    assert P.build(LIN, fs, skip=lambda f: f["cve"] in ("CVE-1", "CVE-4", "CVE-5"))["empty"] is True
    w = P.build(WIN, [finding("CVE-9", "Windows", how="windows-update", kb="5044277", pkgs=(), kind="os"), finding("CVE-1", "openssl")])
    assert w["kbs"] == ["5044277"] and w["debs"] == [] and w["restart_advised"] is True                          # a Windows plan never carries Linux package names, and vice versa
    assert P.build(LIN, [finding("CVE-9", "Windows", how="windows-update", kb="5044277", pkgs=(), kind="os")])["kbs"] == []


def test_the_proof_distinguishes_fixed_waiting_for_restart_partly_fixed_and_still_open():
    kern = dict(have="5.15.0-91.101", pkgs=("linux-image-generic",))
    f = [finding("CVE-1", "openssl"), finding("CVE-2", "libssl3", pkgs=("libssl3",)), finding("CVE-3", "bash", pkgs=("bash",)), finding("CVE-4", "linux-image-5.15.0-91-generic", **kern)]
    plan = P.build(LIN, f)
    after = [finding("CVE-2", "libssl3", pkgs=("libssl3",)), finding("CVE-3", "bash", pkgs=("bash",)), finding("CVE-4", "linux-image-5.15.0-91-generic", **kern)]
    rep = {"os": {"family": "linux"}, "reboot_required": True, "kernel": {"running": "5.15.0-91-generic", "newest": "5.15.0-92-generic"},
           "items": [{"k": "deb", "n": "bash", "v": "1.0", "s": "bash", "sv": "1.0"}, {"k": "deb", "n": "libssl3", "v": "1.05", "s": "libssl3", "sv": "1.05"}]}
    rows = {r["cve"]: r for r in P.verify(f, after, rep, plan)}
    assert rows["CVE-1"]["status"] == "fixed" and rows["CVE-1"]["why"] == ""                                      # gone from the fresh reading
    assert rows["CVE-2"]["status"] == "partial" and rows["CVE-2"]["after"] == "1.05"                              # newer, but still below the fix: not called fixed
    assert rows["CVE-3"]["status"] == "still" and "still at the same version" in rows["CVE-3"]["why"]                          # nothing changed
    assert rows["CVE-4"]["status"] == "restart" and "restarts" in rows["CVE-4"]["why"]                            # a kernel is only in use after a restart
    rep2 = dict(rep, reboot_required=False, kernel={"running": "5.15.0-92-generic", "newest": "5.15.0-92-generic"})
    rows2 = {r["cve"]: r for r in P.verify(f, [after[1]], rep2, plan, patch_ok=False, patch_error="E: could not get lock")}
    assert rows2["CVE-3"]["status"] == "still" and rows2["CVE-3"]["why"] == "E: could not get lock" and rows2["CVE-4"]["status"] == "fixed"
    t = P.tally(list(rows2.values()))
    assert t == {"fixed": 3, "restart": 0, "partial": 0, "still": 1}
    assert P.label(finding("CVE-1", "openssl", pkgs=("libssl3", "openssl"))) == "openssl (libssl3, openssl)" and P.label(finding(pkgs=("openssl",))) == "openssl"


def test_the_store_keeps_documents_encrypted_and_sets_damaged_ones_aside(tmp_path):
    d = tmp_path / "v"
    s = Store(d, b"k" * 32)
    s.save("secret", {"machine": "Payroll server", "n": 1})
    raw = (d / "secret.enc").read_bytes()
    assert b"Payroll" not in raw and b"machine" not in raw and (d.stat().st_mode & 0o777) == 0o700 and ((d / "secret.enc").stat().st_mode & 0o777) == 0o600
    assert s.load("secret") == {"machine": "Payroll server", "n": 1} and s.names("sec") == ["secret"] and s.names("m-") == []
    assert Store(d, b"k" * 32).load("secret") == {"machine": "Payroll server", "n": 1}                           # survives a restart
    assert s.load("nothing", "default") == "default"
    for bad in ("../x", "A", "", "a" * 90, "a/b"):
        with pytest.raises(ValueError):
            s.save(bad, 1)
    (d / "secret.enc").write_bytes(raw[:-5] + b"XXXXX")                                                          # damaged on disk
    assert Store(d, b"k" * 32).load("secret", "gone") == "gone"
    assert (d / "secret.damaged").exists() and not (d / "secret.enc").exists() and [p.name for p in d.iterdir() if p.suffix == ".tmp"] == []
    s.save("other", [1, 2, 3])
    assert Store(d, b"x" * 32).load("other", "unreadable") == "unreadable"                                       # the wrong key reads nothing
    s.save("other", [4])
    s.delete("other")
    s.delete("other")
    assert s.names("") == []


class MiniSMTP(socketserver.StreamRequestHandler):
    def handle(self):
        w = lambda t: (self.wfile.write(t.encode() + b"\r\n"), self.wfile.flush())
        w("220 test ESMTP")
        data, mode = [], False
        for raw in self.rfile:
            line = raw.decode("latin-1").rstrip("\r\n")
            if mode:
                if line == ".":
                    mode = False
                    self.server.mail.append("\n".join(data))
                    w("250 queued")
                else:
                    data.append(line)
                continue
            c = line.upper()
            if c.startswith("EHLO") or c.startswith("HELO"):
                w("250 test")
            elif c.startswith("MAIL") or c.startswith("RCPT"):
                self.server.cmds.append(line)
                w("250 ok")
            elif c == "DATA":
                mode = True
                w("354 go")
            elif c == "QUIT":
                w("221 bye")
                return
            else:
                w("250 ok")


class Hook(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.got.append((self.path, self.headers.get("Content-Type"), json.loads(body)))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/elsewhere")
            self.end_headers()
        elif self.path == "/boom":
            self.send_response(500)
            self.end_headers()
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")


@pytest.fixture
def servers():
    smtp = socketserver.ThreadingTCPServer(("127.0.0.1", 0), MiniSMTP)
    smtp.mail, smtp.cmds, smtp.daemon_threads = [], [], True
    web = HTTPServer(("127.0.0.1", 0), Hook)
    web.got = []
    for s in (smtp, web):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield smtp, web
    for s in (smtp, web):
        s.shutdown()
        s.server_close()


def test_a_real_mail_server_and_a_real_web_hook_receive_exactly_the_notification(servers):
    smtp, web = servers
    n = N.Notifier(timeout=5)
    cfg = N.clean_email({"on": True, "host": "127.0.0.1", "port": smtp.server_address[1], "security": "none", "to": ["a@example.org", "b@example.org"], "from": "vmos@example.org"})
    ok, msg = n.email(cfg, "Yado One: 1 new weakness\r\nBcc: evil@example.org", "Alpha has bash 5.1 installed.")
    assert ok and msg == "Sent to a@example.org and b@example.org."
    assert smtp.mail and "Alpha has bash 5.1 installed." in smtp.mail[0] and "evil@example.org" not in "".join(smtp.cmds) and not any(l.lower().startswith("bcc:") for l in smtp.mail[0].splitlines())
    assert sum("RCPT" in c.upper() for c in smtp.cmds) == 2
    out = n.deliver({"email": cfg, "hook": {"on": True, "url": f"http://127.0.0.1:{web.server_address[1]}/hook"}},
                    {"title": "T", "body": "B", "sev": "high", "cves": ["CVE-2024-1"], "machines": ["Alpha"]})
    assert out["email"]["ok"] and out["hook"] == {"ok": True, "message": "The web hook answered 200."}
    path, ctype, body = web.got[-1]
    assert path == "/hook" and ctype == "application/json" and body == {"text": "T\nB", "title": "T", "severity": "high", "cves": ["CVE-2024-1"], "machines": ["Alpha"]}
    ok, msg = n.hook({"url": f"http://127.0.0.1:{web.server_address[1]}/boom"}, {"x": 1})
    assert not ok and msg == "The web hook answered 500."
    ok, msg = n.hook({"url": f"http://127.0.0.1:{web.server_address[1]}/redirect"}, {"x": 1})
    assert not ok and "302" in msg                                                                              # a redirect is never followed
    ok, msg = n.hook({"url": "http://127.0.0.1:9/none"}, {"x": 1})
    assert not ok and msg.startswith("Could not reach the web hook")
    ok, msg = n.email(dict(cfg, port=9), "s", "b")
    assert not ok and msg.startswith("Could not send the e-mail")
    assert n.email({"host": "", "to": []}, "s", "b") == (False, "E-mail is not set up.") and n.hook({}, {}) == (False, "The web hook is not set up.")


def test_starttls_ssl_and_login_are_used_when_asked_for():
    calls = []

    class S:
        def __init__(s, *a, **k): calls.append(("open", a[:2], "context" in k))
        def __enter__(s): return s
        def __exit__(s, *a): return False
        def starttls(s, context=None): calls.append("starttls")
        def login(s, u, p): calls.append(("login", u, p))
        def send_message(s, m): calls.append(("send", m["To"], m["From"]))

    n = N.Notifier(smtp=S, smtp_ssl=S)
    base = {"on": True, "host": "mail.example.org", "port": 587, "user": "u", "password": "p", "to": ["a@example.org"], "from": ""}
    assert n.email(dict(base, security="starttls"), "s", "b")[0]
    assert calls == [("open", ("mail.example.org", 587), False), "starttls", ("login", "u", "p"), ("send", "a@example.org", "a@example.org")]
    calls.clear()
    assert n.email(dict(base, security="ssl", port=465, user=""), "s", "b")[0]
    assert calls == [("open", ("mail.example.org", 465), True), ("send", "a@example.org", "a@example.org")]
    import smtplib

    class Bad(S):
        def login(s, u, p): raise smtplib.SMTPAuthenticationError(535, b"no")
    assert N.Notifier(smtp=Bad).email(dict(base, security="none"), "s", "b") == (False, "The mail server did not accept the user name and password.")
