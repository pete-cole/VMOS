"""Rejecting a Windows update that the sites list as having a problem: only a listed update can be rejected, the reasons (site, link) are kept with the decision, the admin password and the
activity log are involved, the plan holds back what the update would fix, and the job is told only plain KB numbers. (The job itself running: tests/test_winjob_run.py.)"""
import pytest

from conftest import ADM
from vmos.vault import AuthError
from vmos.vuln import plan as P
from vmos.vuln.service import VulnError
from vulnkit import H
from test_vuln_kbissues import windows_checked


def audit(lab, *events):
    return [e for e in lab.core.audit.read(300) if e["event"] in events]


def test_a_listed_update_can_be_rejected_with_its_reasons_kept_and_approved_again(lab):
    windows_checked(lab)
    assert lab.svc.kb_issues()["rejected"] == []
    assert lab.svc.kb_decide(ADM, [{"kb": "KB5044277", "reject": True}]) == {"ok": True, "rejected": ["5044277"]}
    r = lab.svc.kb_issues()
    rej = r["rejected"][0]
    assert rej["kb"] == "5044277" and rej["listed"] is True and rej["at"] > 0
    assert sorted(x["site"] for x in rej["reasons"]) == ["AskWoody patch list", "Microsoft Windows release health"]                    # every site that lists it, with the link
    assert all(x["url"].startswith("https://") and x["problem"] and x["kb"] == "5044277" for x in rej["reasons"])
    assert {(e["kb"], e["rejected"]) for e in r["issues"]} == {("5044277", True), ("5040001", False), ("5044100", False)}              # the list says which are rejected
    assert [e["kb"] for e in audit(lab, "vuln.kb.reject")] == ["5044277"] and "AskWoody" in audit(lab, "vuln.kb.reject")[0]["site"]
    lab.svc.kb_decide(ADM, [{"kb": "5044277", "reject": True}])                                                                         # again: nothing changes
    assert len(lab.svc.kb_issues()["rejected"]) == 1 and len(audit(lab, "vuln.kb.reject")) == 1
    lab.svc.kb_decide(ADM, [{"kb": "5044277", "reject": False}])
    assert lab.svc.kb_issues()["rejected"] == [] and audit(lab, "vuln.kb.approve")[0]["was_rejected"] is True


def test_the_reasons_stay_when_a_site_stops_listing_the_update(lab):
    windows_checked(lab)
    lab.svc.kb_decide(ADM, [{"kb": "5044277", "reject": True}])
    lab.svc.db.set_meta("kbissues:mshealth", {"pages": {}})
    lab.svc.db.set_meta("kbissues:askwoody", {"entries": []})
    r = lab.svc.kb_issues()
    assert r["issues"] == [] and r["rejected"][0]["kb"] == "5044277" and r["rejected"][0]["listed"] is False and len(r["rejected"][0]["reasons"]) == 2
    assert lab.svc._kb_rejected().keys() == {"5044277"}                                                                                 # the install still leaves it out


def test_only_an_update_that_is_listed_can_be_rejected_and_the_choice_is_checked(lab):
    windows_checked(lab)
    for bad in ([{"kb": "5099999", "reject": True}], [{"kb": "KB12", "reject": True}], [{"kb": "5044277", "reject": "yes"}], [{"kb": "5044277"}], ["5044277"], [], "5044277", [{"kb": "5044277", "reject": True}] * 61):
        with pytest.raises(VulnError):
            lab.svc.kb_decide(ADM, bad)
    with pytest.raises(VulnError, match="not listed as having a problem"):
        lab.svc.kb_decide(ADM, [{"kb": "5044277", "reject": True}, {"kb": "5099999", "reject": True}])
    assert lab.svc.kb_issues()["rejected"] == []                                                                                        # nothing was saved from a choice that was refused
    lab.svc.kb_decide(ADM, [{"kb": "5099999", "reject": False}])                                                                         # approving needs no list: it only takes a rejection away
    with pytest.raises(AuthError):
        lab.svc.kb_decide("wrong password", [{"kb": "5044277", "reject": True}])
    assert lab.svc.kb_issues()["rejected"] == []


def test_the_page_can_reject_and_approve_through_the_api_and_only_when_signed_in_with_the_password(lab):
    windows_checked(lab)
    c = lab.cl
    r = c.post("/api/vuln/kbissues/decide", json={"choices": [{"kb": "5044277", "reject": True}], "admin_password": ADM}, headers=H)
    assert r.status_code == 200 and r.json()["rejected"] == ["5044277"] and c.get("/api/vuln/kbissues", headers=H).json()["rejected"][0]["kb"] == "5044277"
    assert c.post("/api/vuln/kbissues/decide", json={"choices": [{"kb": "5044100", "reject": True}], "admin_password": "no"}, headers=H).status_code in (401, 403)
    assert c.post("/api/vuln/kbissues/decide", json={"choices": [{"kb": "5099999", "reject": True}], "admin_password": ADM}, headers=H).status_code == 400
    assert c.post("/api/vuln/kbissues/decide", json={"choices": [], "admin_password": ADM}, headers=H).status_code == 422
    assert c.post("/api/vuln/kbissues/decide", json={"choices": [{"kb": "5044277", "reject": "maybe"}], "admin_password": ADM}, headers=H).status_code == 422
    from fastapi.testclient import TestClient
    assert TestClient(lab.app).post("/api/vuln/kbissues/decide", json={"choices": [{"kb": "5044277", "reject": False}], "admin_password": ADM}).status_code in (401, 403)
    assert [r["kb"] for r in lab.svc.kb_issues()["rejected"]] == ["5044277"]


def test_the_plan_holds_back_what_a_rejected_update_would_fix_and_says_so(lab):
    w = windows_checked(lab)
    row = lab.svc.plan_preview([w])["machines"][0]
    assert row["plan"]["kbs"] == ["5044277"] and row["plan"]["held_kbs"] == [] and not row["plan"]["empty"]
    lab.svc.kb_decide(ADM, [{"kb": "5044277", "reject": True}])
    row = lab.svc.plan_preview([w])["machines"][0]
    assert row["plan"]["kbs"] == [] and row["plan"]["held_kbs"] == ["5044277"] and row["plan"]["held_cves"] == ["CVE-2024-0004"] and row["plan"]["empty"] and row["plan"]["items"] == 0
    assert row["skip"] == "You rejected the update that fixes this (KB5044277). Approve it again under Sources & alerts to install it."
    with pytest.raises(VulnError, match="Nothing was installed: you rejected KB5044277, the update that would fix this"):
        lab.svc.patch(ADM, [w])


def test_choices_sent_with_the_patch_are_saved_before_the_plan_is_made(lab):
    w = windows_checked(lab)
    with pytest.raises(VulnError, match="you rejected KB5044277"):
        lab.svc.patch(ADM, [w], kb_choices=[{"kb": "5044277", "reject": True}])
    assert [r["kb"] for r in lab.svc.kb_issues()["rejected"]] == ["5044277"]                                                           # kept, though nothing could be installed
    with pytest.raises(AuthError):
        lab.svc.patch("wrong password", [w], kb_choices=[{"kb": "5044277", "reject": False}])
    assert [r["kb"] for r in lab.svc.kb_issues()["rejected"]] == ["5044277"]


def test_the_plan_unit_holds_back_only_windows_updates_that_are_rejected():
    def f(cve, kb, how="windows-update"):
        return {"cve": cve, "item": {"n": "os", "v": "1", "k": "os"}, "fixed": "2", "how": how, "kb": kb, "pkgs": []}
    rep = {"os": {"family": "windows"}}
    p = P.build(rep, [f("CVE-1", "5044277"), f("CVE-2", "5044290")], held={"5044277"})
    assert p["kbs"] == ["5044290"] and [r["cve"] for r in p["held"]] == ["CVE-1"] and [r["cve"] for r in p["items"]] == ["CVE-2"] and not p["empty"]
    p = P.build(rep, [f("CVE-1", "5044277")], held={"5044277"})
    assert p["kbs"] == [] and p["empty"] and len(p["held"]) == 1
    assert P.build(rep, [f("CVE-1", "5044277")])["held"] == []                                                                          # nothing is held unless it was rejected
    lin = P.build({"os": {"family": "debian"}}, [{"cve": "CVE-3", "item": {"n": "openssl", "v": "1", "k": "deb"}, "fixed": "2", "how": "apt", "kb": "", "pkgs": ["openssl"]}], held={"5044277"})
    assert lin["debs"] == ["openssl"] and lin["held"] == []
