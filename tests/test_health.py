"""The health check for computers outside VMOS: enrolling with a one-time code, check-ins that cannot be forged, what makes a computer cut off (and what only warns), being let back in by itself,
Begin Remediation with only the fixed words, the firewall table that does the cutting off, and the Security page seeing these computers too. The Security page's lists are played by fakes."""
import json
import os
import re
import time

import pytest

from conftest import ADM
from test_console_api import site            # noqa: F401,F811  (fixture)
from test_portal_api import H, post
from vmos import agent as AG, health as HE
from vmos.fw import posture as PO, seclude as SC
from vmos.crypto import PolicyError

URL = "https://192.168.1.10:8443"
IP = "192.168.1.50"
KEV = "CVE-2024-9999"


def win_report(pending=(), build=19045, ubr=4000):
    return {"os": {"family": "windows", "id": "windows", "name": "Windows 10 Pro", "version": "10.0", "build": build, "ubr": ubr, "arch": "x86_64", "edition": "Professional", "server": False, "core": False},
            "items": [{"k": "win", "n": "7-Zip", "v": "23.01"}], "hotfixes": ["5030211"], "pending": list(pending), "pending_known": True, "reboot_required": False, "reboot_reasons": []}


def upd(cves=(), sev="Critical", kb="5034441"):
    return {"kb": kb, "title": f"Security update KB{kb}", "cves": list(cves), "sev": sev, "reboot": False, "size": 1000}


def hl_ok(**kw):
    return {"av": {"present": True, "realtime": True, "sig_age_days": 0, "threats": 0, **kw.pop("av", {})}, "fw": {"enabled": True}, **kw}


@pytest.fixture
def lab(site):
    app, op, core, g = site
    h = core.health
    assert h is not None
    # the Security page's lists: one weakness that is being used in attacks right now
    core.vuln.db.get = lambda cves: {c: {"kev": c == KEV, "sev": "critical", "title": c} for c in cves}
    return op, core, h


def enrol(h, name="Front desk", ip=IP, kind="windows"):
    r = h.enrol(ADM, name, ip, kind, URL)
    out = h.agent_enrol(r["code"], ip, name.upper())
    return r["computer"]["id"], f"{out['id']}.{out['secret']}"


def checkin(h, token, report=None, health=None, results=None, ip=IP):
    body = {"agent": {"v": 1, "host": "FRONT"}, "health": health or hl_ok()}
    if report is not False:
        body["report"] = report or win_report()
    if results:
        body["results"] = results
    return h.checkin(token, ip, body)


# ---- the rules on their own --------------------------------------------------------------------------------------------------------------------
def test_a_weakness_in_attacks_right_now_and_a_virus_are_severe_and_the_rest_are_warnings():
    pol = PO.clean_settings({})
    f = PO.findings(hl_ok(), {"exploited": [KEV], "critical": 1}, pol, 1000)
    assert [x["id"] for x in f] == ["exploited", "updates-critical"] and f[0]["level"] == "severe" and f[1]["level"] == "warn"
    assert PO.findings(hl_ok(av={"threats": 1, "threat_names": ["Trojan:Win32/X"]}), {}, pol, 0)[0]["id"] == "malware"
    ids = [x["id"] for x in PO.findings({"av": {"present": True, "realtime": False}, "fw": {"enabled": False}}, {"important": 2}, dict(pol, require_fw=True), 0)]
    assert ids == ["av-off", "fw-off", "updates-important"]
    assert PO.findings({"av": {"present": None}}, {}, pol, 0) == []                         # a Linux computer is not asked for an antivirus


def test_a_lesser_problem_gets_its_days_and_then_cuts_off_and_a_cleared_one_forgets_its_clock():
    pol = PO.clean_settings({"grace_days": 3})
    f = PO.findings(hl_ok(), {"important": 1}, pol, 0)
    v = PO.decide(f, {}, pol, 0)
    assert v["level"] == "warn" and not v["secluded"] and v["due"] == 3 * 86400
    v = PO.decide(PO.findings(hl_ok(), {"important": 1}, pol, 0), v["warn_since"], pol, 3 * 86400 + 1)
    assert v["secluded"] and "not fixed within 3 days" in v["why"][0]
    v = PO.decide([], v["warn_since"], pol, 5 * 86400)
    assert v["level"] == "ok" and v["warn_since"] == {} and not v["secluded"]
    assert PO.silent(100, pol, 100 + 8 * 86400)["escalates"] is False and PO.silent(100, pol, 200) is None and PO.silent(0, pol, 10 ** 9) is None


def test_settings_are_checked_in_plain_words():
    assert PO.clean_settings({"grace_days": 14})["grace_days"] == 14
    for bad in ({"grace_days": 0}, {"grace_days": "3"}, {"auto": "yes"}, {"silent_days": 99}):
        with pytest.raises(ValueError):
            PO.clean_settings(bad)


# ---- the firewall table -----------------------------------------------------------------------------------------------------------------------
def test_the_seclusion_table_cuts_off_only_the_listed_addresses_and_leaves_the_web_page_open():
    t = SC.ruleset({"port": 8443, "secluded": [IP], "hold": ["192.168.1.60"], "hold_to": ["10.90.0.2"]})
    assert "elements = { 192.168.1.50 }" in t and "ip saddr @secluded4 tcp dport 8443 accept" in t and "ip saddr @hold4 ip daddr @holdto4" in t
    assert t.index("accept") < t.index("secluded-in")
    assert SC.ruleset({"port": 8443, "secluded": [], "hold": [], "hold_to": []}) == SC.remove_text() and SC.ruleset(None) == SC.remove_text()
    assert SC.ruleset({"port": 8443, "secluded": [], "hold": ["192.168.1.60"], "hold_to": []}) == SC.remove_text()                    # nothing to hold them from
    for bad in ({"secluded": ["not an address"]}, {"secluded": ["127.0.0.1"]}, {"secluded": ["1.2.3.4; flush ruleset"]}, {"port": 0}, "text"):
        with pytest.raises(PolicyError):
            SC.check(bad)


# ---- enrolling ------------------------------------------------------------------------------------------------------------------------
def test_a_code_works_once_for_the_right_address_and_a_new_code_replaces_the_old(lab):
    op, core, h = lab
    r = h.enrol(ADM, "Front desk", IP, "windows", URL)
    code = r["code"]
    assert re.fullmatch(r"[A-Z2-9]{4}(-[A-Z2-9]{4}){3}", code) and r["computer"]["status"] == "waiting" and r["computer"]["code_pending"]
    with pytest.raises(HE.HealthError, match="made for the computer at 192.168.1.50"):
        h.agent_enrol(code, "192.168.1.77", "X")
    out = h.agent_enrol(code, IP, "FRONT")
    assert out["secret"] and out["id"] == r["computer"]["id"]
    with pytest.raises(HE.HealthError, match="not valid, was already used"):
        h.agent_enrol(code, IP, "FRONT")
    code2 = h.enrol(ADM, "Front desk", IP, "windows", URL)["code"]                            # the program is put on again: a new code, the same computer
    assert len(h.overview()["computers"]) == 1
    code3 = h.enrol(ADM, "Front desk", IP, "windows", URL)["code"]
    with pytest.raises(HE.HealthError):
        h.code_info(code2, "windows")                                                         # the older code no longer works
    assert h.code_info(code3, "windows")["url"] == URL
    with pytest.raises(HE.HealthError):
        h.code_info(code3, "linux")                                                           # nor for another kind of computer


def test_enrolling_needs_the_admin_password_and_a_sensible_address_and_name(lab):
    op, core, h = lab
    from vmos.vault import AuthError
    with pytest.raises(AuthError):
        h.enrol("wrong", "PC", IP, "windows", URL)
    for args, msg in ((("PC", "8.8.8.8", "windows", URL), "own network"), (("PC", "abc", "windows", URL), "IPv4"), (("PC", IP, "beos", URL), "Windows, Linux or Mac"), (("", IP, "windows", URL), "name"),
                      (("PC", IP, "windows", "javascript:alert(1)"), "address the computer will use"), (("PC", IP, "windows", "https://x/';rm -rf /;'"), "address the computer will use")):
        with pytest.raises(HE.HealthError, match=msg):
            h.enrol(ADM, *args)
    h.enrol(ADM, "PC", IP, "windows", URL)
    with pytest.raises(HE.HealthError, match="already has that name"):
        h.enrol(ADM, "pc", "192.168.1.51", "linux", URL)


def test_a_check_in_needs_the_key_it_was_given_and_nothing_else_will_do(lab):
    op, core, h = lab
    cid, token = enrol(h)
    assert checkin(h, token)["status"] == "healthy"
    for bad in (f"{cid}.wrong", "x.y", "", cid, f"{cid}."):
        with pytest.raises(HE.HealthError, match="not recognised"):
            h.checkin(bad, IP, {"report": win_report()})
    h2 = HE.Health(core)                                                                      # the key was kept (hashed), so a restart does not lose it
    assert h2.checkin(token, IP, {"health": hl_ok()})["status"] == "healthy"
    assert "secret" not in json.dumps(core.index.kv_get(HE.KV))


# ---- cutting off, warnings, being let back in -------------------------------------------------------------------------------------------
def test_a_weakness_in_attacks_right_now_cuts_the_computer_off_at_once_and_fixing_it_lets_it_back(lab):
    op, core, h = lab
    cid, token = enrol(h)
    r = checkin(h, token, win_report([upd([KEV])]))
    assert r["status"] == "secluded" and "being used in attacks" in r["message"] and r["next_in"] == HE.FAST
    assert h.firewall_plan()["secluded"] == [IP]
    assert core.fw.state()["secluded"]["secluded"] == [IP]                                    # the firewall is told, with no admin password
    assert [e for e in core.audit.tail(50) if e["event"] == "health.seclude"] if hasattr(core.audit, "tail") else True
    r = checkin(h, token, win_report([]))
    assert r["status"] == "healthy" and h.firewall_plan()["secluded"] == [] and core.fw.state()["secluded"]["secluded"] == []


def test_a_lesser_problem_warns_for_the_days_given_then_cuts_off_even_if_the_computer_says_nothing(lab):
    op, core, h = lab
    t = [1_000_000.0]
    h.now = lambda: t[0]
    cid, token = enrol(h)
    r = checkin(h, token, win_report([upd(sev="Important")]))
    assert r["status"] == "warning" and "cut off from Yado One in 7 days" in r["message"] and h.firewall_plan()["secluded"] == []
    t[0] += 6 * 86400
    h.tick()
    assert h.firewall_plan()["secluded"] == []
    t[0] += 2 * 86400
    h.tick()                                                                                  # no check-in at all: the time ran out
    assert h.firewall_plan()["secluded"] == [IP] and "not fixed within 7 days" in h.computer(cid)["secluded"]["why"][0]
    assert checkin(h, token, win_report([]))["status"] == "healthy"


def test_a_virus_cuts_off_at_once_and_an_unprotected_computer_warns(lab):
    op, core, h = lab
    cid, token = enrol(h)
    r = checkin(h, token, health=hl_ok(av={"threats": 1, "threat_names": ["Trojan:Win32/Emotet"]}))
    assert r["status"] == "secluded" and "Emotet" in r["message"]
    r = checkin(h, token, health={"av": {"present": False}, "fw": {"enabled": True}})
    assert r["status"] == "warning" and r["findings"][0]["fix"] == "Switch the antivirus on." and h.firewall_plan()["secluded"] == []


def test_a_computer_cut_off_by_hand_stays_cut_off_until_an_admin_lets_it_back(lab):
    op, core, h = lab
    cid, token = enrol(h)
    h.seclude(ADM, cid, "Seen scanning the network")
    assert checkin(h, token)["status"] == "secluded" and h.firewall_plan()["secluded"] == [IP]
    with pytest.raises(HE.HealthError, match="between 1 hour and 7 days"):
        h.release(ADM, cid, 0)
    h.release(ADM, cid, 24)
    assert h.firewall_plan()["secluded"] == [] and checkin(h, token)["status"] == "healthy"


def test_letting_a_sick_computer_back_in_lasts_for_the_hours_given_and_the_switch_can_be_turned_off(lab):
    op, core, h = lab
    t = [5_000_000.0]
    h.now = lambda: t[0]
    cid, token = enrol(h)
    checkin(h, token, win_report([upd([KEV])]))
    h.release(ADM, cid, 2)
    assert checkin(h, token, win_report([upd([KEV])]))["status"] == "warning" or h.firewall_plan()["secluded"] == []
    assert h.firewall_plan()["secluded"] == []
    t[0] += 3 * 3600
    assert checkin(h, token, win_report([upd([KEV])]))["status"] == "secluded"
    h.set_policy(ADM, {"auto": False})
    h.release(ADM, cid, 1)
    assert checkin(h, token, win_report([upd([KEV])]))["status"] == "warning" and h.firewall_plan()["secluded"] == []        # automatic cutting off is off


def test_a_computer_that_changes_its_address_takes_its_cutting_off_with_it(lab):
    op, core, h = lab
    cid, token = enrol(h)
    checkin(h, token, win_report([upd([KEV])]))
    checkin(h, token, win_report([upd([KEV])]), ip="192.168.1.99")
    assert h.firewall_plan()["secluded"] == ["192.168.1.99"] and any("changed from" in e["t"] for e in h.computer(cid)["log"])


# ---- Begin Remediation ------------------------------------------------------------------------------------------------------------------
def test_begin_remediation_queues_only_the_fixed_words_the_computer_does_them_and_reports(lab):
    op, core, h = lab
    cid, token = enrol(h)
    with pytest.raises(HE.HealthError, match="Nothing on this computer needs fixing"):
        h.remediate(ADM, cid)
    checkin(h, token, win_report([upd([KEV])]), health={"av": {"present": True, "realtime": False, "sig_age_days": 30, "threats": 0}, "fw": {"enabled": False}})
    h.set_policy(ADM, {"require_fw": True})
    checkin(h, token, win_report([upd([KEV])]), health={"av": {"present": True, "realtime": False, "sig_age_days": 30, "threats": 0}, "fw": {"enabled": False}})
    v = h.remediate(ADM, cid, restart=True)
    words = [s["do"] for s in v["remediation"]["steps"]]
    assert words == ["enable-av", "update-av", "enable-fw", "install-updates", "restart"] and set(words) <= set(HE.DIRECTIVES) and v["waiting"] == 5
    r = checkin(h, token, win_report([upd([KEV])]), health={"av": {"present": True, "realtime": False}, "fw": {"enabled": False}})
    ds = r["directives"]
    assert [d["do"] for d in ds] == words and r["next_in"] == HE.FAST                         # still waiting: they are offered again, not lost
    results = [{"id": d["id"], "ok": d["do"] != "update-av", "msg": "x"} for d in ds]
    r = checkin(h, token, win_report([]), health=hl_ok(), results=results)
    c = h.computer(cid)
    assert r["directives"] == [] and c["remediation"]["state"] == "failed" and [s["state"] for s in c["remediation"]["steps"]] == ["ok", "failed", "ok", "ok", "ok"]
    assert r["status"] == "healthy" and h.firewall_plan()["secluded"] == []
    r = checkin(h, token, results=[{"id": "ffffffff", "ok": True}])                           # a result for something that was never asked is ignored
    assert r["directives"] == []


def test_fix_by_itself_asks_a_cut_off_computer_to_fix_what_it_can_when_switched_on(lab):
    op, core, h = lab
    cid, token = enrol(h)
    h.set_policy(ADM, {"auto_fix": True})
    r = checkin(h, token, win_report([upd([KEV])]))
    assert r["status"] == "secluded" and [d["do"] for d in r["directives"]] == ["install-updates"]


# ---- the Security page --------------------------------------------------------------------------------------------------------------
def test_the_security_page_lists_the_outside_computer_and_its_weaknesses_but_cannot_patch_it(lab):
    op, core, h = lab
    cid, token = enrol(h)
    checkin(h, token, win_report([upd([KEV])]))
    v = core.vuln
    row = next(m for m in v.machines() if m["vid"] == "oc-" + cid)
    assert row["outside"] and row["name"] == "Front desk" and row["os"] == "Windows 10 Pro" and row["pending"] == 1 and not row["host"]
    assert v.machine_detail("oc-" + cid)["pending"][0]["cves"] == [KEV]
    assert all(not m["auto"] for g in v.groups() for m in g["machines"] if m["vid"] == "oc-" + cid)
    v._forget_gone()
    assert v._mdoc("oc-" + cid).get("report")                                                 # not forgotten as a machine that is gone
    h.remove(ADM, cid)
    assert not v._mdoc("oc-" + cid) and h.firewall_plan() == {"secluded": [], "enrolled": []}


def test_a_report_that_is_not_a_report_is_refused_in_plain_words(lab):
    op, core, h = lab
    cid, token = enrol(h)
    with pytest.raises(HE.HealthError, match="not understood"):
        h.checkin(token, IP, {"report": {"os": "x"}})


# ---- the web doors ----------------------------------------------------------------------------------------------------------------------
def test_the_web_doors_work_end_to_end_and_the_script_comes_only_with_a_valid_code(lab):
    op, core, h = lab
    r = post(op, "/api/health/enrol", name="Laptop", ip="192.168.1.60", kind="linux", host="192.168.1.10", admin_password=ADM)
    assert r.status_code == 200, r.text
    d = r.json()
    code = d["code"]
    assert d["url"].endswith(":%d" % core.cfg.port) and d["commands"]["file"] == "vmos-health.py" and len(d["commands"]["steps"]) == 3
    s = op.get(f"/agent/script/linux/{code}")
    assert s.status_code == 200 and f'CODE = "{code}"' in s.text and "@@" not in s.text.replace('"@@" in CODE', "")
    assert op.get(f"/agent/script/linux/{code[:-1]}X").status_code == 403 and op.get(f"/agent/script/windows/{code}").status_code == 403 and op.get("/agent/script/beos/x").status_code == 403
    assert post(op, "/agent/enrol", code="nope", host="x").status_code == 403
    assert op.post("/agent/checkin", json={}, headers={"X-VMOS": "1"}).status_code == 401
    assert op.post("/agent/checkin", json={}, headers={"X-VMOS": "1", "Authorization": "Bearer a.b"}).status_code == 401
    big = op.post("/agent/checkin", content=b"x" * (HE.MAX_BODY + 10), headers={"X-VMOS": "1", "Authorization": "Bearer a.b", "Content-Type": "application/json"})
    assert big.status_code == 413
    assert post(op, "/api/health/enrol", name="X", ip="1.2.3.4", kind="linux", admin_password=ADM).status_code == 400
    o = op.get("/api/health", headers=H).json()
    assert o["computers"][0]["name"] == "Laptop" and o["policy"]["grace_days"] == 7 and o["counts"]["waiting"] == 1
    assert post(op, "/api/health/settings", grace_days=3, admin_password="wrong").status_code in (401, 403)
    assert post(op, "/api/health/settings", grace_days=3, admin_password=ADM).json()["policy"]["grace_days"] == 3
    assert post(op, "/api/health/settings", grace_days=99, admin_password=ADM).status_code == 400
    cid = o["computers"][0]["id"]
    assert post(op, f"/api/health/{cid}/remediate", admin_password=ADM).status_code == 400           # not enrolled yet: nothing to ask
    assert post(op, f"/api/health/{cid}/remove", admin_password=ADM).json() == {"ok": True}


# ---- the programs ----------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("kind", ["windows", "linux", "mac"])
def test_each_program_is_filled_in_safely_and_has_no_placeholder_left(kind):
    text = AG.render(kind, URL, "ABCD-EFGH-JKLM-NPQR", {"sha256": "AB" * 32, "spki": "sha256//abc="})
    assert URL in text and "ABCD-EFGH-JKLM-NPQR" in text and not re.search(r"@@[A-Z_0-9]+@@", text)
    for bad_url in ("http://x';rm -rf /;'", "https://", "javascript:1", URL + "/x"):
        with pytest.raises(ValueError):
            AG.render(kind, bad_url, "ABCD-EFGH-JKLM-NPQR", None)
    with pytest.raises(ValueError):
        AG.render(kind, URL, "ABCD'; x", None)


def test_the_commands_check_the_servers_certificate_and_say_so_when_they_cannot():
    pin = {"sha256": "AB" * 32, "spki": "sha256//abc="}
    c = AG.commands("windows", URL, "ABCD-EFGH-JKLM-NPQR", pin)
    assert "AB" * 32 in c["steps"][1]["code"] and "-ExecutionPolicy Bypass" in c["steps"][2]["code"] and "by its certificate" in c["steps"][1]["text"]
    assert "--pinnedpubkey 'sha256//abc='" in AG.commands("linux", URL, "ABCD-EFGH-JKLM-NPQR", pin)["steps"][1]["code"]
    n = AG.commands("mac", "http://192.168.1.10:8443", "ABCD-EFGH-JKLM-NPQR", {})
    assert "pinnedpubkey" not in n["steps"][1]["code"] and "not checked" in n["steps"][1]["text"] and n["steps"][2]["code"] == "sudo bash /tmp/vmos-health.sh"


def test_the_certificate_pins_are_worked_out_from_the_certificate_file(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    import datetime as dt
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "vmos")])
    cert = x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1).not_valid_before(dt.datetime(2026, 1, 1)).not_valid_after(dt.datetime(2030, 1, 1)).sign(k, hashes.SHA256())
    p = tmp_path / "cert.pem"
    p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    pins = AG.pins(p)
    assert re.fullmatch(r"[0-9A-F]{64}", pins["sha256"]) and pins["spki"].startswith("sha256//") and AG.pins(tmp_path / "none.pem") == {}


# ---- the Linux program, run for real against this server ---------------------------------------------------------------------------------
def load_linux(tmp_path, monkeypatch, code="ABCD-EFGH-JKLM-NPQR"):
    monkeypatch.setenv("VMOS_AGENT_CONF", str(tmp_path / "conf"))
    monkeypatch.setenv("VMOS_AGENT_DIR", str(tmp_path / "lib"))
    monkeypatch.setenv("VMOS_AGENT_NOSERVICE", "1")
    src = tmp_path / "vmos-health.py"
    src.write_text(AG.render("linux", URL, code, {}))
    ns = {"__name__": "agent", "__file__": str(src)}
    exec(compile(src.read_text(), str(src), "exec"), ns)
    return ns


def test_the_linux_program_reads_this_computer_enrols_checks_in_and_obeys_only_the_fixed_words(lab, tmp_path, monkeypatch):
    op, core, h = lab
    if not os.path.exists("/usr/bin/dpkg-query"):
        pytest.skip("needs a Debian or Ubuntu computer")
    code = h.enrol(ADM, "Build box", "192.168.1.70", "linux", URL)["code"]
    ns = load_linux(tmp_path, monkeypatch, code)
    os.makedirs(tmp_path / "conf", exist_ok=True)
    (tmp_path / "conf" / ".apt-updated").write_text("")                                       # do not run apt-get update in the test

    def post_via_server(conf, path, body, token=None):
        h.now = time.time
        if path == "/agent/enrol":
            return h.agent_enrol(body["code"], "192.168.1.70", body["host"], body["v"])
        return h.checkin(token, "192.168.1.70", json.loads(json.dumps(body)))
    ns["post"] = post_via_server
    assert ns["install"]() == 0
    assert (tmp_path / "conf" / "agent.json").stat().st_mode & 0o777 == 0o600
    installed = (tmp_path / "lib" / "agent.py").read_text()
    assert 'CODE = ""' in installed and code not in installed
    c = h.overview()["computers"][0]
    assert c["status"] in ("healthy", "warning") and c["os"] and c["seen"] and c["agent"] == 1           # which one depends on this computer's own waiting updates
    rep = core.vuln._mdoc("oc-" + c["id"])["report"]
    assert rep["os"]["family"] == "linux" and len(rep["items"]) > 50 and rep["source"] == "agent"
    assert (tmp_path / "conf" / "status.txt").read_text().strip()
    assert ns["do"]("update-av")[0] and ns["do"]("restart")[0] and ns["do"]("rm -rf /") == (False, "Not something this program does.")
    assert ns["uninstall"]() == 0 and not (tmp_path / "conf").exists()
