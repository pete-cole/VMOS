"""Directory Services Policy: the catalog and the files it makes (vmos/dirpolicy.py), and the manager's part (vmos/dirpolicysvc.py) in a preview and against a stand-in for the directory
server. The guest program's own gpo.* commands were run against a real Samba domain separately (tests/test_dir_policy_agent.py when Samba is installed)."""
import base64
import json
import pathlib
import re
import struct
import time

import pytest

from conftest import ADM
from test_directory import DC_PW, core, made, rig, preview  # noqa: F401  (fixtures)
from vmos import dirpolicy as P
from vmos.dirchan import ChanError
from vmos.dirmodel import DirError

CTX = {"realm": "lab.local"}


# ---- the file formats --------------------------------------------------------------------------------------------------------------
def test_registry_pol_has_the_windows_layout_and_reads_back():
    raw = P.preg_encode([("Software\\Policies\\X", "A", "dword", 1), ("Software\\Policies\\X", "B", "sz", "hi"), ("Software\\Policies\\X", "C", "multi", ["a", "b"])])
    assert raw[:8] == b"PReg\x01\x00\x00\x00"
    assert raw[8:10] == "[".encode("utf-16-le") and raw.endswith("]".encode("utf-16-le"))
    assert P.preg_decode(raw) == [("Software\\Policies\\X", "A", "dword", 1), ("Software\\Policies\\X", "B", "sz", "hi"), ("Software\\Policies\\X", "C", "multi", ["a", "b"])]
    one = P.preg_encode([("K", "N", "dword", 5)])                       # [K\0;N\0;<type 4>;<size 4>;<5>]
    body = one[8:].decode("utf-16-le", "ignore")
    assert body.startswith("[K\x00;N\x00;") and struct.pack("<I", 5) in one


@pytest.mark.parametrize("bad", [b"", b"PReg", b"XXXX\x01\x00\x00\x00", P.PREG_HEAD + b"[", P.preg_encode([("K", "N", "dword", 1)])[:-4]])
def test_a_damaged_policy_file_is_refused_in_words_not_with_a_crash(bad):
    with pytest.raises(ValueError):
        P.preg_decode(bad)


def test_audit_file_names_each_sub_category_by_its_windows_id():
    csv = P.audit_encode({"Audit Logon": 3, "Audit Logoff": 1}).decode().split("\r\n")
    assert csv[0] == "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value"
    assert csv[1] == ",System,Audit Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3"
    assert P.audit_decode(P.audit_encode({"Audit Logon": 3, "Audit Process Creation": 1})) == {"Audit Logon": 3, "Audit Process Creation": 1}


# ---- the catalog -------------------------------------------------------------------------------------------------------------------
def test_the_catalog_is_consistent():
    assert len(P.CATALOG) >= 55 and len({s["id"] for s in P.CATALOG}) == len(P.CATALOG)
    for s in P.CATALOG:
        assert s["area"] in P.AREAS and s["title"] and len(s["help"]) > 20 and s["kind"] in ("toggle", "choice", "number", "text", "group"), s["id"]
        assert s["os"] in ("windows", "linux") and s["scope"] in ("computer", "user")
        pub = P.public_setting(s)
        assert pub["id"] == s["id"] and "make" not in pub and "options" not in pub and json.dumps(pub)
    assert all(any(s["area"] == a for s in P.CATALOG) for a in P.AREAS)


@pytest.mark.parametrize("st", P.CATALOG, ids=lambda s: s["id"])
def test_every_value_of_every_setting_is_written_and_read_back_exactly(st):
    vals = [v for v, _ in st["values"]] if st["kind"] in ("toggle", "choice") else [st["lo"], st["default"], st["hi"]] if st["kind"] == "number" else [st["default"] or "abc"]
    for v in vals:
        c = P.compile_policy({st["id"]: v}, None, CTX)
        assert not c["problems"], c["problems"]
        assert P.decode_files(c["files"], CTX) == {"settings": {st["id"]: v}, "raw": []}, (st["id"], v)


def test_two_settings_never_write_the_same_value():
    seen = {}
    for st in P.CATALOG:
        sample = [st["default"]] if st["kind"] != "choice" and st["kind"] != "toggle" else [v for v, _ in st["values"]]
        for v in sample:
            for it in st["make"](v if st["kind"] not in ("number",) else int(v), CTX):
                if it[0] == "reg":
                    loc = (it[1], it[2].lower(), it[3].lower())
                    assert seen.setdefault(loc, st["id"]) == st["id"], (loc, st["id"], seen[loc])


def test_numbers_and_texts_are_checked():
    for sid, v in (("signin_idle_lock", 0), ("signin_idle_lock", 241), ("signin_idle_lock", "5"), ("signin_idle_lock", 5.5), ("signin_notice_title", ""), ("signin_notice_title", "x" * 101),
                   ("fw_on", "maybe"), ("def_scan_hour", 24), ("linux_sudo", "a; rm -rf /"), ("linux_sudo", "x\nALL"), ("user_wallpaper", "a\nb")):
        c = P.compile_policy({sid: v}, None, CTX)
        assert c["problems"] and c["files"] == {"machine_pol": None, "user_pol": None, "audit": None}, (sid, v)
    assert P.compile_policy({"nope": 1})["problems"]


def test_a_setting_for_people_cannot_be_limited_to_computers():
    ok = P.compile_policy({"user_no_cmd": "on"}, None, CTX, "domain")
    assert not ok["problems"] and ok["files"]["user_pol"] and ok["files"]["machine_pol"] is None and ok["user_ext"] == "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F73-3407-48AE-BA88-E8213C6761F1}]"
    bad = P.compile_policy({"user_no_cmd": "on", "fw_on": "on"}, None, CTX, "machines")
    assert len(bad["problems"]) == 1 and "follows the person" in bad["problems"][0] and bad["files"]["user_pol"] is None and bad["files"]["machine_pol"]


def test_extension_lists_follow_windows_rules():
    c = P.compile_policy({"fw_on": "on", "audit_logon": "on"}, None, CTX)
    assert c["machine_ext"] == "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}][{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]"
    reg = P.preg_decode(c["files"]["machine_pol"])
    assert ("System\\CurrentControlSet\\Control\\Lsa", "SCENoApplyLegacyAuditPolicy", "dword", 1) in reg          # the sub-categories only count when this is on
    assert P.compile_policy({"fw_on": "on"})["machine_ext"].count("[") == 1 and P.compile_policy({"fw_on": "on"})["user_ext"] == ""
    assert P.compile_policy({})["machine_ext"] == ""


def test_registry_values_added_by_hand_are_checked_and_kept():
    raw = [{"scope": "machine", "key": "Software\\Policies\\Contoso", "name": "Level", "type": "dword", "data": "7"}, {"scope": "user", "key": "Software\\Policies\\Contoso", "name": "Hello", "type": "sz", "data": "hi"}]
    c = P.compile_policy({}, raw, CTX)
    assert not c["problems"] and ("Software\\Policies\\Contoso", "Level", "dword", 7) in P.preg_decode(c["files"]["machine_pol"])
    d = P.decode_files(c["files"], CTX)
    assert d["settings"] == {} and {(e["scope"], e["name"], e["data"]) for e in d["raw"]} == {("machine", "Level", 7), ("user", "Hello", "hi")}
    for bad in ({"key": "HKLM\\Software\\X", "name": "a", "type": "dword", "data": 1}, {"key": "", "name": "a", "type": "dword", "data": 1}, {"key": "K", "name": "", "type": "sz", "data": "x"},
                {"key": "K", "name": "a", "type": "dword", "data": "abc"}, {"key": "K", "name": "a", "type": "dword", "data": -1}, {"key": "K", "name": "a", "type": "binary", "data": "x"}, {"key": "K", "name": "a", "type": "sz", "data": "a\x00b"}):
        assert P.clean_raw([bad])[1], bad
    assert P.compile_policy({}, [{"scope": "user", "key": "K", "name": "a", "type": "sz", "data": "x"}], CTX, "machines")["problems"]


def test_values_that_stay_behind_are_named_so_the_review_can_say_so():
    assert P.compile_policy({"net_smb1": "on"})["tattoo"] and not P.compile_policy({"fw_on": "on"})["tattoo"]


# ---- the ready-made policies -------------------------------------------------------------------------------------------------------
def test_every_ready_made_policy_is_valid_and_comes_back_as_it_went_in():
    assert len(P.TEMPLATES) >= 28 and len({t["id"] for t in P.TEMPLATES}) == len(P.TEMPLATES)
    assert sum(t["target"] == "domain" for t in P.TEMPLATES) >= 15 and sum(t["target"] == "machine" for t in P.TEMPLATES) >= 10
    for t in P.TEMPLATES:
        assert t["blurb"] and t["why"] and t["source"] and t["os"] in ("windows", "windows_client", "windows_server", "linux") and (t["settings"] or t["account"]), t["id"]
        for sid, v in t["settings"].items():
            assert sid in P.BY_ID and not P.check_value(P.BY_ID[sid], v), (t["id"], sid)
            if t["target"] == "machine":
                assert P.BY_ID[sid]["scope"] == "computer", (t["id"], sid)                # per-person settings cannot follow a single computer
            assert (P.BY_ID[sid]["os"] == "linux") == (t["os"] == "linux"), (t["id"], sid)
        if t["settings"]:
            c = P.compile_policy(t["settings"], None, CTX, "machines" if t["target"] == "machine" else "domain")
            assert not c["problems"], (t["id"], c["problems"])
            assert P.decode_files(c["files"], CTX) == {"settings": t["settings"], "raw": []}, t["id"]
        pub = P.public_template(t)
        assert pub["changes"] and json.dumps(pub)                                       # nothing in it is code: it can be sent to the page


def test_the_baseline_includes_password_rules_that_the_directory_accepts():
    from vmos.dirmodel import clean_policy
    assert clean_policy(P.T_BY_ID["dom_baseline"]["account"])["min_len"] == 14 and clean_policy(P.T_BY_ID["dom_passwords"]["account"])["lock_threshold"] == 5


def test_a_policy_says_which_computers_it_can_go_to():
    assert P.template_fits("windows", "linux") == "Windows-only policy — it cannot be applied to a Linux computer."
    assert P.template_fits("linux", "windows_client").startswith("Linux-only") and P.template_fits("windows_client", "windows_server") and P.template_fits("windows_server", "windows_client")
    assert P.template_fits("windows", "windows_server") == "" and P.template_fits("windows_client", "windows_client") == "" and P.template_fits("linux", "linux") == ""
    assert P.template_fits("windows", "mac") and P.template_fits("windows", "unknown") == ""
    assert P.computer_kind("Windows Server 2022 Standard") == "windows_server" and P.computer_kind("Windows 11 Pro 10.0 (22631)") == "windows_client"
    assert P.computer_kind("Ubuntu 22.04") == "linux" and P.computer_kind("") == "unknown" and P.computer_kind("macOS 14") == "mac"
    assert P.settings_fit({"fw_on": "on"}, [], "linux") and not P.settings_fit({"linux_issue": "x"}, [], "linux") and P.settings_fit({"linux_issue": "x"}, [], "windows_client")
    assert not P.settings_fit({}, [{"scope": "machine"}], "windows_client")


# ---- what a computer ends up with ---------------------------------------------------------------------------------------------------
def _pol(guid, name, settings, applies=None, enabled=True, linked=True, raw=()):
    return {"guid": guid, "name": name, "linked": linked, "enabled": enabled, "applies": applies or {"all": True, "names": []}, "values": settings, "raw": list(raw)}


def test_the_last_policy_wins_and_the_losers_are_listed():
    pols = [_pol("{A}", "Base", {"fw_on": "on", "signin_idle_lock": 15}), _pol("{B}", "Kiosk", {"signin_idle_lock": 5}, {"all": False, "names": ["pc1"]}),
            _pol("{C}", "Others", {"signin_idle_lock": 1}, {"all": False, "names": ["PC9"]}), _pol("{D}", "Off", {"fw_on": "off"}, enabled=False), _pol("{E}", "Unlinked", {"fw_on": "off"}, linked=False)]
    e = P.effective({"name": "PC1", "os": "Windows 11 Pro"}, pols, ["{A}", "{B}", "{C}", "{D}", "{E}"])
    by = {s["id"]: s for s in e["settings"]}
    assert by["signin_idle_lock"]["label"] == "5 minutes" and by["signin_idle_lock"]["by"] == "Kiosk" and by["signin_idle_lock"]["overridden"] == [{"by": "Base", "label": "15 minutes"}]
    assert by["fw_on"]["by"] == "Base" and [p["name"] for p in e["policies"]] == ["Base", "Kiosk"]
    assert {(s["name"], s["why"]) for s in e["skipped"]} == {("Others", "Meant for other computers"), ("Off", "Switched off")}


def test_a_linux_computer_gets_only_what_applies_to_it_and_is_told_the_rest_cannot():
    pols = [_pol("{A}", "Base", {"fw_on": "on", "linux_issue": "Hello"}), _pol("{B}", "Sudo", {"linux_sudo": "Domain Admins"})]
    e = P.effective({"name": "LAB", "os": "Ubuntu 22.04"}, pols, ["{A}", "{B}"])
    assert sorted(s["id"] for s in e["settings"]) == ["linux_issue", "linux_sudo"] and e["computer"]["kind"] == "linux"
    assert [n["id"] for n in e["not_applicable"]] == ["fw_on"] and "cannot be applied to a Linux computer" in e["not_applicable"][0]["why"]
    assert any("samba-gpupdate" in n for n in e["notes"])
    w = P.effective({"name": "PC1", "os": "Windows 11"}, pols, ["{A}", "{B}"])
    assert [s["id"] for s in w["settings"]] == ["fw_on"] and {n["id"] for n in w["not_applicable"]} == {"linux_issue", "linux_sudo"}


# ---- the stand-in for the directory server's commands ----------------------------------------------------------------------------------
def test_the_stand_in_behaves_like_the_real_commands():
    dc = P.DemoDC("lab.local", ["PC1", "PC2"])
    mp = base64.b64encode(P.preg_encode([("Software\\Policies\\X", "A", "dword", 1)])).decode()
    r = dc.handle("gpo.write", {"name": "One", "files": {"machine_pol": mp}, "machine_ext": "[x]", "filter": ["pc1"], "link": True})
    g = r["guid"]
    assert r["version"] == 1 and r["created"] and g.startswith("{") and g.upper() == g
    assert dc.handle("gpo.write", {"guid": g, "files": {"machine_pol": mp}})["version"] == 1                               # same content: the version stays
    assert dc.handle("gpo.write", {"guid": g, "files": {"meta": base64.b64encode(b"{}").decode()}})["version"] == 1       # a note is not a change
    mp2 = base64.b64encode(P.preg_encode([("Software\\Policies\\X", "A", "dword", 2)])).decode()
    assert dc.handle("gpo.write", {"guid": g, "files": {"machine_pol": mp2}})["version"] == 2
    s = next(p for p in dc.handle("gpo.list", {})["policies"] if p["guid"] == g)
    assert s["applies"] == {"all": False, "names": ["PC1"]} and s["links"][0]["place"] == 2 and not s["links"][0]["off"]
    for args, msg in (({"name": "one", "files": {}}, "already exists"), ({"guid": "{31B2F340-016D-11D2-945F-00C04FB984F9}"}, "built-in"), ({"guid": g, "filter": ["NOPE"]}, "not in the domain"), ({"name": ""}, "name")):
        with pytest.raises(DirError, match=msg):
            dc.handle("gpo.write", args)
    assert dc.handle("gpo.link", {"guid": g, "off": True})["order"] and next(p for p in dc.handle("gpo.list", {})["policies"] if p["guid"] == g)["links"][0]["off"]
    assert dc.handle("gpo.delete", {"guid": g}) == {"deleted": g} and g not in str(dc.handle("gpo.list", {}))
    with pytest.raises(DirError, match="Unknown request"):
        dc.handle("gpo.nope", {})


# ---- the manager, in a preview ---------------------------------------------------------------------------------------------------------
def _ready_preview(preview):
    core, d = preview
    d.create({"domain": "lab.local", "clients": ["machines"]}, ADM, DC_PW)
    for _ in range(3000):
        if d.job["state"] != "running":
            break
        time.sleep(0.01)
    assert d.conf()["demo"]
    return core, d


def spec(**kw):
    return {"name": "My policy", "settings": {"fw_on": "on", "signin_idle_lock": 10}, "raw": [], "target": {"mode": "domain", "computers": []}, **kw}


def test_the_preview_starts_with_policies_made_by_the_real_code_and_a_list_of_computers(preview):
    core, d = _ready_preview(preview)
    ov = d.policy_overview()
    names = [p["name"] for p in ov["policies"]]
    assert "Recommended baseline for every computer" in names and "Design PC: no USB drives" in names and "Linux login warning" in names and "Default Domain Policy" in names
    base = next(p for p in ov["policies"] if p["template"] == "dom_baseline")
    assert base["managed"] and base["enabled"] and base["mode"] == "domain" and base["values"]["fw_on"] == "on" and base["settings"] and not base["unreadable"]
    usb = next(p for p in ov["policies"] if p["template"] == "mach_no_usb")
    assert usb["mode"] == "machines" and usb["applies"]["names"] == ["DESIGN-PC"]
    assert {c["name"]: c["kind"] for c in ov["computers"]} == {"ACCOUNTS-PC": "windows_client", "DESIGN-PC": "windows_client", "LAB-LINUX": "linux"}
    assert ov["needs_update"] is False and ov["strongest_first"] == list(reversed(ov["order"])) and ov["account"]["min_len"] >= 8


def test_applying_needs_the_password_and_changes_nothing_without_it(preview):
    core, d = _ready_preview(preview)
    before = [p["guid"] for p in d.policy_overview()["policies"]]
    with pytest.raises(Exception):
        d.policy_apply("wrong-admin-password", spec())
    assert [p["guid"] for p in d.policy_overview()["policies"]] == before


def test_make_change_switch_off_order_and_delete_a_policy(preview):
    core, d = _ready_preview(preview)
    r = d.policy_apply(ADM, spec())
    g = r["guid"]
    p = next(x for x in r["overview"]["policies"] if x["guid"] == g)
    assert p["name"] == "My policy" and p["enabled"] and p["managed"] and p["kind"] == "custom" and p["values"] == {"fw_on": "on", "signin_idle_lock": 10} and p["place"] == len(r["overview"]["order"])
    assert r["overview"]["strongest_first"][0] == g                                       # the newest policy is the strongest
    v1 = p["version"]
    r = d.policy_apply(ADM, spec(guid=g, name="Renamed", settings={"fw_on": "off", "signin_idle_lock": 10}))
    p = next(x for x in r["overview"]["policies"] if x["guid"] == g)
    assert p["name"] == "Renamed" and p["values"]["fw_on"] == "off" and p["version"] > v1
    ov = d.policy_state(ADM, g, False)
    assert next(x for x in ov["policies"] if x["guid"] == g)["enabled"] is False
    ov = d.policy_state(ADM, g, True)
    assert next(x for x in ov["policies"] if x["guid"] == g)["enabled"] is True
    other = d.policy_apply(ADM, spec(name="Second"))["guid"]
    ov = d.policy_order(ADM, [g, other] + [x for x in d.policy_overview()["strongest_first"] if x not in (g, other)])
    assert ov["strongest_first"][:2] == [g, other]
    with pytest.raises(DirError, match="Refresh"):
        d.policy_order(ADM, ["{00000000-0000-0000-0000-000000000000}"])
    ov = d.policy_delete(ADM, g)
    assert g not in [x["guid"] for x in ov["policies"]]
    with pytest.raises(DirError, match="built-in"):
        d.policy_delete(ADM, "{31B2F340-016D-11D2-945F-00C04FB984F9}")
    with pytest.raises(DirError, match="does not exist"):
        d.policy_delete(ADM, g)


def test_a_policy_for_chosen_computers_is_checked_against_each_computer(preview):
    core, d = _ready_preview(preview)
    mine = spec(name="Just design", target={"mode": "machines", "computers": ["design-pc"]})
    r = d.policy_apply(ADM, mine)
    p = next(x for x in r["overview"]["policies"] if x["guid"] == r["guid"])
    assert p["mode"] == "machines" and p["applies"]["names"] == ["DESIGN-PC"]
    for target, why in ((["LAB-LINUX"], "Windows-only policy — it cannot be applied to a Linux computer."), (["NOPE"], "not a computer of this domain"), ([], "at least one computer")):
        pl = d.policy_plan(spec(name="X", target={"mode": "machines", "computers": target}))
        assert pl["ok"] is False and why in " ".join(pl["problems"])
        with pytest.raises(DirError, match="Windows-only|not a computer|at least one"):
            d.policy_apply(ADM, spec(name="X", target={"mode": "machines", "computers": target}))
    lin = d.policy_plan(spec(name="Banner", settings={"linux_issue": "hi"}, target={"mode": "machines", "computers": ["ACCOUNTS-PC"]}))
    assert "Linux-only policy — it cannot be applied to a Windows computer." in " ".join(lin["problems"])
    ok = d.policy_plan(spec(name="Banner", settings={"linux_issue": "hi"}, target={"mode": "machines", "computers": ["LAB-LINUX"]}))
    assert ok["ok"] and any("samba-gpupdate" in n for n in ok["notes"])
    mix = d.policy_plan(spec(name="Both", settings={"user_no_cmd": "on"}, target={"mode": "machines", "computers": ["DESIGN-PC"]}))
    assert not mix["ok"] and "follows the person" in mix["problems"][0]


def test_the_review_tells_what_will_happen_before_anything_does(preview):
    core, d = _ready_preview(preview)
    pl = d.policy_plan(spec(settings={"net_smb1": "on", "signin_lsa": "on", "fw_on": "on"}))
    assert pl["ok"] and [c["id"] for c in pl["changes"]] == ["fw_on", "net_smb1", "signin_lsa"] or {c["id"] for c in pl["changes"]} == {"fw_on", "net_smb1", "signin_lsa"}
    assert set(pl["restart"]) == {"Turn off the old SMB 1 file-sharing protocol", "Protect the sign-in service from password-stealing tools"} and pl["tattoo"] and any("stay on a computer" in n for n in pl["notes"])
    for bad in (spec(name=""), spec(settings={}), spec(settings={"fw_on": "perhaps"}), spec(name="x" * 65)):
        assert d.policy_plan(bad)["ok"] is False


def test_a_template_with_password_rules_changes_the_domain_rules_too(preview):
    core, d = _ready_preview(preview)
    t = P.T_BY_ID["dom_passwords"]
    r = d.policy_apply(ADM, {"name": "", "template": "dom_passwords", "settings": {}, "raw": [], "target": {"mode": "domain", "computers": []}, "account": {**t["account"], "min_len": 16}})
    assert r["account"] is True and d.conf()["policy"]["min_len"] == 16 and r["overview"]["account"]["min_len"] == 16 and "guid" in r and r["guid"] == ""
    with pytest.raises(DirError, match="every account"):
        d.policy_apply(ADM, spec(account=t["account"], target={"mode": "machines", "computers": ["DESIGN-PC"]}))
    with pytest.raises(DirError, match="between"):
        d.policy_apply(ADM, spec(account={**t["account"], "min_len": 3}))
    r = d.policy_apply(ADM, {"name": "Baseline mine", "template": "dom_baseline", "settings": dict(P.T_BY_ID["dom_baseline"]["settings"]), "raw": [], "target": {"mode": "domain", "computers": []}, "account": P.T_BY_ID["dom_baseline"]["account"]})
    p = next(x for x in r["overview"]["policies"] if x["guid"] == r["guid"])
    assert p["kind"] == "template" and p["template"] == "dom_baseline" and p["template_title"] == P.T_BY_ID["dom_baseline"]["title"] and p["values"] == P.T_BY_ID["dom_baseline"]["settings"]


def test_a_policy_not_made_here_is_shown_and_can_be_switched_off_but_not_edited(preview):
    core, d = _ready_preview(preview)
    d._pol_dc()                                                                        # the stand-in directory server
    raw = base64.b64encode(P.preg_encode([("Software\\Policies\\Contoso", "Level", "dword", 3), ("Software\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile", "EnableFirewall", "dword", 1)])).decode()
    g = d._pol_dc().handle("gpo.write", {"name": "Made by hand", "files": {"machine_pol": raw}, "link": True})["guid"]
    p = next(x for x in d.policy_overview()["policies"] if x["guid"] == g)
    assert not p["managed"] and p["values"] == {} and [(e["name"], e["data"]) for e in p["raw"]] == [("Level", 3), ("EnableFirewall", 1)] or "fw_on" in p["values"]
    with pytest.raises(DirError, match="not made in Yado One"):
        d.policy_apply(ADM, spec(guid=g))
    assert next(x for x in d.policy_state(ADM, g, False)["policies"] if x["guid"] == g)["enabled"] is False
    d._pol_dc().handle("gpo.write", {"name": "Broken", "files": {"machine_pol": base64.b64encode(b"junk").decode()}, "link": True})
    assert next(x for x in d.policy_overview()["policies"] if x["name"] == "Broken")["unreadable"] is True


def test_what_a_computer_ends_up_with(preview):
    core, d = _ready_preview(preview)
    e = d.policy_effective("design-pc")
    assert e["computer"]["kind"] == "windows_client" and [p["name"] for p in e["policies"]] == ["Default Domain Policy", "Recommended baseline for every computer", "Design PC: no USB drives"]
    by = {s["id"]: s for s in e["settings"]}
    assert by["usb_storage"]["by"] == "Design PC: no USB drives" and by["usb_storage"]["label"] == "Blocked completely" and by["fw_on"]["by"].startswith("Recommended") and e["account"]["min_len"] >= 8
    a = d.policy_effective("ACCOUNTS-PC")
    assert "usb_storage" not in {s["id"] for s in a["settings"]} and any(s["name"] == "Design PC: no USB drives" and s["why"] == "Meant for other computers" for s in a["skipped"])
    lx = d.policy_effective("LAB-LINUX")
    assert lx["computer"]["kind"] == "linux" and "linux_issue" in {s["id"] for s in lx["settings"]} and lx["not_applicable"] and all("Linux" in n["why"] for n in lx["not_applicable"])
    with pytest.raises(DirError, match="not in the domain"):
        d.policy_effective("NOPE")


def test_saved_policies_are_kept_for_later(preview):
    core, d = _ready_preview(preview)
    lib = d.policy_library_save("Front desk", "Used on reception", {"fw_on": "on", "usb_storage": "block"}, [])
    assert len(lib) == 1 and lib[0]["name"] == "Front desk" and lib[0]["settings"] == {"fw_on": "on", "usb_storage": "block"}
    assert d.policy_overview()["library"][0]["id"] == lib[0]["id"]
    lib = d.policy_library_save("Front desk", "Used on the front desk", {"fw_on": "on"}, [], lib[0]["id"])                # saving over it
    assert len(lib) == 1 and lib[0]["description"] == "Used on the front desk"
    with pytest.raises(DirError, match="exists already"):
        d.policy_library_save("front DESK", "", {"fw_on": "on"}, [])
    for args in (("", "", {"fw_on": "on"}, []), ("Empty", "", {}, []), ("Bad", "", {"fw_on": "maybe"}, []), ("Bad", "", {"nope": 1}, []), ("Bad", "", {}, [{"key": "HKLM\\x", "name": "a", "type": "dword", "data": 1}])):
        with pytest.raises(DirError):
            d.policy_library_save(*args)
    assert d.policy_library_delete(lib[0]["id"]) == [] and d.policy_library() == []


# ---- the manager, against a stand-in for a real directory server --------------------------------------------------------------------------
def _with_policy_server(rig, agent=3):
    dc = P.DemoDC("lab.local", ["PC1", "LAB-LINUX"])
    orig = rig.g.handle
    seen = []

    def handle(cmd, args, on_event):
        if cmd.startswith("gpo."):
            seen.append((cmd, args))
            if agent < 3:
                raise ChanError("Unknown request", "failed")
            try:
                return dc.handle(cmd, args)
            except DirError as e:
                raise ChanError(str(e), "failed") from None
        if cmd == "hello":
            return {**orig(cmd, args, on_event), "agent": agent}
        if cmd == "computers.list":
            return {"computers": [{"name": "DC1", "controller": True}, {"name": "PC1", "os": "Windows 11 Pro", "controller": False}, {"name": "LAB-LINUX", "os": "Ubuntu 22.04", "controller": False}]}
        return orig(cmd, args, on_event)
    rig.g.handle = handle
    rig.d.guest["hello"] = rig.d.call("hello")                                   # what the directory server says it is
    return dc, seen


def test_the_real_path_sends_the_right_commands_and_the_password_rules_go_through_the_existing_command(rig):
    made(rig)
    dc, seen = _with_policy_server(rig)
    d = rig.d
    d.refresh_guest(force=True)
    assert d.guest["hello"]["agent"] == 3 and d.policy_overview()["policies"] and d.policy_overview()["needs_update"] is False
    r = d.policy_apply(ADM, {"name": "Baseline", "template": "dom_baseline", "settings": {"fw_on": "on"}, "raw": [], "target": {"mode": "domain", "computers": []}, "account": P.T_BY_ID["dom_baseline"]["account"]})
    write = [a for c, a in seen if c == "gpo.write"][-1]
    assert write["name"] == "Baseline" and write["link"] is True and write["filter"] == "all" and write["files"]["inf"] is None and write["machine_ext"].startswith("[{35378EAC")
    assert set(write["files"]) == {"machine_pol", "user_pol", "audit", "inf", "meta"} and base64.b64decode(write["files"]["machine_pol"])[:4] == b"PReg"
    assert any(c == "policy.set" for c, _ in rig.g.calls) and d.conf()["policy"]["min_len"] == 14 and r["guid"]
    r2 = d.policy_apply(ADM, {"guid": r["guid"], "name": "Baseline", "template": "dom_baseline", "settings": {"fw_on": "on"}, "raw": [], "target": {"mode": "machines", "computers": ["pc1"]}})
    assert [a for c, a in seen if c == "gpo.write"][-1]["filter"] == ["PC1"]
    assert next(p for p in r2["overview"]["policies"] if p["guid"] == r["guid"])["applies"]["names"] == ["PC1"]
    e = d.policy_effective("PC1")
    assert e["settings"] and d.policy_effective("LAB-LINUX")["skipped"][0]["why"] == "Meant for other computers"


def test_a_directory_server_with_an_older_system_disc_is_told_what_to_do(rig):
    made(rig)
    _with_policy_server(rig, agent=2)
    rig.d.refresh_guest(force=True)
    assert rig.d.guest["hello"]["agent"] == 2
    ov = rig.d.policy_overview()
    assert ov["needs_update"] is True and ov["policies"] == [] and ov["computers"]
    with pytest.raises(DirError, match="newer system disc"):
        rig.d.policy_apply(ADM, spec())
    with pytest.raises(DirError, match="newer system disc"):
        rig.d.policy_effective("PC1")


def test_a_directory_server_that_is_off_still_shows_the_catalog_and_says_why_it_cannot_apply(rig):
    rig.make_conf(ready=True)
    ov = rig.d.policy_overview()
    assert ov["offline"] and ov["policies"] == []
    assert len(rig.d.policy_catalog()["templates"]) >= 28
    with pytest.raises(DirError):
        rig.d.policy_apply(ADM, spec())


# ---- the health-check deploy GPO (install the check-in program on domain computers at start-up, straight into SYSVOL) ------------
def test_the_startup_script_index_is_utf16_le_with_a_bom_crlf_and_names_the_script():
    raw = P.psscripts_ini()
    assert raw[:2] == b"\xff\xfe"                                            # UTF-16 LE BOM, the way Group Policy writes psscripts.ini
    text = raw.decode("utf-16")
    assert "[Startup]" in text and f"0CmdLine={P.DEPLOY_SCRIPT_NAME}" in text and "0Parameters=" in text
    assert "\r\n" in text and text.endswith("\r\n")


def test_the_builder_and_the_guest_agent_agree_on_the_deploy_script_filename():
    # The guest agent (standalone, imports samba) can't be imported here, so read its source and check GPO_FILES["ps_startup"]
    # ends in the same filename the host builds, or Windows would run no script / the agent would write the file in the wrong place.
    src = (pathlib.Path(__file__).resolve().parents[1] / "tools/directory/overlay/usr/local/lib/vmos-dir/agent.py").read_text()
    m = re.search(r'"ps_startup":\s*\(([^)]*)\)', src)
    assert m, "agent.py has no ps_startup entry in GPO_FILES"
    assert P.DEPLOY_SCRIPT_NAME in m.group(1)
    assert '"Scripts", "Startup"' in m.group(1)                              # under Machine\Scripts\Startup


def test_deploy_writes_the_script_the_index_and_the_scripts_extension_links_it_and_is_idempotent(preview):
    core, d = _ready_preview(preview)
    script = "<# Yado One health deploy #>\nWrite-Host 'install'"
    r = d.deploy_health_agent(ADM, script)
    assert r["created"] is True and r["name"] == P.DEPLOY_GPO_NAME and r["linked_all"] is True
    pol = next(p for p in r["overview"]["policies"] if p["name"] == P.DEPLOY_GPO_NAME)
    assert pol["managed"] and pol["mode"] == "domain" and pol["enabled"] and pol["kind"] == "deploy"
    guid = pol["guid"]
    stored = d._pdc.p[guid]                                                  # the stand-in directory's view of what was written
    assert stored["files"]["ps_startup"].decode("utf-8") == script          # the start-up PowerShell script
    assert stored["files"]["psscripts_ini"] == P.psscripts_ini()            # the index that names it
    assert stored["mext"] == P.SCRIPTS_CSE                                   # the Scripts client-side extension, so Windows runs it
    # applying it again updates the SAME policy (fresh secret/script), never a duplicate
    r2 = d.deploy_health_agent(ADM, script + "\n# rotated")
    assert r2["created"] is False and r2["guid"] == guid
    assert sum(1 for p in r2["overview"]["policies"] if p["name"] == P.DEPLOY_GPO_NAME) == 1
    assert d._pdc.p[guid]["files"]["ps_startup"].decode("utf-8").endswith("# rotated")


def test_deploy_needs_the_admin_password(preview):
    core, d = _ready_preview(preview)
    with pytest.raises(Exception):
        d.deploy_health_agent("wrong-admin-password", "Write-Host hi")
    assert not any(p["name"] == P.DEPLOY_GPO_NAME for p in d.policy_overview()["policies"])


def test_deploy_refuses_a_same_named_policy_that_was_not_made_in_yado_one(preview):
    core, d = _ready_preview(preview)
    d._pol_dc()                                                              # bring the stand-in directory into being so we can plant a policy in it
    d._pdc.p["{DEADBEEF-0000-0000-0000-000000000001}"] = {                   # a policy with the reserved name but no Yado One meta
        "name": P.DEPLOY_GPO_NAME, "ver": 0, "created": d._pdc._stamp(), "changed": d._pdc._stamp(),
        "mext": "", "uext": "", "off": False, "filter": "all", "files": {}}
    with pytest.raises(DirError):
        d.deploy_health_agent(ADM, "Write-Host hi")
