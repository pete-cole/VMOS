"""Windows policy templates for Directory Services Policy (vmos/dirtemplates.py): importing a zip of ADMX/ADML files, finding settings, writing them the way the Group Policy editor does,
and the manager's part (vmos/dirpolicysvc.py). The templates are made up (tests/admx_fixtures.py): Microsoft's own files are never kept in the repository. A test on a real PolicyDefinitions
zip runs only when VMOS_TEST_ADMX_ZIP names one."""
import base64
import io
import os
import zipfile

import pytest

from conftest import ADM
from test_directory import core, made, rig, preview  # noqa: F401  (fixtures)
from test_dir_policy import _ready_preview, spec
from vmos import dirpolicy as P
from vmos import dirtemplates as T
from vmos.dirmodel import DirError
from admx_fixtures import APPS, APPS_TXT, BASE, K, adml, admx, make_zip


@pytest.fixture
def tpl(tmp_path):
    t = T.Templates(tmp_path / "tpl")
    t.import_zip(make_zip(), "PolicyDefinitions.zip")
    return t


def reg(res):
    return [(i[3], i[4], i[5]) for i in res["reg"]]


# ---- reading the zip -----------------------------------------------------------------------------------------------------------------
def test_a_zip_becomes_a_catalog_with_microsofts_words_and_the_categories_of_every_file(tpl):
    st = tpl.status()
    assert st["imported"] and st["count"] == 7 and st["files"] == 2 and st["lang"] == "en-US" and st["sources"][0]["name"] == "PolicyDefinitions.zip"
    d = tpl.detail("apps/Toggle@m")
    assert d["title"] == "Turn the toggle off" and d["path"] == "System / Test applications / Sub group" and d["support"] == "At least Windows 10"
    assert d["explain"] == "Turns it off.\n\nSecond paragraph."                  # the indentation of the file is gone, the paragraphs stay
    assert tpl.detail("apps/Hidden@m")["path"] == "Missing"                       # its category is in a file that is not in the zip


def test_the_catalog_is_one_file_in_the_state_folder_and_survives_a_restart(tmp_path, tpl):
    assert tpl.file.exists() and (tpl.file.stat().st_mode & 0o077) == 0
    again = T.Templates(tpl.folder)
    assert again.status()["count"] == 7 and again.search("toggle")["total"] == 1
    assert [p.name for p in tpl.folder.iterdir()] == ["admx-catalog.json.gz"]


def test_utf16_files_and_other_encodings_are_read():
    txt = APPS.replace('encoding="utf-8"', 'encoding="unicode"')
    z = make_zip(apps=txt.encode("utf-16"), apps_txt=APPS_TXT.replace('encoding="utf-8"', 'encoding="unicode"').encode("utf-16"))
    assert T.build(z)["pols"] and len(T.build(z)["pols"]) == 7
    z = make_zip(apps=b"\xef\xbb\xbf" + APPS.encode())
    assert len(T.build(z)["pols"]) == 7


def test_other_languages_are_used_only_when_english_is_missing():
    assert T.build(make_zip())["lang"] == "en-US"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.admx", APPS)
        z.writestr("PolicyDefinitions/de-DE/a.adml", adml({"Apps": "Testanwendungen", "Toggle": "Schalter"}))
        z.writestr("b.admx", BASE)
    b = T.build(buf.getvalue())
    assert b["lang"] == "de-DE" and next(r for r in b["pols"] if r["name"] == "Toggle")["title"] == "Schalter" and b["no_text"] == ["b"]


def test_a_template_file_without_words_still_shows_its_settings():
    z = make_zip()
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(z)) as src, zipfile.ZipFile(buf, "w") as dst:
        for n in src.namelist():
            if n != "PolicyDefinitions/en-US/apps.adml" and "de-DE" not in n:
                dst.writestr(n, src.read(n))
    b = T.build(buf.getvalue())
    assert next(r for r in b["pols"] if r["name"] == "Toggle")["title"] == "Toggle" and "apps" in b["no_text"]            # the name stands in for the missing words


@pytest.mark.parametrize("data", [b"not a zip", b""])
def test_things_that_are_not_templates_are_refused_in_words(data):
    with pytest.raises(T.TemplateError, match="not a zip file"):
        T.build(data)


def test_a_zip_without_templates_or_with_too_much_is_refused(monkeypatch):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("readme.txt", "hi")
    with pytest.raises(T.TemplateError, match="No .admx files"):
        T.build(buf.getvalue())
    monkeypatch.setattr(T, "MAX_MEMBERS", 3)
    with pytest.raises(T.TemplateError, match="too many files"):
        T.build(make_zip())
    monkeypatch.setattr(T, "MAX_MEMBERS", 5000)
    monkeypatch.setattr(T, "MAX_TOTAL", 1000)
    with pytest.raises(T.TemplateError, match="larger once unpacked"):
        T.build(make_zip())
    monkeypatch.setattr(T, "MAX_TOTAL", 400 << 20)
    monkeypatch.setattr(T, "MAX_ZIP", 100)
    with pytest.raises(T.TemplateError, match="larger than"):
        T.build(make_zip())


def test_xml_that_declares_entities_or_is_broken_is_skipped_not_run():
    bomb = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><policyDefinitions><policyNamespaces/></policyDefinitions>'
    z = make_zip({"PolicyDefinitions/evil.admx": bomb, "PolicyDefinitions/broken.admx": "<policyDefinitions><oops>"})
    b = T.build(z)
    assert len(b["pols"]) == 7 and len(b["skipped"]) == 2 and any("entities" in s for s in b["skipped"]) and any("evil.admx" in s for s in b["skipped"])


def test_adding_more_templates_keeps_what_was_there_and_replaces_the_same_file(tmp_path, tpl):
    third = admx("Test.Third", "third", f'<policy name="Extra" class="Machine" displayName="Extra setting" explainText="x" key="{K}\\Extra" valueName="E"><parentCategory ref="windows:System" /></policy>',
                 using='<using prefix="windows" namespace="Test.Windows" />')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("third.admx", third)
    st = tpl.import_zip(buf.getvalue(), "third.zip", merge=True)
    assert st["count"] == 8 and [s["name"] for s in st["sources"]] == ["PolicyDefinitions.zip", "third.zip"]
    assert tpl.detail("third/Extra@m")["path"] == "System" and tpl.detail("apps/Toggle@m")["path"].startswith("System /")
    assert tpl.import_zip(buf.getvalue(), "third.zip", merge=True)["count"] == 8                         # the same file again does not double its settings
    assert tpl.import_zip(make_zip(), "again.zip")["count"] == 7                                           # without merge it starts again
    assert tpl.forget()["imported"] is False and not tpl.file.exists()


# ---- finding settings -------------------------------------------------------------------------------------------------------------------
def test_search_tree_and_scope(tpl):
    t = tpl.tree("machine")
    by = {n["title"]: n for n in t["nodes"]}
    assert t["total"] == 6 and by["System"]["n"] == 5 and by["Test applications"]["n"] == 5 and by["Missing"]["n"] == 1 and by["Sub group"]["n"] == 4 and by["Sub group"]["parent"] != ""
    u = tpl.tree("user")
    assert u["total"] == 2 and {n["title"] for n in u["nodes"]} == {"System", "Test applications"}          # a policy for Both appears for the person too
    assert [i["title"] for i in tpl.search("", "user")["items"]] == ["Hide it for people", "Many kinds of values"]
    assert tpl.search("MANY values")["items"][0]["id"] == "apps/Many@m" and tpl.search("everything at once")["total"] == 1                # words of the title and of the explanation
    assert tpl.search("Num")["total"] == 1 and tpl.search("Gone")["total"] == 1 and tpl.search("nothing like this")["total"] == 0              # a registry value name finds it too
    sub = next(n["id"] for n in t["nodes"] if n["title"] == "Sub group")
    assert [i["title"] for i in tpl.search("", "machine", sub)["items"]] == ["Drop it", "Pair of values", "Set the mode", "Turn the toggle off"]
    page = tpl.search("", "machine", "", 2, 2)
    assert page["total"] == 6 and len(page["items"]) == 2 and page["offset"] == 2
    assert tpl.search("", "machine", "", 0, 1000)["items"].__len__() == 6                                    # the page size is capped, not the answer


def test_detail_gives_everything_the_page_needs_to_draw_the_controls(tpl):
    d = tpl.detail("apps/Many@u")
    assert d["scope"] == "user" and d["notes"] == ["Read this first."] and [e["id"] for e in d["elements"]] == ["Num", "NumText", "Big", "Name", "Path", "Flag", "Pick", "Names", "Pairs", "Lines"]
    el = {e["id"]: e for e in d["elements"]}
    assert el["Num"]["label"] == "Number of days:" and el["Num"]["default"] == 30 and el["Num"]["min"] == 1 and el["Num"]["max"] == 100
    assert el["Name"]["default"] == "abc" and el["Name"]["req"] and el["Flag"]["default"] is True
    assert el["Pick"]["items"] == [{"k": "d:1", "label": "First"}, {"k": "s:b", "label": "Second"}] and el["Pick"]["default"] == "s:b"
    assert el["Pairs"]["explicit"] and el["Pairs"]["additive"] and el["Lines"]["maxn"] == 3 and "yes" not in el["Flag"]
    with pytest.raises(T.TemplateError, match="not in the imported"):
        tpl.detail("apps/User@m")                                                 # a setting for people is not a setting for computers
    with pytest.raises(T.TemplateError, match="not a setting"):
        tpl.detail("apps/User")


# ---- what is written ---------------------------------------------------------------------------------------------------------------------
def test_a_plain_toggle_writes_one_and_zero(tpl):
    assert reg(tpl.compile("apps/Toggle@m", {"state": "enabled"})) == [("Off", "dword", 1)]
    assert reg(tpl.compile("apps/Toggle@m", {"state": "disabled"})) == [("Off", "dword", 0)]
    r = tpl.compile("apps/Toggle@m", {"state": "enabled"})
    assert r["reg"][0][:3] == ("reg", "machine", K + "\\Toggle") and r["label"] == "Enabled"
    assert reg(tpl.compile("apps/User@u", {"state": "enabled"}))[0] == ("Hide", "dword", 1) and tpl.compile("apps/User@u", {"state": "enabled"})["reg"][0][1] == "user"


def test_enabled_and_disabled_values_of_every_kind(tpl):
    assert reg(tpl.compile("apps/Words@m", {"state": "enabled"})) == [("Mode", "sz", "on")] and reg(tpl.compile("apps/Words@m", {"state": "disabled"})) == [("Mode", "sz", "off")]
    assert reg(tpl.compile("apps/Drop@m", {"state": "enabled"})) == [("Gone", "dword", 5)]
    assert reg(tpl.compile("apps/Drop@m", {"state": "disabled"})) == [("**del.Gone", "sz", " ")]
    assert reg(tpl.compile("apps/Pair@m", {"state": "enabled"})) == [("A", "dword", 1), ("B", "sz", "yes")]
    assert reg(tpl.compile("apps/Pair@m", {"state": "disabled"})) == [("**del.A", "sz", " "), ("**del.B", "sz", " ")]          # only an enabled list: Disabled is told by taking the values away


def test_every_kind_of_element_is_written_where_the_template_says(tpl):
    full = {"state": "enabled", "values": {"Num": 45, "NumText": 7, "Big": 5_000_000_000, "Name": "Pete", "Path": "%APPDATA%\\x", "Flag": True, "Pick": "s:b", "Names": ["one", " two "], "Pairs": ["h1=a", "h2 = b"], "Lines": ["x", "y"]}}
    r = tpl.compile("apps/Many@m", full)
    assert r["ok"], r["problems"]
    got = {(i[2], i[3]): (i[4], i[5]) for i in r["reg"]}
    assert got[(K + "\\Many", "Enabled")] == ("dword", 1) and got[(K + "\\Many", "Num")] == ("dword", 45) and got[(K + "\\Many", "NumText")] == ("sz", "7")
    assert got[(K + "\\Many", "Big")] == ("qword", 5_000_000_000) and got[(K + "\\Many", "Name")] == ("sz", "Pete") and got[(K + "\\Many", "Path")] == ("expand", "%APPDATA%\\x")
    assert got[(K + "\\Many", "Flag")] == ("dword", 7) and got[(K + "\\Many", "Extra")] == ("dword", 1)                       # a checked box: its true value and its trueList
    assert got[(K + "\\Many", "Pick")] == ("sz", "b") and got[(K + "\\Many", "**del.Old")] == ("sz", " ")                       # the choice's own value and its valueList
    assert got[(K + "\\Many", "Lines")] == ("multi", ["x", "y"])
    names = [(i[3], i[5]) for i in r["reg"] if i[2] == K + "\\Many\\Names"]
    assert names == [("**delvals.", " "), ("Item1", "one"), ("Item2", "two")]                                                 # a list that does not add is cleared first, then numbered
    pairs = [(i[3], i[5]) for i in r["reg"] if i[2] == K + "\\Many\\Pairs"]
    assert pairs == [("h1", "a"), ("h2", "b")]                                                                              # an adding list with names: no clearing
    assert r["label"].startswith("Enabled — Number of days: 45; As text: 7")
    unchecked = tpl.compile("apps/Many@m", {"state": "enabled", "values": {**full["values"], "Flag": False, "Pick": "d:1"}})
    got = {(i[2], i[3]): (i[4], i[5]) for i in unchecked["reg"]}
    assert got[(K + "\\Many", "Flag")] == ("dword", 3) and (K + "\\Many", "Extra") not in got and got[(K + "\\Many", "Pick")] == ("dword", 1) and (K + "\\Many", "**del.Old") not in got


def test_disabling_a_setting_with_values_removes_them_all(tpl):
    r = tpl.compile("apps/Many@m", {"state": "disabled"})
    assert reg(r)[0] == ("Enabled", "dword", 0)
    rest = reg(r)[1:]
    assert ("**del.Num", "sz", " ") in rest and ("**del.Lines", "sz", " ") in rest and ("**delvals.", "sz", " ") in rest and not [x for x in rest if x[0] in ("Num", "Name")]
    assert r["entry"] == {"state": "disabled", "values": {}}


def test_defaults_come_from_microsofts_presentation_and_can_be_left_out(tpl):
    r = tpl.compile("apps/Many@m", {"state": "enabled"})
    v = r["entry"]["values"]
    assert r["ok"] and v["Num"] == 30 and v["NumText"] == 5 and v["Big"] == 10 and v["Name"] == "abc" and v["Path"] == "%TEMP%" and v["Pick"] == "s:b" and v["Flag"] is True and v["Names"] == [] and v["Lines"] == []
    assert tpl.compile("apps/Many@m", {"state": "enabled", "values": {"Num": 12}})["entry"]["values"]["Num"] == 12


@pytest.mark.parametrize("values,why", [({"Num": 0}, "from 1 to 100"), ({"Num": 101}, "from 1 to 100"), ({"Num": "abc"}, "whole number"), ({"Num": True}, "needs a number"),
                                        ({"Name": ""}, "needs a value"), ({"Name": "x" * 11}, "at most 10"), ({"Pick": "d:9"}, "one of the choices"),
                                        ({"Lines": ["a", "b", "c", "d"]}, "at most 3"), ({"Pairs": ["no equals sign"]}, "name=value"), ({"Names": ["a\x00b"]}, "not valid")])
def test_values_are_checked_against_the_templates_own_limits(tpl, values, why):
    r = tpl.compile("apps/Many@m", {"state": "enabled", "values": {"NumText": 1, **values}})
    assert r["ok"] is False and why in " ".join(r["problems"])


def test_the_state_must_be_enabled_or_disabled(tpl):
    for bad in (None, {}, {"state": "maybe"}, {"state": "not configured"}, "enabled"):
        r = tpl.compile("apps/Toggle@m", bad)
        assert r["ok"] is False and "Enabled or Disabled" in r["problems"][0]


def test_registry_pol_made_from_template_settings_reads_back_and_keeps_the_special_names(tpl):
    r = tpl.compile("apps/Many@m", {"state": "enabled", "values": {"NumText": 1, "Names": ["a"]}})
    raw = P.preg_encode([(i[2], i[3], i[4], i[5]) for i in r["reg"]])
    back = P.preg_decode(raw)
    assert (K + "\\Many\\Names", "**delvals.", "sz", " ") in back and (K + "\\Many\\Names", "Item1", "sz", "a") in back
    off = P.preg_encode([(i[2], i[3], i[4], i[5]) for i in tpl.compile("apps/Drop@m", {"state": "disabled"})["reg"]])
    assert P.preg_decode(off) == [(K + "\\Drop", "**del.Gone", "sz", " ")] and b"*\x00*\x00d\x00e\x00l\x00." in off


def test_the_name_of_a_setting_that_owns_a_registry_value(tpl):
    assert tpl.friendly("machine", K + "\\Toggle", "Off") == "Turn the toggle off" and tpl.friendly("machine", K.lower() + "\\TOGGLE", "off") == "Turn the toggle off"
    assert tpl.friendly("machine", K + "\\Many\\Names", "Item4") == "Many kinds of values" and tpl.friendly("machine", K + "\\Many", "**del.Num") == "Many kinds of values"
    assert tpl.friendly("user", K + "\\Toggle", "Off") == "" and tpl.friendly("machine", "Software\\Other", "x") == ""
    tpl.forget()
    assert tpl.friendly("machine", K + "\\Toggle", "Off") == ""


# ---- in a policy ------------------------------------------------------------------------------------------------------------------------------
def test_compile_policy_puts_template_settings_beside_the_ready_made_ones(tpl):
    c = P.compile_policy({"fw_on": "on"}, None, {"realm": "l"}, "domain", {"apps/Toggle@m": {"state": "enabled"}, "apps/User@u": {"state": "enabled"}}, tpl)
    assert not c["problems"] and set(c["admx"]) == {"apps/Toggle@m", "apps/User@u"} and c["files"]["machine_pol"] and c["files"]["user_pol"] and c["count"] > 2
    assert c["admx"]["apps/Toggle@m"]["keys"] == [["machine", K + "\\Toggle", "Off"]] and c["admx"]["apps/Toggle@m"]["title"] == "Turn the toggle off" and c["tattoo"] == [x for x in c["tattoo"] if "policies" not in x.lower()]
    mach = {(k, n) for k, n, t, d in P.preg_decode(c["files"]["machine_pol"])}
    assert (K + "\\Toggle", "Off") in mach
    only = P.compile_policy({}, None, {}, "machines", {"apps/User@u": {"state": "enabled"}}, tpl)
    assert "follows the person" in only["problems"][0] and only["files"]["user_pol"] is None


def test_problems_are_in_words(tpl):
    c = P.compile_policy({}, None, {}, "domain", {"apps/Nope@m": {"state": "enabled"}, "apps/Many@m": {"state": "enabled", "values": {"Num": 500, "NumText": 1}}}, tpl)
    assert len(c["problems"]) == 2 and any("not in the imported" in p for p in c["problems"]) and any("from 1 to 100" in p for p in c["problems"]) and c["admx"] == {}
    gone = T.Templates(tpl.folder / "elsewhere")
    c = P.compile_policy({}, None, {}, "domain", {"apps/Toggle@m": {"state": "enabled"}}, gone)
    assert "not imported" in c["problems"][0]
    assert "not valid" in P.compile_policy({}, None, {}, "domain", ["x"], tpl)["problems"][0]
    assert "at most 400" in P.compile_policy({}, None, {}, "domain", {f"a/b{i}@m": {} for i in range(401)}, tpl)["problems"][0]


def test_two_settings_that_write_the_same_value_are_not_both_accepted(tpl):
    raw = [{"scope": "machine", "key": K + "\\Toggle", "name": "Off", "type": "dword", "data": 9}]
    c = P.compile_policy({}, raw, {}, "domain", {"apps/Toggle@m": {"state": "enabled"}}, tpl)
    assert "also writes" in " ".join(c["problems"]) and "another setting of this policy" in " ".join(c["problems"])
    twice = admx("Test.Twin", "twin", f'<policy name="Twin" class="Machine" displayName="Twin of the toggle" explainText="x" key="{K}\\Toggle" valueName="Off"><parentCategory ref="windows:System" /></policy>',
                 using='<using prefix="windows" namespace="Test.Windows" />')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("twin.admx", twice)
    tpl.import_zip(buf.getvalue(), "twin.zip", merge=True)
    c = P.compile_policy({}, None, {}, "domain", {"apps/Toggle@m": {"state": "enabled"}, "twin/Twin@m": {"state": "disabled"}}, tpl)
    assert len(c["problems"]) == 1 and "“Twin of the toggle”" in c["problems"][0] and list(c["admx"]) == ["apps/Toggle@m"]


def test_decoding_leaves_out_what_a_template_setting_explains(tpl):
    c = P.compile_policy({"fw_on": "on"}, [{"scope": "machine", "key": "Software\\Policies\\Mine", "name": "A", "type": "dword", "data": 1}], {"realm": "l"}, "domain",
                         {"apps/Toggle@m": {"state": "enabled"}}, tpl)
    skip = {(k[0], k[1].lower(), k[2].lower()) for a in c["admx"].values() for k in a["keys"]}
    plain = P.decode_files(c["files"], {"realm": "l"})
    assert any(e["name"] == "Off" for e in plain["raw"])
    left = P.decode_files(c["files"], {"realm": "l"}, skip)
    assert [e["name"] for e in left["raw"]] == ["A"] and left["settings"] == {"fw_on": "on"}


def test_effective_policy_lists_template_settings_by_their_path(tpl):
    mine = {"guid": "{A}", "name": "Mine", "linked": True, "enabled": True, "applies": {"all": True, "names": []}, "values": {"fw_on": "on"}, "raw": [],
            "admx": [{"id": "apps/Toggle@m", "title": "Turn the toggle off", "path": "System / Test applications", "scope": "machine", "state": "enabled", "label": "Enabled", "values": {}}]}
    later = {**mine, "guid": "{B}", "name": "Later", "admx": [{**mine["admx"][0], "state": "disabled", "label": "Disabled"}]}
    win = P.effective({"name": "PC1", "os": "Windows 11"}, [mine, later], ["{A}", "{B}"])
    row = next(s for s in win["settings"] if s["id"] == "admx:apps/Toggle@m")
    assert row["by"] == "Later" and row["label"] == "Disabled" and row["area"] == "System / Test applications" and row["overridden"] == [{"by": "Mine", "label": "Enabled"}]
    lin = P.effective({"name": "LX", "os": "Ubuntu 22.04"}, [mine], ["{A}"])
    assert [s["id"] for s in lin["settings"]] == [] or "admx:apps/Toggle@m" not in {s["id"] for s in lin["settings"]}
    assert next(s for s in lin["not_applicable"] if s["id"] == "admx:apps/Toggle@m")["why"].startswith("Windows-only")


# ---- the manager ------------------------------------------------------------------------------------------------------------------------------
def test_importing_needs_the_admin_password_and_shows_in_the_overview(preview):
    core, d = _ready_preview(preview)
    assert d.policy_overview()["templates"]["imported"] is False
    with pytest.raises(Exception):
        d.policy_templates_import("wrong-admin-password", make_zip(), "x.zip", False)
    assert d.policy_templates_status()["imported"] is False
    with pytest.raises(DirError, match="not a zip"):
        d.policy_templates_import(ADM, b"nope", "x.zip", False)
    st = d.policy_templates_import(ADM, make_zip(), "PolicyDefinitions.zip", False)
    assert st["imported"] and st["count"] == 7 and d.policy_overview()["templates"]["count"] == 7
    assert d.policy_templates_search("toggle", "machine", "", 0, 10)["total"] == 1 and d.policy_templates_tree("machine")["total"] == 6
    assert d.policy_templates_detail("apps/Toggle@m")["title"] == "Turn the toggle off"
    with pytest.raises(DirError, match="not in the imported"):
        d.policy_templates_detail("apps/Nope@m")
    assert d.policy_templates_forget(ADM)["imported"] is False
    with pytest.raises(DirError, match="not imported yet"):
        d.policy_templates_search("x", "machine", "", 0, 10)


def test_a_policy_made_of_template_settings_is_planned_written_read_back_and_edited(preview):
    core, d = _ready_preview(preview)
    d.policy_templates_import(ADM, make_zip(), "PolicyDefinitions.zip", False)
    one = spec(name="Template policy", settings={"fw_on": "on"}, admx={"apps/Toggle@m": {"state": "enabled"}, "apps/Many@m": {"state": "enabled", "values": {"NumText": 4, "Names": ["x", "y"]}}})
    pl = d.policy_plan(one)
    assert pl["ok"] and {"admx:apps/Toggle@m", "admx:apps/Many@m", "fw_on"} == {c["id"] for c in pl["changes"]} and any("Samba's own reader" in n for n in pl["notes"])
    row = next(c for c in pl["changes"] if c["id"] == "admx:apps/Toggle@m")
    assert row["title"] == "Turn the toggle off" and row["area"].startswith("System / Test applications") and row["label"] == "Enabled" and row["os"] == "windows"
    r = d.policy_apply(ADM, one)
    p = next(x for x in r["overview"]["policies"] if x["guid"] == r["guid"])
    assert p["managed"] and p["values"] == {"fw_on": "on"} and p["raw"] == [] and {a["id"] for a in p["admx"]} == {"apps/Toggle@m", "apps/Many@m"}
    many = next(a for a in p["admx"] if a["id"] == "apps/Many@m")
    assert many["state"] == "enabled" and many["values"]["Names"] == ["x", "y"] and many["values"]["Num"] == 30 and many["label"].startswith("Enabled — Number of days: 30")
    d.tpl.forget()                                                                # the policy still reads, with Microsoft's words kept inside it
    d._pcache = {}
    p = next(x for x in d.policy_overview()["policies"] if x["guid"] == r["guid"])
    assert {a["title"] for a in p["admx"]} == {"Turn the toggle off", "Many kinds of values"} and p["raw"] == [] and p["values"] == {"fw_on": "on"}
    with pytest.raises(DirError, match="not imported"):
        d.policy_apply(ADM, spec(guid=r["guid"], name="Template policy", settings={"fw_on": "on"}, admx={"apps/Toggle@m": {"state": "enabled"}}))
    d.policy_templates_import(ADM, make_zip(), "PolicyDefinitions.zip", False)
    r2 = d.policy_apply(ADM, spec(guid=r["guid"], name="Template policy", settings={}, admx={"apps/Toggle@m": {"state": "disabled"}}))
    p = next(x for x in r2["overview"]["policies"] if x["guid"] == r["guid"])
    assert p["values"] == {} and [(a["id"], a["state"]) for a in p["admx"]] == [("apps/Toggle@m", "disabled")] and p["version"] > 0


def test_a_policy_with_only_template_settings_needs_no_other_setting_and_values_outside_it_show_their_names(preview):
    core, d = _ready_preview(preview)
    d.policy_templates_import(ADM, make_zip(), "PolicyDefinitions.zip", False)
    r = d.policy_apply(ADM, spec(name="Only templates", settings={}, admx={"apps/Words@m": {"state": "enabled"}}))
    assert next(x for x in r["overview"]["policies"] if x["guid"] == r["guid"])["empty"] is False
    assert d.policy_plan(spec(name="Empty", settings={}, admx={}))["ok"] is False
    hand = base64.b64encode(P.preg_encode([(K + "\\Toggle", "Off", "dword", 1), ("Software\\Policies\\Other", "X", "dword", 1)])).decode()
    g = d._pol_dc().handle("gpo.write", {"name": "Made by hand", "files": {"machine_pol": hand}, "link": True})["guid"]
    p = next(x for x in d.policy_overview()["policies"] if x["guid"] == g)
    assert {e["name"]: e["friendly"] for e in p["raw"]} == {"Off": "Turn the toggle off", "X": ""}


def test_template_settings_are_checked_against_each_computer(preview):
    core, d = _ready_preview(preview)
    d.policy_templates_import(ADM, make_zip(), "PolicyDefinitions.zip", False)
    t = {"mode": "machines", "computers": ["LAB-LINUX"]}
    pl = d.policy_plan(spec(name="X", settings={}, admx={"apps/Toggle@m": {"state": "enabled"}}, target=t))
    assert not pl["ok"] and "Windows-only policy" in " ".join(pl["problems"])
    ok = d.policy_plan(spec(name="X", settings={}, admx={"apps/Toggle@m": {"state": "enabled"}}, target={"mode": "machines", "computers": ["DESIGN-PC"]}))
    assert ok["ok"]
    person = d.policy_plan(spec(name="X", settings={}, admx={"apps/User@u": {"state": "enabled"}}, target={"mode": "machines", "computers": ["DESIGN-PC"]}))
    assert not person["ok"] and "follows the person" in person["problems"][0]


def test_the_effective_view_of_a_computer_includes_template_settings(preview):
    core, d = _ready_preview(preview)
    d.policy_templates_import(ADM, make_zip(), "PolicyDefinitions.zip", False)
    d.policy_apply(ADM, spec(name="Templates", settings={}, admx={"apps/Toggle@m": {"state": "enabled"}}))
    e = d.policy_effective("design-pc")
    row = next(s for s in e["settings"] if s["id"] == "admx:apps/Toggle@m")
    assert row["by"] == "Templates" and row["label"] == "Enabled" and row["area"].startswith("System / ")
    lx = d.policy_effective("LAB-LINUX")
    assert "admx:apps/Toggle@m" in {n["id"] for n in lx["not_applicable"]}


def test_saved_policies_keep_their_template_settings(preview):
    core, d = _ready_preview(preview)
    with pytest.raises(DirError, match="not imported"):
        d.policy_library_save("Front desk", "", {}, [], "", {"apps/Toggle@m": {"state": "enabled"}})
    d.policy_templates_import(ADM, make_zip(), "PolicyDefinitions.zip", False)
    lib = d.policy_library_save("Front desk", "", {"fw_on": "on"}, [], "", {"apps/Many@m": {"state": "enabled", "values": {"NumText": 2, "Pick": "d:1"}}})
    assert lib[0]["admx"]["apps/Many@m"]["state"] == "enabled" and lib[0]["admx"]["apps/Many@m"]["values"]["Pick"] == "d:1" and "label" not in lib[0]["admx"]["apps/Many@m"]
    assert d.policy_overview()["library"][0]["admx"] == lib[0]["admx"]
    with pytest.raises(DirError):
        d.policy_library_save("Bad", "", {}, [], "", {"apps/Many@m": {"state": "enabled", "values": {"NumText": 9999}}})
    lib = d.policy_library_save("Only templates", "", {}, [], "", {"apps/Toggle@m": {"state": "enabled"}})
    assert len(lib) == 2


# ---- the real thing (only when a real PolicyDefinitions zip is named) ------------------------------------------------------------------------------
REAL = os.environ.get("VMOS_TEST_ADMX_ZIP", "")


@pytest.mark.skipif(not REAL or not os.path.exists(REAL), reason="set VMOS_TEST_ADMX_ZIP to a zip of a Windows PolicyDefinitions folder")
def test_a_real_policy_definitions_folder_imports_and_every_setting_compiles(tmp_path):
    t = T.Templates(tmp_path / "t")
    st = t.import_zip(open(REAL, "rb").read(), "PolicyDefinitions.zip")
    assert st["count"] > 3000 and st["lang"] == "en-US" and not st["skipped"]
    c = t.catalog()
    bad, n = 0, 0
    for r in c.recs:
        for sc in T._scopes(r):
            pid = f"{r['id']}@{T.SCOPE_CHAR[sc]}"
            for state in ("enabled", "disabled"):
                res = t.compile(pid, {"state": state, "values": {}})
                n += 1
                bad += bool(res["problems"]) and not any(x in " ".join(res["problems"]) for x in ("needs a", "add at least"))
                if res["reg"]:
                    P.preg_decode(P.preg_encode([(i[2], i[3], i[4], i[5]) for i in res["reg"]]))        # every entry survives the file format
    assert n > 6000 and bad == 0
    ap = t.compile("AutoPlay/Autorun@m", {"state": "enabled", "values": {"Autorun_Box": "d:255"}})
    assert reg(ap) == [("NoDriveTypeAutoRun", "dword", 255)]
