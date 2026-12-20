"""The directory server's own gpo.* commands (the guest program, tools/directory/overlay/.../agent.py) run against a REAL Samba domain made on the spot: a policy is made, edited, limited to
computers, linked, switched off, ordered and deleted, and Samba's own tools read the result. Needs Samba's AD packages and the Python they were built for; skipped where they are not there.
(Not run in the ordinary test run: it makes a domain, which takes about 20 seconds.)"""
import base64
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PY = next((p for p in ("/usr/bin/python3.12", "/usr/bin/python3") if os.path.exists(p) and subprocess.run([p, "-c", "import samba.samdb, ldb"], capture_output=True).returncode == 0), "")
TOOL = "/usr/bin/samba-tool"
pytestmark = [pytest.mark.skipif(not PY or not os.path.exists(TOOL), reason="Samba's Active Directory packages are not installed"),
              pytest.mark.skipif(os.environ.get("VMOS_TEST_SAMBA") != "1", reason="set VMOS_TEST_SAMBA=1 to run the real-Samba test")]

SCRIPT = r'''
import base64, importlib.util, json, os, sys
sys.path.insert(0, %(root)r)
spec = importlib.util.spec_from_file_location("agent", %(agent)r)
ag = importlib.util.module_from_spec(spec); spec.loader.exec_module(ag)
ag.need_running = lambda: {}
_run = ag.run
ag.run = lambda argv, timeout=60, inp=None, env=None: _run(([%(py)r, %(tool)r] + argv[1:]) if argv[0] == "samba-tool" else argv, timeout, inp, env)
from vmos import dirpolicy as P
b = lambda x: base64.b64encode(x).decode()
out = {}
mp = P.compile_policy({"fw_on": "on", "signin_idle_lock": 10, "audit_logon": "on"}, None, {"realm": "t.local"})
files = {"machine_pol": b(mp["files"]["machine_pol"]), "audit": b(mp["files"]["audit"]), "meta": b(P.meta_encode({"title": "x"}))}
ag.run(["samba-tool", "computer", "create", "WS01", "-H", os.environ["VMOS_DIR_SAM"], "-s", os.environ["VMOS_DIR_SMB_CONF"]], 60)
g = ag.cmd_gpo_write({"name": "First", "files": files, "machine_ext": mp["machine_ext"], "filter": ["WS01"], "link": True, "off": False}, None)
out["created"] = g
rd = ag.cmd_gpo_read({"guid": g["guid"]}, None)
dec = P.decode_files({k: (base64.b64decode(v) if v else None) for k, v in rd["files"].items()}, {"realm": "t.local"})
out["decoded"] = dec["settings"]; out["applies"] = rd["applies"]; out["links"] = rd["links"]; out["ext"] = rd["machine_ext"]; out["version"] = rd["machine_version"]
out["same_version"] = ag.cmd_gpo_write({"guid": g["guid"], "files": files}, None)["version"]
files["machine_pol"] = b(P.compile_policy({"fw_on": "off"}, None, {})["files"]["machine_pol"])
out["changed_version"] = ag.cmd_gpo_write({"guid": g["guid"], "files": files, "filter": "all"}, None)["version"]
out["off"] = ag.cmd_gpo_write({"guid": g["guid"], "link": True, "off": True}, None) and ag.cmd_gpo_list({}, None)["policies"]
out["links_after_off"] = [p["links"] for p in out["off"] if p["guid"] == g["guid"]][0]
g2 = ag.cmd_gpo_write({"name": "Second", "files": {"machine_pol": files["machine_pol"]}, "link": True}, None)["guid"]
out["order"] = ag.cmd_gpo_link({"order": [g["guid"], g2]}, None)["order"]
adm = json.loads(os.environ["VMOS_TEST_ADMX"])
g3 = ag.cmd_gpo_write({"name": "Templates", "files": {"machine_pol": adm["machine_pol"], "user_pol": adm["user_pol"], "meta": adm["meta"]}, "machine_ext": adm["machine_ext"], "user_ext": adm["user_ext"], "filter": "all", "link": True}, None)
rd3 = ag.cmd_gpo_read({"guid": g3["guid"]}, None)
from samba.gp_parse.gp_pol import GPPolParser
import tempfile, xml.etree.ElementTree as ET
def samba_reads(b64):
    pp = GPPolParser(); pp.parse(base64.b64decode(b64)); f = tempfile.mktemp(suffix=".xml"); pp.write_xml(f)
    return [(e.find("Key").text, e.find("ValueName").text, e.get("type_name"), [v.text for v in e.findall("Value")]) for e in ET.parse(f).getroot()]
out["admx_samba"] = {"machine": samba_reads(rd3["files"]["machine_pol"]), "user": samba_reads(rd3["files"]["user_pol"]), "same": rd3["files"]["machine_pol"] == adm["machine_pol"] and rd3["files"]["user_pol"] == adm["user_pol"],
                     "meta_same": rd3["files"]["meta"] == adm["meta"], "ext": [rd3["machine_ext"], rd3["user_ext"]]}
ag.cmd_gpo_delete({"guid": g3["guid"]}, None)
for bad in ({"name": "first"}, {"guid": "{31B2F340-016D-11D2-945F-00C04FB984F9}"}, {"guid": "../x"}, {"guid": g["guid"], "filter": ["NOPE1"]}, {"name": "z", "files": {"evil": "AA=="}}):
    try:
        ag.cmd_gpo_write(bad, None); out.setdefault("not_refused", []).append(bad)
    except (ag.Bad, ag.Failed):
        pass
out["deleted"] = [ag.cmd_gpo_delete({"guid": x}, None) for x in (g["guid"], g2)]
out["left"] = [p["name"] for p in ag.cmd_gpo_list({}, None)["policies"]]
out["domain_order_after"] = ag.cmd_gpo_list({}, None)["domain_order"]
print("RESULT" + json.dumps(out))
'''


def test_the_guest_commands_make_and_manage_real_group_policy_objects(tmp_path):
    target = tmp_path / "dom"
    pw = "Sandbox-Only-Pw-9!aZ"
    r = subprocess.run([PY, TOOL, "domain", "provision", "--realm=T.LOCAL", "--domain=T", f"--adminpass={pw}", "--server-role=dc", "--dns-backend=SAMBA_INTERNAL", f"--targetdir={target}", "--use-rfc2307"],
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr[-500:]
    env = {**os.environ, "VMOS_DIR_SAM": str(target / "private/sam.ldb"), "VMOS_DIR_SMB_CONF": str(target / "etc/smb.conf")}
    from admx_fixtures import make_zip
    from vmos import dirpolicy as P
    from vmos import dirtemplates as T
    tpl = T.Templates(tmp_path / "tpl")
    tpl.import_zip(make_zip(), "x.zip")
    pol = P.compile_policy({}, None, {}, "domain", {"apps/Many@m": {"state": "enabled", "values": {"NumText": 4, "Names": ["x", "y"], "Pairs": ["h=1"], "Lines": ["a", "b"]}}, "apps/Drop@m": {"state": "disabled"},
                                                       "apps/Many@u": {"state": "disabled"}}, tpl)
    assert not pol["problems"], pol["problems"]
    b64 = lambda x: base64.b64encode(x).decode() if x else None
    env["VMOS_TEST_ADMX"] = json.dumps({"machine_pol": b64(pol["files"]["machine_pol"]), "user_pol": b64(pol["files"]["user_pol"]), "machine_ext": pol["machine_ext"], "user_ext": pol["user_ext"],
                                        "meta": b64(P.meta_encode({"title": "t", "admx": pol["admx"]}))})
    code = SCRIPT % {"root": str(ROOT), "agent": str(ROOT / "tools/directory/overlay/usr/local/lib/vmos-dir/agent.py"), "py": PY, "tool": TOOL}
    r = subprocess.run([PY, "-c", code], capture_output=True, text=True, timeout=300, env=env)
    assert r.returncode == 0, (r.stdout + r.stderr)[-1500:]
    out = json.loads(r.stdout.split("RESULT", 1)[1])
    assert out["created"]["created"] and out["created"]["guid"].startswith("{") and out["created"]["version"] == 1
    assert out["decoded"] == {"fw_on": "on", "signin_idle_lock": 10, "audit_logon": "on"} and out["applies"] == {"all": False, "names": ["WS01"]} and out["version"] == 1
    assert out["ext"].startswith("[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}") and out["links"][0]["domain"] and not out["links"][0]["off"]
    assert out["same_version"] == 1 and out["changed_version"] == 2                           # the version goes up only when the files really changed
    assert out["links_after_off"][0]["off"] is True
    assert out["order"][-2:] == [out["created"]["guid"], out["order"][-1]] and len(out["order"]) == 3                      # Default Domain Policy, then ours: the last one wins
    assert "not_refused" not in out
    m = {(k, n): (t, v) for k, n, t, v in out["admx_samba"]["machine"]}                       # Samba's own reader sees every value the template settings wrote
    K = "Software\\Policies\\Test"                                                          # the made-up templates' registry key
    assert m[(K + "\\Many", "Enabled")] == ("REG_DWORD", ["1"]) and m[(K + "\\Many", "NumText")] == ("REG_SZ", ["4"]) and m[(K + "\\Many", "Lines")] == ("REG_MULTI_SZ", ["a", "b"])
    assert m[(K + "\\Many\\Names", "**delvals.")] == ("REG_SZ", [" "]) and m[(K + "\\Many\\Names", "Item2")] == ("REG_SZ", ["y"]) and m[(K + "\\Drop", "**del.Gone")] == ("REG_SZ", [" "])
    assert m[(K + "\\Many\\Pairs", "h")] == ("REG_SZ", ["1"]) and m[(K + "\\Many", "Big")] == ("REG_QWORD", ["10"])
    assert {n for k, n, t, v in out["admx_samba"]["user"]} >= {"Enabled", "**del.Num", "**delvals."}
    assert out["admx_samba"]["same"] and out["admx_samba"]["meta_same"] and out["admx_samba"]["ext"][0].startswith("[{35378EAC") and out["admx_samba"]["ext"][1].startswith("[{35378EAC")
    assert [d["deleted"] for d in out["deleted"]] and out["left"] == ["Default Domain Controllers Policy", "Default Domain Policy"] and len(out["domain_order_after"]) == 1
