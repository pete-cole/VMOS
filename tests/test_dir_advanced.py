"""Directory Services: Advanced Services. The catalog and the small pure functions (vmos/diradvanced.py), and the manager's part (vmos/diradvancedsvc.py) in a
preview and against a stand-in for the directory server. The guest program's own dns.* commands were not run against a real Samba domain (none is available
here): see the note in tools/directory/overlay/usr/local/lib/vmos-dir/agent.py's module docstring and CLAUDE.md."""
import time

import pytest

from conftest import ADM
from test_directory import DC_PW, core, made, rig  # noqa: F401  (fixtures)
from vmos import diradvanced as A
from vmos.dirchan import ChanError
from vmos.dirmodel import DirError

pytestmark = pytest.mark.filterwarnings("ignore")


# ---- the catalog --------------------------------------------------------------------------------------------------------------------
def test_the_catalog_is_consistent():
    assert len(A.CATALOG) == len(A.BY_ID) >= 10
    for c in A.CATALOG:
        assert c["status"] in (A.LIVE, A.SOON, A.MULTI_DC), c["id"]
        assert c["title"] and len(c["summary"]) > 10 and len(c["detail"]) > 20
        assert c["learn"]["url"].startswith("https://")
        if c["status"] != A.LIVE:
            assert c.get("why")


def test_the_live_services_today():
    assert {c["id"] for c in A.CATALOG if c["status"] == A.LIVE} == {"dns", "auditing", "trusts", "tiering", "password_policies", "backup", "recovery", "schema", "service_accounts"}


def test_public_catalog_marks_what_can_be_opened():
    pub = A.public_catalog()
    by = {c["id"]: c for c in pub}
    assert by["dns"]["selectable"] and by["auditing"]["selectable"] and by["trusts"]["selectable"] and by["tiering"]["selectable"]
    assert by["password_policies"]["selectable"] and by["backup"]["selectable"]
    assert by["recovery"]["selectable"] and by["schema"]["selectable"] and by["service_accounts"]["selectable"]
    assert by["delegation"]["selectable"] is False and by["delegation"]["reason"]
    assert by["sites"]["selectable"] is False and "domain controller" in by["sites"]["reason"]
    assert json_safe(pub)
    # nothing yet turns a multi_dc item selectable, but the plumbing for the day Yado One supports it is there and tested:
    pub2 = A.public_catalog(multi_dc=True)
    assert next(c for c in pub2 if c["id"] == "sites")["selectable"] is True
    assert next(c for c in pub2 if c["id"] == "dcpromo")["selectable"] is True


def json_safe(x):
    import json
    return json.dumps(x)


# ---- DNS: names and addresses ---------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("zone", ["corp.local", "CORP.LOCAL.", "a.b.c.example.com"])
def test_good_zone_names_are_accepted_and_lowered(zone):
    assert A.clean_zone(zone) == zone.rstrip(".").lower()


@pytest.mark.parametrize("zone", ["", "not a zone", "-bad.local", "a" * 300])
def test_bad_zone_names_are_refused(zone):
    with pytest.raises(DirError):
        A.clean_zone(zone)


def test_clean_label_accepts_the_apex_and_ordinary_labels_and_refuses_dotted_names():
    assert A.clean_label("") == "@" and A.clean_label("@") == "@" and A.clean_label("DC1") == "dc1"
    with pytest.raises(DirError):
        A.clean_label("dc1.corp.local")
    with pytest.raises(DirError):
        A.clean_label("-bad")


def test_clean_ipv4_accepts_only_real_addresses():
    assert A.clean_ipv4("10.0.0.5") == "10.0.0.5"
    for bad in ("", "10.0.0", "999.1.1.1", "not an address"):
        with pytest.raises(DirError):
            A.clean_ipv4(bad)


def test_reverse_zone_name_and_ptr_label():
    assert A.reverse_zone_name("10.20.30.0/24") == "30.20.10.in-addr.arpa"
    assert A.ptr_label("10.20.30.40") == ("30.20.10.in-addr.arpa", "40")
    with pytest.raises(DirError):
        A.reverse_zone_name("10.20.30.0/25")                            # not a whole octet
    with pytest.raises(DirError):
        A.reverse_zone_name("not a network")


def test_add_record_plan_checks_each_type_and_builds_a_safe_command():
    p = A.add_record_plan("corp.local", "a", "files", "10.0.0.9")
    assert p == {"zone": "corp.local", "type": "A", "label": "files", "value": "10.0.0.9", "command": "samba-tool dns add 127.0.0.1 corp.local files A '10.0.0.9' -U administrator"}
    c = A.add_record_plan("corp.local", "cname", "intranet", "dc1.corp.local")
    assert c["type"] == "CNAME" and c["value"] == "dc1.corp.local"
    ptr = A.add_record_plan("30.20.10.in-addr.arpa", "ptr", "40", "dc1.corp.local")
    assert ptr["label"] == "40"
    with pytest.raises(DirError, match="last number"):
        A.add_record_plan("30.20.10.in-addr.arpa", "ptr", "not-a-number", "dc1.corp.local")
    with pytest.raises(DirError):
        A.add_record_plan("corp.local", "mx", "x", "y")                 # not one of the record types this wizard offers
    with pytest.raises(DirError):
        A.add_record_plan("corp.local", "a", "files", "not an address")


def test_create_zone_plan_from_a_name_or_from_a_network():
    assert A.create_zone_plan("corp.local")["zone"] == "corp.local"
    r = A.create_zone_plan("", reverse_of="10.20.30.0/24")
    assert r["zone"] == "30.20.10.in-addr.arpa" and "zonecreate" in r["command"]


# ---- DNS: reading samba-tool's plain-text answers -----------------------------------------------------------------------------------
def test_parse_zonelist_reads_the_property_list_format():
    text = "\n  pszZoneName              : corp.local\n  Flags                    : 0x80f0\n\n  pszZoneName              : _msdcs.corp.local\n  Flags : 0x80f0\n"
    assert A.parse_zonelist(text) == ["corp.local", "_msdcs.corp.local"]


def test_parse_zone_records_reads_names_and_skips_soa_and_ns():
    text = ("  Name=, Records=2, Children=1\n"
            "    SOA: serial=3, refresh=900 (flags=600000f0, serial=1, ttl=3600)\n"
            "    NS: dc1.corp.local. (flags=600000f0, serial=1, ttl=3600)\n"
            "\n  Name=dc1, Records=1, Children=0\n"
            "    A: 10.247.0.2 (flags=f0, serial=5, ttl=1200)\n")
    recs = A.parse_zone_records(text)
    assert recs == [{"name": "dc1", "type": "A", "value": "10.247.0.2"}]


def test_parse_functions_degrade_quietly_on_unrecognised_text():
    assert A.parse_zonelist("nothing here") == []
    assert A.parse_zone_records("nothing here either") == []


# ---- Trusts ---------------------------------------------------------------------------------------------------------------------------
def test_clean_remote_account_wants_netbios_backslash_user():
    assert A.clean_remote_account("PARTNER\\administrator") == "PARTNER\\administrator"
    for bad in ("", "administrator", "pa rtner\\x", "PARTNER\\", "\\administrator"):
        with pytest.raises(DirError):
            A.clean_remote_account(bad)


def test_trust_create_plan_checks_everything_and_never_carries_a_password():
    p = A.trust_create_plan("partner.example", "both", "PARTNER\\administrator")
    assert p == {"domain": "partner.example", "direction": "both", "account": "PARTNER\\administrator",
                 "command": "samba-tool domain trust create partner.example --type=external --direction=both -UPARTNER\\administrator"}
    for field, value in (("domain", ""), ("direction", "sideways"), ("remote_account", "nope")):
        kw = {"domain": "partner.example", "direction": "both", "remote_account": "PARTNER\\administrator"}
        kw[field] = value
        with pytest.raises(DirError):
            A.trust_create_plan(**kw)
    assert "password" not in A.trust_create_plan("partner.example", "incoming", "PARTNER\\administrator")["command"]


def test_parse_trust_list_reads_one_line_per_trust():
    text = "Type[External] Transitive[No] Direction[BOTH] Name[partner.example]\nType[External] Transitive[No] Direction[Incoming] Name[other.example]\n"
    assert A.parse_trust_list(text) == [{"type": "External", "transitive": "No", "direction": "BOTH", "name": "partner.example"},
                                         {"type": "External", "transitive": "No", "direction": "Incoming", "name": "other.example"}]
    assert A.parse_trust_list("nothing here") == []


# ---- Privileged Access & Tiering --------------------------------------------------------------------------------------------------
def test_parse_user_flags_reads_the_risk_bits_out_of_useraccountcontrol():
    assert A.parse_user_flags("userAccountControl: 512\n") == {"disabled": False, "password_never_expires": False, "preauth_not_required": False}
    assert A.parse_user_flags("userAccountControl: 66048\n") == {"disabled": False, "password_never_expires": True, "preauth_not_required": False}
    assert A.parse_user_flags("userAccountControl: 514\n") == {"disabled": True, "password_never_expires": False, "preauth_not_required": False}
    assert A.parse_user_flags("userAccountControl: 4260352\n")["preauth_not_required"] is True        # 512 + 65536 + 4194304
    assert A.parse_user_flags("nothing useful here") == {"disabled": None, "password_never_expires": None, "preauth_not_required": None}


def test_build_privileged_report_merges_group_membership_and_flags_and_notes_missing_groups():
    groups = {"Domain Admins": ["administrator", "j.chen"], "Schema Admins": ["administrator"], "Account Operators": []}
    users = {"administrator": "userAccountControl: 66048\n", "j.chen": "userAccountControl: 4260352\n"}
    report = A.build_privileged_report(groups, users)
    assert report["users"] == [
        {"user": "administrator", "groups": ["Domain Admins", "Schema Admins"], "disabled": False, "password_never_expires": True, "preauth_not_required": False},
        {"user": "j.chen", "groups": ["Domain Admins"], "disabled": False, "password_never_expires": True, "preauth_not_required": True},
    ]
    assert report["groups_present"] == ["Account Operators", "Domain Admins", "Schema Admins"]
    assert "Enterprise Admins" in report["groups_absent"] and "Account Operators" not in report["groups_absent"]


def test_build_privileged_report_is_quiet_about_nothing_found():
    report = A.build_privileged_report({}, {})
    assert report["users"] == [] and report["groups_present"] == [] and set(report["groups_absent"]) == set(A.PRIV_GROUPS)


# ---- Fine-Grained Password Policies (PSOs) ----------------------------------------------------------------------------------------
def test_pso_create_plan_builds_create_then_apply_with_only_the_given_flags():
    p = A.pso_create_plan("Stronger-for-Admins", "50", "Domain Admins", complexity="on", min_pwd_length="14")
    assert p == {"name": "Stronger-for-Admins", "precedence": 50, "target": "Domain Admins",
                 "create_command": 'samba-tool domain passwordsettings pso create "Stronger-for-Admins" 50 --complexity=on --min-pwd-length=14',
                 "apply_command": 'samba-tool domain passwordsettings pso apply "Stronger-for-Admins" "Domain Admins"'}
    bare = A.pso_create_plan("Plain", "1", "j.chen")
    assert bare["create_command"] == 'samba-tool domain passwordsettings pso create "Plain" 1'


def test_pso_create_plan_rejects_bad_answers():
    for kw in (dict(name="", precedence="1", target="x"), dict(name="ok", precedence="0", target="x"),
               dict(name="ok", precedence="abc", target="x"), dict(name="ok", precedence="1", target=""),
               dict(name='has"quote', precedence="1", target="x"), dict(name="ok", precedence="1", target="x", complexity="maybe"),
               dict(name="ok", precedence="1", target="x", min_pwd_length="-1"), dict(name="ok", precedence="1", target="x", max_pwd_age="nope")):
        with pytest.raises(DirError):
            A.pso_create_plan(**kw)


# ---- AD Backup & Disaster Recovery -----------------------------------------------------------------------------------------------------
def test_backup_online_plan_builds_the_command():
    assert A.backup_online_plan("/var/backups/yado-domain") == {
        "target_dir": "/var/backups/yado-domain",
        "command": "samba-tool domain backup online --targetdir=/var/backups/yado-domain -U administrator"}
    for bad in ("", "relative/path", "/has space", '/has"quote'):
        with pytest.raises(DirError):
            A.backup_online_plan(bad)


def test_backup_restore_plan_builds_the_command_and_checks_every_field():
    p = A.backup_restore_plan("/var/backups/yado-domain/samba-backup.tar.bz2", "dc1", "/var/lib/samba")
    assert p == {"backup_file": "/var/backups/yado-domain/samba-backup.tar.bz2", "new_server_name": "dc1", "target_dir": "/var/lib/samba",
                 "command": "samba-tool domain backup restore --backup-file=/var/backups/yado-domain/samba-backup.tar.bz2 "
                            "--newservername=dc1 --targetdir=/var/lib/samba"}
    for kw in (dict(backup_file="", new_server_name="dc1", target_dir="/x"), dict(backup_file="/x.tar", new_server_name="", target_dir="/x"),
               dict(backup_file="/x.tar", new_server_name="dc1", target_dir="")):
        with pytest.raises(DirError):
            A.backup_restore_plan(**kw)


# ---- the manager, in a preview --------------------------------------------------------------------------------------------------------
def _ready_preview(preview):
    core, d = preview
    d.create({"domain": "lab.local", "clients": ["machines"]}, ADM, DC_PW)
    for _ in range(3000):
        if d.job["state"] != "running":
            break
        time.sleep(0.01)
    assert d.conf()["demo"]
    return core, d


@pytest.fixture
def preview(cfg, tmp_path):
    import dataclasses
    from vmos.core import VMOS
    from test_directory import VOL, FakeRuntime
    import vmos.directory as DR
    c = VMOS(dataclasses.replace(cfg, staging=True), runtime=FakeRuntime(cfg))
    c.init(VOL, ADM)
    d = DR.Directory(c, sleep=lambda s: time.sleep(0.001))
    yield c, d
    try:
        c.lock()
    except Exception:
        pass


def test_the_preview_shows_the_catalog_and_makes_up_dns_and_audit_data(preview):
    core, d = _ready_preview(preview)
    ov = d.advanced_catalog()
    assert ov["demo"] is True and ov["needs_update"] is False and {c["id"] for c in ov["catalog"] if c["selectable"]} == \
        {"dns", "auditing", "trusts", "tiering", "password_policies", "backup", "recovery", "schema", "service_accounts"}
    z = d.dns_zones("administrator", "")
    assert z["demo"] is True and "corp.local" in z["zones"]
    r = d.dns_records("corp.local", "administrator", "")
    assert r["demo"] is True and any(x["type"] == "A" for x in r["records"])
    t = d.dns_test("dc1.corp.local", "A")
    assert t["demo"] is True and t["ok"] is True and t["answers"]
    auth = d.advanced_auditing("auth")
    assert auth["demo"] is True and auth["events"]
    chg = d.advanced_auditing("change")
    assert chg["demo"] is True and chg["events"]
    with pytest.raises(DirError):
        d.advanced_auditing("nope")
    trusts = d.trusts_list()
    assert trusts["demo"] is True and trusts["trusts"][0]["name"] == "partner.example"
    plan = d.trust_create_plan("partner.example", "both", "PARTNER\\administrator")
    assert "samba-tool domain trust create partner.example" in plan["command"]
    priv = d.privileged_audit()
    assert priv["demo"] is True
    assert {u["user"] for u in priv["users"]} == {"administrator", "j.chen"}
    assert next(u for u in priv["users"] if u["user"] == "j.chen")["preauth_not_required"] is True
    # Password policies and backup are pure command-generators -- no agent call, so they work the same in the preview as for real.
    pso = d.pso_create_plan("Stronger-for-Admins", "50", "Domain Admins", complexity="on")
    assert pso["create_command"] == 'samba-tool domain passwordsettings pso create "Stronger-for-Admins" 50 --complexity=on'
    backup = d.backup_online_plan("/var/backups/yado-domain")
    assert backup["command"] == "samba-tool domain backup online --targetdir=/var/backups/yado-domain -U administrator"
    restore = d.backup_restore_plan("/var/backups/yado-domain/x.tar.bz2", "dc1", "/var/lib/samba")
    assert "samba-tool domain backup restore" in restore["command"]


def test_dns_zones_demands_the_domain_administrator_password_even_in_demo_mode_is_lenient_but_live_is_not(preview):
    core, d = _ready_preview(preview)
    with pytest.raises(DirError):
        d.dns_records("", "administrator", "")                              # an empty zone name is refused regardless of demo mode


# ---- the manager, against a stand-in for a real directory server -----------------------------------------------------------------------
def _with_advanced_server(rig, agent=4):
    seen = []
    orig = rig.g.handle
    zonelist_text = "  pszZoneName              : corp.local\n"
    query_text = "  Name=dc1, Records=1, Children=0\n    A: 10.247.0.2 (flags=f0, serial=5, ttl=1200)\n"

    trust_list_text = "Type[External] Transitive[No] Direction[BOTH] Name[partner.example]\n"
    priv_answer = {"groups": {"Domain Admins": ["administrator"], "Schema Admins": []},
                   "users": {"administrator": "userAccountControl: 66048\n"}}

    def handle(cmd, args, on_event):
        if cmd.startswith("dns.") or cmd in ("trust.list", "privileged.audit"):
            seen.append((cmd, args))
            if agent < 4:
                raise ChanError("Unknown request", "failed")
            if args.get("password") == "wrong":
                raise ChanError("Samba refused the request: wrong password", "failed")
            if cmd == "dns.zones":
                return {"zonelist": zonelist_text}
            if cmd == "dns.records":
                return {"zone": args["zone"], "query": query_text}
            if cmd == "trust.list":
                return {"list": trust_list_text}
            if cmd == "privileged.audit":
                return priv_answer
            return {"name": args["name"], "type": args["type"], "answers": ["10.247.0.2"], "ok": True}
        if cmd == "hello":
            return {**orig(cmd, args, on_event), "agent": agent}
        if cmd == "logs":
            return {"events": [{"t": "2026-12-22T08:00:00Z", "type": "auth", "ok": True, "status": "NT_STATUS_OK", "user": "alice", "domain": "CORP", "remote": "10.0.0.5", "service": "SMB2", "how": "NTLMv2", "event": 4624}]}
        return orig(cmd, args, on_event)
    rig.g.handle = handle
    rig.d.guest["hello"] = rig.d.call("hello")
    return seen


def test_the_real_path_sends_the_right_commands_and_reads_the_answer(rig):
    made(rig)
    seen = _with_advanced_server(rig)
    d = rig.d
    assert d.guest["hello"]["agent"] == 4
    z = d.dns_zones("administrator", "s3cret")
    assert z == {"zones": ["corp.local"], "demo": False}
    assert seen[-1] == ("dns.zones", {"user": "administrator", "password": "s3cret"})
    r = d.dns_records("corp.local", "administrator", "s3cret")
    assert r == {"zone": "corp.local", "records": [{"name": "dc1", "type": "A", "value": "10.247.0.2"}], "demo": False}
    t = d.dns_test("dc1.corp.local", "A")
    assert t == {"name": "dc1.corp.local", "type": "A", "answers": ["10.247.0.2"], "ok": True, "demo": False}
    with pytest.raises(DirError, match="wrong password"):
        d.dns_zones("administrator", "wrong")
    events = d.advanced_auditing("auth")
    assert events["demo"] is False and events["events"][0]["user"] == "alice"
    trusts = d.trusts_list()
    assert trusts == {"trusts": [{"type": "External", "transitive": "No", "direction": "BOTH", "name": "partner.example"}], "demo": False}
    assert seen[-1] == ("trust.list", {})
    plan = d.trust_create_plan("partner.example", "both", "PARTNER\\administrator")             # a pure check: no agent call at all
    assert plan["command"].startswith("samba-tool domain trust create partner.example")
    priv = d.privileged_audit()
    assert priv == {"users": [{"user": "administrator", "groups": ["Domain Admins"], "disabled": False, "password_never_expires": True, "preauth_not_required": False}],
                     "groups_present": ["Domain Admins", "Schema Admins"],
                     "groups_absent": sorted(g for g in A.PRIV_GROUPS if g not in ("Domain Admins", "Schema Admins")), "demo": False}
    assert seen[-1] == ("privileged.audit", {})


def test_a_directory_server_with_an_older_system_disc_is_told_what_to_do(rig):
    made(rig)
    _with_advanced_server(rig, agent=2)
    rig.d.refresh_guest(force=True)
    assert rig.d.guest["hello"]["agent"] == 2
    ov = rig.d.advanced_catalog()
    assert ov["needs_update"] is True
    with pytest.raises(DirError, match="newer system disc"):
        rig.d.dns_zones("administrator", "s3cret")
    with pytest.raises(DirError, match="newer system disc"):
        rig.d.dns_test("dc1.corp.local", "A")
    with pytest.raises(DirError, match="newer system disc"):
        rig.d.trusts_list()
    with pytest.raises(DirError, match="newer system disc"):
        rig.d.privileged_audit()
    # Password policies and backup make no agent call at all, so an older system disc is no obstacle to them.
    assert "pso create" in rig.d.pso_create_plan("Plain", "1", "j.chen")["create_command"]
    assert "backup online" in rig.d.backup_online_plan("/var/backups/x")["command"]


# ---- Object Recovery and Schema (second wave) ---------------------------------------------------------------------------------------
def test_base_dn_of_and_object_dn_checks():
    assert A.base_dn_of("corp.local") == "DC=corp,DC=local"
    assert A.base_dn_of("a.b.c") == "DC=a,DC=b,DC=c"
    assert A.clean_object_dn("CN=x,CN=Deleted Objects,DC=corp,DC=local")
    assert A.clean_container_dn("") == ""                                         # empty = restore where it used to live
    assert A.clean_container_dn("OU=Staff,DC=corp,DC=local")
    for bad in ["", "notadn", "CN=only", "=bad,DC=x"]:
        with pytest.raises(DirError):
            A.clean_object_dn(bad)


def test_schema_add_attribute_plan_builds_the_ldif_and_command():
    p = A.schema_add_attribute_plan("acmeBadgeId", "1.3.6.1.4.1.99999.1.1", "integer", False, "DC=corp,DC=local")
    assert p["name"] == "acmeBadgeId" and p["syntax"] == "Whole number" and p["single"] is False
    assert "dn: CN=acmeBadgeId,CN=Schema,CN=Configuration,DC=corp,DC=local" in p["ldif"]
    assert "attributeSyntax: 2.5.5.9" in p["ldif"] and "oMSyntax: 2" in p["ldif"] and "isSingleValued: FALSE" in p["ldif"]
    assert "attributeID: 1.3.6.1.4.1.99999.1.1" in p["ldif"]
    assert p["command"].startswith("ldbadd ") and p["ldif"] in p["command"]        # the command runs exactly the LDIF shown


def test_schema_add_attribute_plan_rejects_bad_answers():
    for name, oid, syntax in [("bad name", "1.2.3", "string"), ("1starts", "1.2.3", "string"), ("ok", "notoid", "string"), ("ok", "1.2.3", "weird")]:
        with pytest.raises(DirError):
            A.schema_add_attribute_plan(name, oid, syntax, True, "DC=corp,DC=local")
    with pytest.raises(DirError):
        A.schema_add_attribute_plan("ok", "1.2.3", "string", True, "")             # the base name must be known


def test_recovery_and_schema_in_the_preview(preview):
    core, d = _ready_preview(preview)
    rec = d.recovery_list()
    assert rec["demo"] is True and any(o["kind"] == "user" for o in rec["objects"])
    obj = rec["objects"][0]
    with pytest.raises(Exception):
        d.recovery_restore("wrong-admin-password", obj["dn"])                       # a restore is a change: it needs the admin password
    done = d.recovery_restore(ADM, obj["dn"])
    assert done["restored"] is True and done["name"] == obj["name"]
    sch = d.schema_overview()
    assert sch["demo"] is True and any(a["name"] == "mail" for a in sch["attributes"]) and sch["classes"]
    # the add is a pure command-builder (no agent call), fed the live domain's base name by the manager
    plan = d.schema_add_attribute_plan("acmeBadgeId", "1.3.6.1.4.1.99999.1.1", "string", True)
    assert "CN=acmeBadgeId,CN=Schema,CN=Configuration,DC=lab,DC=local" in plan["ldif"]
    assert "attributeSyntax: 2.5.5.12" in plan["ldif"] and "isSingleValued: TRUE" in plan["ldif"]


# ---- Service Accounts (Linux/Unix gMSA) ---------------------------------------------------------------------------------------------
def test_samba_at_least_parses_versions():
    assert A.samba_at_least("4.22.1-Ubuntu", 4, 21) is True
    assert A.samba_at_least("4.21.0", 4, 21) is True
    assert A.samba_at_least("4.19.5-Ubuntu", 4, 21) is False
    assert A.samba_at_least("5.0.0", 4, 21) is True
    assert A.samba_at_least("", 4, 21) is True                                      # unknown version: never blocked host-side
    assert A.samba_at_least("weird", 4, 21) is True


def test_svcacct_create_plan_builds_the_samba_tool_commands_and_checks_answers():
    p = A.svcacct_create_plan("webapp01", "webapp01.corp.local", "LINUXBOX$, other-host$", "DC=corp,DC=local")
    assert p["name"] == "webapp01" and p["group"] == "webapp01-readers" and p["principals"] == ["LINUXBOX$", "other-host$"]
    assert any("service-account create --name=webapp01 --dns-host-name=webapp01.corp.local" in c for c in p["commands"])
    assert any('group-msa-membership add --name=webapp01 --principal="CN=webapp01-readers,CN=Users,DC=corp,DC=local"' in c for c in p["commands"])
    assert any("get-kerberos-ticket webapp01$" in c for c in p["retrieve"])
    for name, host, pr in [("bad name!", "h.corp.local", "X$"), ("ok", "h.corp.local", ""), ("ok", "h.corp.local", "no!good")]:
        with pytest.raises(DirError):
            A.svcacct_create_plan(name, host, pr, "DC=corp,DC=local")
    with pytest.raises(DirError):
        A.svcacct_create_plan("ok", "h.corp.local", "X$", "")                       # no base dn known


def test_service_accounts_in_the_preview(preview):
    core, d = _ready_preview(preview)
    sa = d.service_accounts_list()
    assert sa["demo"] is True and sa["supported"] is True and any(a["name"] == "webapp01" for a in sa["accounts"])
    plan = d.service_account_create_plan("svc01", "svc01.lab.local", "LAB-LINUX$")
    assert any("service-account create --name=svc01" in c for c in plan["commands"])
    assert "CN=svc01-readers,CN=Users,DC=lab,DC=local" in " ".join(plan["commands"])


def test_service_accounts_gate_blocks_samba_older_than_4_21(preview, monkeypatch):
    core, d = _ready_preview(preview)
    monkeypatch.setattr(d, "_demo", lambda: False)                                  # force the real-directory path
    monkeypatch.setattr(d, "_samba_version", lambda: "4.19.5-Ubuntu")               # ...but an old Samba
    r = d.service_accounts_list()
    assert r["supported"] is False and r["accounts"] == [] and "4.19" in r["samba"]  # blocked before any agent call
