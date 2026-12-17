"""The pure rules behind the Directory page: names (including .local), password rules and the generated password, the join steps, package versions and the alerts."""
import ipaddress
import re

import pytest

from vmos import dirmodel as D


# ---- names ---------------------------------------------------------------------------------------------------------------------------
def test_local_domains_are_allowed_and_explained():
    r = D.check_names("Lab.LOCAL")
    assert r["domain"] == "lab.local" and r["netbios"] == "LAB" and r["fqdn"] == "dc1.lab.local" and r["kind"] == "local"
    assert any("mDNS" in n["text"] for n in r["notes"]) and all(n["level"] == "info" for n in r["notes"])      # explained, not scolded


@pytest.mark.parametrize("bad", ["", "corp", "corp.", "a..b", "-x.local", "bad name.local", "x.123", "corp.localhost", "x" * 70 + ".local", "ünï.local"])
def test_names_that_cannot_work_are_refused_in_words(bad):
    with pytest.raises(D.DirError) as e:
        D.check_names(bad)
    assert str(e.value) and not str(e.value).startswith("Traceback")


def test_short_name_and_server_name_rules():
    assert D.check_names("corp.example.com")["netbios"] == "CORP"
    assert D.check_names("a-very-long-company-name.local")["netbios"] == "A-VERY-LONG-COMP"[:15].strip("-")
    with pytest.raises(D.DirError):
        D.check_names("corp.local", netbios="WORKGROUP")
    with pytest.raises(D.DirError):
        D.check_names("corp.local", host="corp")                                      # the server may not be called like the domain
    with pytest.raises(D.DirError):
        D.check_names("corp.local", host="dc 1")


def test_a_two_part_public_name_is_warned_about():
    r = D.check_names("example.com")
    assert r["kind"] == "public" and any(n["level"] == "warn" for n in r["notes"])
    assert not any(n["level"] == "warn" for n in D.check_names("ad.example.com")["notes"])


# ---- password rules ------------------------------------------------------------------------------------------------------------------
def test_policy_is_cleaned_and_bounded():
    p = D.clean_policy({"min_len": "16"})
    assert p["min_len"] == 16 and p["complexity"] is True and p["history"] == 24
    for bad in ({"min_len": 3}, {"min_len": "x"}, {"lock_threshold": 100000}, {"min_age": 30, "max_age": 20}):
        with pytest.raises(D.DirError):
            D.clean_policy(bad)


def test_password_problems_are_in_plain_words():
    pol = D.POLICY_DEFAULT
    assert D.password_problems("", pol) == ["Type a password."]
    assert any("at least" in x for x in D.password_problems("Short1!", pol))
    assert any("three kinds" in x for x in D.password_problems("alllowercaseletters", pol))
    assert any("Administrator" in x or "administrator" in x for x in D.password_problems("My-Administrator-Pass-99", pol))
    assert D.password_problems("Correct-Horse-Battery-9", pol) == []
    assert D.password_problems("Correct-Horse-Battery-9\x07", pol)                   # control characters never reach Samba


def test_generated_passwords_meet_the_rules_and_are_safe_to_paste():
    seen = set()
    for _ in range(40):
        pw = D.generate_password()
        seen.add(pw)
        assert D.password_problems(pw, D.POLICY_DEFAULT, "") == [] and len(pw) >= 20
        assert re.fullmatch(r"[A-Za-z0-9._+=-]+", pw) and pw[0] not in "-_.+="        # nothing a shell or PowerShell treats specially; no leading dash
    assert len(seen) == 40
    longer = D.generate_password({"min_len": 40})
    assert len(longer) >= 44 and D.password_problems(longer, {"min_len": 40}, "") == []


# ---- what to tell the person -------------------------------------------------------------------------------------------------------
def test_join_steps_for_a_local_domain():
    j = D.join_info("lab.local", "LAB", "dc1.lab.local", "10.247.0.2", "10.77.0.1", "local")
    assert j["local"] is True
    assert 'Add-Computer -DomainName "lab.local" -Credential "LAB\\Administrator" -Restart' in j["windows_join"]
    assert "Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.lab.local" in j["windows_check"] and "SuffixSearchList" in j["windows_check"]
    assert "10.77.0.1" in j["windows_check"] and "MulticastDNS=no" in j["linux_script"] and "hosts: files dns" in j["linux_script"]
    assert 'realm join --user="$ADMIN" "$DOMAIN"' in j["linux_script"] and j["linux_script"].startswith("#!/usr/bin/env bash")
    assert j["login"].startswith("LAB\\Administrator")


def test_join_steps_for_an_ordinary_domain_have_no_local_tweaks():
    j = D.join_info("ad.example.com", "AD", "dc1.ad.example.com", "10.247.0.2")
    assert j["local"] is False and "SuffixSearchList" not in j["windows_check"] and "MulticastDNS" not in j["linux_script"]
    assert "/etc/resolver" not in j["mac_check"]


def test_join_steps_for_a_mac():
    j = D.join_info("lab.local", "LAB", "dc1.lab.local", "10.247.0.2", "10.77.0.1", "local")
    assert "dsconfigad -add lab.local -username Administrator" in j["mac_join"] and "dsconfigad -show" in j["mac_join"]
    assert "echo 'nameserver 10.77.0.1' | sudo tee /etc/resolver/lab.local" in j["mac_check"]                       # a .local name would otherwise go to Bonjour
    assert "dig +short -t SRV _ldap._tcp.dc._msdcs.lab.local" in j["mac_check"] and "dc1.lab.local" in j["mac_check"]
    assert "password" not in j["mac_join"].lower().replace("# it asks for the administrator password you chose.", "")     # the password is asked for, never part of the command
    j2 = D.join_info("ad.example.com", "AD", "dc1.ad.example.com", "10.247.0.2", "10.77.0.1")
    assert "dsconfigad -add ad.example.com" in j2["mac_join"] and "/etc/resolver" not in j2["mac_check"]


def test_the_generated_linux_script_is_valid_shell(tmp_path):
    import subprocess
    for kind, dom in (("local", "lab.local"), ("other", "ad.example.com")):
        f = tmp_path / f"{kind}.sh"
        f.write_text(D.join_info(dom, "LAB", f"dc1.{dom}", "10.247.0.2", kind=kind)["linux_script"])
        assert subprocess.run(["bash", "-n", str(f)], capture_output=True).returncode == 0


# ---- package versions (Debian rules) -------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("a,b,want", [
    ("4.23.6+dfsg-1ubuntu2.4", "4.23.6+dfsg-1ubuntu2.5", -1), ("4.23.14+dfsg-1", "4.23.6+dfsg-1ubuntu2.4", 1), ("1:2.0-1", "9.9-1", 1), ("1.0~rc1-1", "1.0-1", -1),
    ("1.0-1", "1.0-1", 0), ("2.10-1", "2.9-1", 1), ("1.0+b1-1", "1.0-1", 1)])
def test_deb_compare_follows_dpkg(a, b, want):
    assert D.deb_compare(a, b) == want and D.deb_compare(b, a) == -want


def test_packages_index_and_outdated():
    idx = D.parse_packages_index("Package: samba\nVersion: 2:4.23.6+dfsg-1ubuntu2.4\n\nPackage: samba\nVersion: 2:4.23.6+dfsg-1ubuntu2.5\n\nPackage: bash\nVersion: 5.2-1\n")
    assert idx == {"samba": "2:4.23.6+dfsg-1ubuntu2.5", "bash": "5.2-1"}
    old = D.outdated([{"n": "samba", "v": "2:4.23.6+dfsg-1ubuntu2.4"}, {"n": "bash", "v": "5.2-1"}, {"n": "gone", "v": "1"}], idx)
    assert old == [{"name": "samba", "have": "2:4.23.6+dfsg-1ubuntu2.4", "new": "2:4.23.6+dfsg-1ubuntu2.5"}]


# ---- alerts --------------------------------------------------------------------------------------------------------------------------
def test_a_new_domain_admin_is_a_critical_alert_but_the_first_look_is_not():
    base = {"Domain Admins": ["Administrator"], "Schema Admins": ["Administrator"]}
    assert D.diff_privileged(None, base) == []                                       # nothing to compare with yet
    assert D.diff_privileged(base, base) == []
    now = {**base, "Domain Admins": ["Administrator", "mallory"]}
    a = D.diff_privileged(base, now)
    assert len(a) == 1 and a[0]["level"] == "critical" and "mallory" in a[0]["title"] and a[0]["id"] == "priv:Domain Admins"
    assert D.diff_privileged(base, {**base, "Backup Operators": ["x"]})[0]["level"] == "high"
    assert D.diff_privileged(base, {"Domain Admins": []}) == []                      # someone leaving is not an attack


def test_integrity_findings_become_alerts():
    clean = {"maq": 0, "preauth_off": [], "unconstrained": [], "plaintext": False, "guest_enabled": False, "krbtgt_age_days": 30, "spn_users": ["krbtgt"]}
    assert D.judge_integrity(clean) == []
    bad = D.judge_integrity({**clean, "maq": 10, "plaintext": True, "guest_enabled": True, "preauth_off": ["bob"], "krbtgt_age_days": 500, "spn_users": ["svc"]})
    ids = {a["id"]: a["level"] for a in bad}
    assert ids == {"maq": "high", "plaintext": "critical", "guest": "high", "preauth": "high", "krbtgt": "warn", "spn": "warn"}
    assert D.judge_integrity(None) == []


def test_exposure_alerts_say_when_there_is_no_fix_and_skip_the_unimportant():
    a = D.exposure_alert("CVE-2026-110538", "high", "x" * 900, "needed", "samba")
    assert a["level"] == "high" and a["cve"] == "CVE-2026-110538" and "has not released a fix" in a["title"] and len(a["detail"]) <= 500 and a["id"] == "cve:CVE-2026-110538"
    assert "being prepared" in D.exposure_alert("CVE-1", "critical", "", "pending", "samba")["title"]
    assert D.exposure_alert("CVE-2", "low", "", "needed", "samba") is None and D.exposure_alert("CVE-3", "negligible", "", "needed", "samba") is None


def test_alert_fields_are_bounded_and_the_level_is_known():
    a = D.alert("x", "bogus", "t" * 500, "d" * 2000, "f" * 2000)
    assert a["level"] == "info" and len(a["title"]) == 140 and len(a["detail"]) == 600 and len(a["fix"]) == 400


# ---- the directory's own zone --------------------------------------------------------------------------------------------------------
def test_the_zone_network_never_overlaps_an_existing_one():
    assert D.pick_subnet([]) == "10.247.0.0/28"
    assert D.pick_subnet(["10.247.0.0/24"]) == "10.247.1.0/28"
    taken = ["10.247.0.0/28", "10.247.1.0/24", "garbage", "192.168.1.0/24"]
    got = D.pick_subnet(taken)
    assert all(not ipaddress.ip_network(got).overlaps(ipaddress.ip_network(t, strict=False)) for t in taken if t != "garbage")
    with pytest.raises(D.DirError):
        D.pick_subnet(["10.247.0.0/16"] + [f"10.247.{k}.0/24" for k in range(256)])
