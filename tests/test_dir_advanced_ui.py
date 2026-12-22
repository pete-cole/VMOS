"""The Advanced Services tab of Directory Services in a real browser, against the real program in the Hot Staging Zone's preview mode (its directory, its DNS zones and its audit
log are all made up, as the Policy tab's computers are): the catalog's live and not-yet-selectable tiles, the DNS page's browse/test/add-record/create-zone wizards, and the
Auditing page's sign-in and change logs. The guest program's own dns.* commands are not exercised here; see tests/test_dir_advanced.py for those, against a stand-in channel."""
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import Site                                               # noqa: E402
from test_dev_ui import browser, open_console                           # noqa: E402,F401

JS = Path(__file__).resolve().parent.parent / "vmos" / "static" / "js"


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


def directory_ready(site):
    site.core.directory.update_conf(enabled=True, ready=True, demo=True, domain="corp.local", netbios="CORP", host="dc1", ip="10.247.0.2", created=int(time.time()))


def advanced_tab(browser, site, **kw):
    pg = open_console(browser, site, route="directory", **kw)
    pg.wait_for_selector(".dir-tabs")
    pg.get_by_role("tab", name="Advanced Services").click()
    return pg


def test_the_script_is_valid_javascript(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("no node")
    for name in ("views/diradvanced.js", "views/directory.js"):
        f = tmp_path / (name.replace("/", "_") + ".mjs")
        f.write_text((JS / name).read_text())
        r = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr


def test_without_a_running_directory_the_tab_points_back_to_the_set_up(browser, site):
    pg = advanced_tab(browser, site)
    pg.wait_for_selector("text=once your directory is running")
    pg.click("button:has-text('Set up the directory')")
    pg.wait_for_selector(".dir-flow")
    assert pg.errors == []


def test_the_catalog_shows_what_is_ready_and_why_the_rest_is_not(browser, site):
    directory_ready(site)
    pg = advanced_tab(browser, site)
    pg.wait_for_selector(".adv-tile")
    tiles = pg.locator(".adv-tile")
    assert tiles.count() >= 10
    assert pg.get_by_role("button", name="DNS (Active Directory-Integrated Zones)").count() == 1
    assert pg.get_by_role("button", name="Auditing & Directory Forensics").count() == 1
    assert pg.get_by_role("button", name="Trust Relationships & Boundaries").count() == 1
    assert pg.get_by_role("button", name="Privileged Access & Tiering").count() == 1
    assert pg.get_by_role("button", name="Fine-Grained Password Policies").count() == 1
    assert pg.get_by_role("button", name="AD Backup & Disaster Recovery").count() == 1
    sites_tile = pg.locator(".adv-tile.off", has_text="Sites, Subnets & Replication Topology")
    pg.wait_for_selector(".adv-tile.off")
    assert sites_tile.count() == 1 and "domain controller" in sites_tile.inner_text()
    assert pg.errors == []


def test_dns_browse_test_and_add_record_wizards(browser, site):
    directory_ready(site)
    pg = advanced_tab(browser, site)
    pg.get_by_role("button", name="DNS (Active Directory-Integrated Zones)").click()
    pg.wait_for_selector("text=Browse your DNS zones and records")

    pg.fill("input[type=password]", "whatever-it-is-not-checked-in-a-preview")
    pg.click("button:has-text('Show my DNS zones')")
    pg.wait_for_selector("button:has-text('corp.local')")
    pg.click("button:has-text('corp.local')")
    pg.wait_for_selector(".dir-table")
    assert "10.247.0.2" in pg.inner_text(".dir-table")

    pg.locator("div.card:has-text('Test a name') input:not([type])").first.fill("dc1.corp.local")
    pg.click("div.card:has-text('Test a name') button:has-text('Test')")
    pg.wait_for_selector("text=Found: 10.247.0.2")

    inputs = pg.locator("div.card:has-text('Add a record') input:not([type])")
    inputs.nth(0).fill("corp.local")
    inputs.nth(1).fill("files")
    inputs.nth(2).fill("10.0.0.9")
    pg.click("div.card:has-text('Add a record') button:has-text('Get the command')")
    pg.wait_for_selector("text=samba-tool dns add")
    assert pg.errors == []


def test_auditing_shows_sign_ins_and_changes(browser, site):
    directory_ready(site)
    pg = advanced_tab(browser, site)
    pg.get_by_role("button", name="Auditing & Directory Forensics").click()
    pg.wait_for_selector(".dir-table")
    assert "alice" in pg.inner_text(".dir-table")
    pg.click("button:has-text('Change log')")
    pg.wait_for_selector("text=Domain Admins")
    assert pg.errors == []


def test_trusts_lists_what_exists_and_builds_a_create_command(browser, site):
    directory_ready(site)
    pg = advanced_tab(browser, site)
    pg.get_by_role("button", name="Trust Relationships & Boundaries").click()
    pg.wait_for_selector(".dir-table")
    assert "partner.example" in pg.inner_text(".dir-table")

    inputs = pg.locator("div.card:has-text('Create a trust') input:not([type])")
    inputs.nth(0).fill("other.example")
    inputs.nth(1).fill("OTHER\\administrator")
    pg.click("div.card:has-text('Create a trust') button:has-text('Get the command')")
    pg.wait_for_selector("text=samba-tool domain trust create other.example")
    assert pg.errors == []


def test_tiering_lists_privileged_accounts_and_their_risk_flags(browser, site):
    directory_ready(site)
    pg = advanced_tab(browser, site)
    pg.get_by_role("button", name="Privileged Access & Tiering").click()
    pg.wait_for_selector(".dir-table")
    body = pg.inner_text(".dir-table")
    assert "administrator" in body and "j.chen" in body
    assert "Password never expires" in pg.inner_text("body")
    assert "Kerberos pre-authentication not required" in pg.inner_text("body")
    assert "adminCount" in pg.inner_text("body")
    assert pg.errors == []


def test_password_policies_builds_a_create_and_apply_command(browser, site):
    directory_ready(site)
    pg = advanced_tab(browser, site)
    pg.get_by_role("button", name="Fine-Grained Password Policies").click()
    pg.wait_for_selector("text=Create a password policy")
    pg.fill("input[placeholder='Stronger-for-Admins']", "Stronger-for-Admins")
    pg.fill("input[placeholder='Domain Admins']", "Domain Admins")
    pg.fill("input[placeholder='e.g. 14']", "14")
    pg.click("button:has-text('Get the commands')")
    pg.wait_for_selector("text=samba-tool domain passwordsettings pso create")
    body = pg.inner_text("body")
    assert '"Stronger-for-Admins"' in body and "--min-pwd-length=14" in body
    assert "samba-tool domain passwordsettings pso apply" in body
    assert pg.errors == []


def test_backup_builds_an_online_backup_command_and_a_restore_command(browser, site):
    directory_ready(site)
    pg = advanced_tab(browser, site)
    pg.get_by_role("button", name="AD Backup & Disaster Recovery").click()
    pg.wait_for_selector("text=Back up your domain")
    pg.fill("input[placeholder='/var/backups/yado-domain']", "/var/backups/yado-domain")
    pg.click("div.card:has-text('Back up your domain') button:has-text('Get the command')")
    pg.wait_for_selector("text=samba-tool domain backup online")
    assert "--targetdir=/var/backups/yado-domain" in pg.inner_text("body")

    assert "brand new" in pg.inner_text("div.card:has-text('Restore from a backup')")
    pg.fill("input[placeholder='dc1']", "dc1")
    pg.fill("input[placeholder='/var/lib/samba']", "/var/lib/samba")
    pg.locator("input[placeholder^='/var/backups/yado-domain/samba-backup']").fill("/var/backups/yado-domain/samba-backup-2026.tar.bz2")
    pg.click("div.card:has-text('Restore from a backup') button:has-text('Get the command')")
    pg.wait_for_selector("text=samba-tool domain backup restore")
    body = pg.inner_text("body")
    assert "--newservername=dc1" in body and "--targetdir=/var/lib/samba" in body
    assert pg.errors == []
