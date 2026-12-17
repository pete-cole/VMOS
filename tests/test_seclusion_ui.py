"""Share & network, Seclusion, in a real browser against the real program: the computers watched by the check-in program, why one is cut off, enrolling with a one-time code and the commands to type,
Begin Remediation, letting one back in and cutting one off by hand. Each change needs the admin password."""
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, Site                                          # noqa: E402
from test_dev_ui import browser, open_console                            # noqa: E402,F401,F811
from test_net_wizard_ui import admin, until                              # noqa: E402

JS = Path(__file__).resolve().parent.parent / "vmos" / "static" / "js"
URL = "https://192.168.1.10:8443"


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path / "s", staging=True)
    s.start()
    yield s
    s.stop()


def win(pending=()):
    return {"os": {"family": "windows", "id": "windows", "name": "Windows 11 Pro", "version": "10.0", "build": 22631, "ubr": 4000, "arch": "x86_64", "edition": "Professional", "server": False, "core": False},
            "items": [{"k": "win", "n": "7-Zip", "v": "23.01"}], "hotfixes": [], "pending": list(pending), "pending_known": True, "reboot_required": False, "reboot_reasons": []}


def enrol(h, name, ip, kind="windows", report=None, health=None):
    r = h.enrol(ADM, name, ip, kind, URL)
    out = h.agent_enrol(r["code"], ip, name.upper())
    tok = f"{out['id']}.{out['secret']}"
    h.checkin(tok, ip, {"agent": {"v": 1}, "report": report or win(), "health": health or {"av": {"present": True, "realtime": True, "sig_age_days": 0, "threats": 0}, "fw": {"enabled": True}}})
    return r["computer"]["id"], tok


def test_the_script_is_valid_javascript(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("no node")
    for name in ("views/netseclusion.js", "views/netoutside.js", "views/network.js", "views/vmachines.js"):
        f = tmp_path / (name.replace("/", "_") + ".mjs")
        f.write_text((JS / name).read_text())
        r = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, (name, r.stderr)


def test_the_tab_explains_itself_when_nothing_is_enrolled_and_enrolling_gives_a_code_and_the_commands(browser, site):
    pg = open_console(browser, site, route="share")
    pg.wait_for_selector("#ntab-seclusion")
    pg.click("#ntab-seclusion")
    pg.wait_for_selector("text=No computers are enrolled")
    assert "How it works" in pg.inner_text(".nw") and "cut off at once" in pg.inner_text(".nw")
    pg.click("button:has-text('Enrol a computer')")
    pg.fill("input[aria-label='Computer name']", "Front desk")
    pg.fill("input[aria-label='Its address']", "192.168.1.50")
    pg.select_option("select[aria-label='Kind of computer']", "linux")
    pg.fill("input[aria-label='This server\\'s address on your local network']", "192.168.1.10")
    pg.click("button:has-text('Make the code')")
    admin(pg)
    pg.wait_for_selector("dialog[open] .dir-code")
    text = pg.inner_text("dialog[open]")
    assert "Code for Front desk" in text and "curl -fsS" in text and "sudo python3 /tmp/vmos-health.py" in text and "192.168.1.10" in text
    c = site.core.health.overview()["computers"]
    assert [x["name"] for x in c] == ["Front desk"] and c[0]["status"] == "waiting" and c[0]["code_pending"]
    assert pg.errors == []


def test_each_computer_says_why_it_is_cut_off_and_what_would_fix_it_and_the_buttons_work(browser, site):
    h = site.core.health
    ok, _ = enrol(h, "Reception", "192.168.1.51")
    bad, tok = enrol(h, "Front desk", "192.168.1.50")
    h.seclude(ADM, bad, "Seen scanning the network")
    warn, wt = enrol(h, "Laptop", "192.168.1.52", report=win([{"kb": "5034441", "title": "Security update", "cves": [], "sev": "Important", "reboot": False, "size": 1}]))
    pg = open_console(browser, site, route="share")
    pg.wait_for_selector("#ntab-seclusion")
    pg.click("#ntab-seclusion")
    pg.wait_for_selector(".nw-comp-card")
    t = pg.inner_text(".nw")
    assert "1 healthy" in t and "1 need attention" in t and "1 cut off" in t
    cards = pg.locator(".nw-comp-card")
    assert cards.count() == 3 and "secluded" in cards.nth(0).get_attribute("class")                    # the cut-off one is first
    first = cards.nth(0).inner_text()
    assert "Front desk" in first and "Why it is cut off" in first and "Seen scanning the network" in first and "Begin Remediation" in first
    laptop = pg.locator(".nw-comp-card", has_text="Laptop").inner_text()
    assert "Needs fixing within" in laptop and "Install the waiting updates" in laptop

    # Begin Remediation on the laptop: only fixed words are queued, and nothing happens without the password
    pg.locator(".nw-comp-card", has_text="Laptop").locator("button:has-text('Begin Remediation')").click()
    admin(pg, "wrong-password-here")
    until(lambda: pg.locator(".toast").count() > 0)                                                   # refused, in words
    assert not h.computer(warn)["remediation"]
    pg.locator(".nw-comp-card", has_text="Laptop").locator("button:has-text('Begin Remediation')").click()
    admin(pg)
    until(lambda: (h.computer(warn)["remediation"] or {}).get("state") == "queued")
    assert [s["do"] for s in h.computer(warn)["remediation"]["steps"]] == ["install-updates"]
    until(lambda: "waiting for the computer to pick it up" in pg.locator(".nw-comp-card", has_text="Laptop").inner_text())

    # let the cut-off one back in for a day
    pg.locator(".nw-comp-card", has_text="Front desk").locator("button:has-text('Let back in')").click()
    pg.wait_for_selector("dialog[open] select")
    pg.click("dialog[open] button:has-text('Let it back in')")
    admin(pg)
    until(lambda: h.firewall_plan()["secluded"] == [])
    until(lambda: "Let back in by an administrator" in pg.locator(".nw-comp-card", has_text="Front desk").inner_text() or "Healthy" in pg.locator(".nw-comp-card", has_text="Front desk").inner_text())

    # cut off a healthy one by hand, with a reason
    pg.locator(".nw-comp-card", has_text="Reception").locator("button:has-text('Cut off')").click()
    pg.fill("dialog[open] input[aria-label='Why it is cut off']", "Lost laptop")
    pg.click("dialog[open] button:has-text('Cut it off')")
    admin(pg)
    until(lambda: h.firewall_plan()["secluded"] == ["192.168.1.51"])
    until(lambda: "Lost laptop" in pg.locator(".nw-comp-card", has_text="Reception").inner_text())
    assert pg.errors == []


def test_the_rules_are_saved_with_the_password_and_a_bad_number_is_refused(browser, site):
    pg = open_console(browser, site, route="share")
    pg.wait_for_selector("#ntab-seclusion")
    pg.click("#ntab-seclusion")
    pg.wait_for_selector("summary:has-text('Rules for cutting off')")
    pg.click("summary:has-text('Rules for cutting off')")
    pg.fill("input[aria-label='Days to fix a lesser problem']", "3")
    pg.click("button:has-text('Save')")
    admin(pg)
    until(lambda: site.core.health.overview()["policy"]["grace_days"] == 3)
    pg.fill("input[aria-label='Days to fix a lesser problem']", "500")
    pg.click("button:has-text('Save')")
    admin(pg)
    until(lambda: pg.locator(".toast").count() > 0)
    assert site.core.health.overview()["policy"]["grace_days"] == 3
    assert pg.errors == []
