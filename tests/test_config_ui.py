"""Backup Current Config and Restore Config from Backup on the Developers page, in a real browser against the real program (a real vault and server on a local port). The only pretend
part is the root helper, which the test plays by writing the same files the real one writes."""
import json
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import VOL, Site                                        # noqa: E402
from test_dev_ui import browser, enter, open_console                    # noqa: E402,F401,F811
from vmos import configbak                                            # noqa: E402


def make_site(tmp_path, name, seed):
    site = Site(tmp_path / name, seed=seed)
    ops = Path(site.cfg.devops_dir)
    (ops / "request").mkdir(parents=True)
    (ops / "conf.json").write_text(json.dumps({"checkout": "/nowhere"}))
    site.ops = ops
    site.start()
    return site


@pytest.fixture
def sites(tmp_path):
    made = []

    def make(name, seed=True):
        s = make_site(tmp_path, name, seed)
        made.append(s)
        return s
    yield make
    for s in made:
        s.stop()


def helper(site, then=None):
    """The root helper: takes the request, says it is done (and does what the action would leave behind)."""
    def go():
        p = site.ops / "request" / "req.json"
        for _ in range(300):
            if p.exists():
                break
            time.sleep(0.05)
        req = json.loads(p.read_text())
        p.unlink()
        if then:
            then(req)
        now = int(time.time())
        (site.ops / "status.json").write_text(json.dumps({"job": req["id"], "action": req["action"], "expect": "", "state": "done", "message": "All done.", "started": now, "updated": now, "finished": now,
                                                          "steps": [{"title": "One", "state": "done"}]}))
    t = threading.Thread(target=go, daemon=True)
    t.start()
    return t


def test_the_card_offers_both_buttons_and_the_backup_downloads_a_file_only_the_volume_password_opens(browser, sites):
    site = sites("a")
    pg = open_console(browser, site)
    enter(pg)
    pg.wait_for_selector("#dv-config")
    assert pg.is_enabled("#dv-cfg-backup") and "Backup Current Config" in pg.inner_text("#dv-cfg-backup") and "Restore Config from Backup" in pg.inner_text("#dv-cfg-restore")
    assert pg.is_disabled("#dv-cfg-restore") and "already has 3 machines" in pg.inner_text("#dv-config")             # a server with machines is not restored over
    helper(site)
    with pg.expect_download() as d:
        pg.click("#dv-cfg-backup")
    path = d.value.path()
    assert d.value.suggested_filename.startswith("vmos-config-") and d.value.suggested_filename.endswith(".vmosconf")
    data = Path(path).read_bytes()
    assert configbak.open_file(data, VOL)["counts"]["people"] == 2
    pg.wait_for_selector("#dv-cfg-note")
    note = pg.inner_text("#dv-cfg-note")
    assert "Saved vmos-config-" in note and "2 people" in note and "NOT included" in note and "volume password" in note        # no certificate on this test server, and it says so
    assert pg.errors == []


def test_restoring_shows_what_is_in_the_file_and_changes_nothing_until_the_box_is_ticked(browser, sites, tmp_path):
    old = sites("old")
    data, _ = configbak.make(old.core, {"cert.pem": b"-----BEGIN CERTIFICATE-----\nx\n", "key.pem": b"-----BEGIN PRIVATE KEY-----\nx\n"})
    f = tmp_path / "saved.vmosconf"
    f.write_bytes(data)
    new = sites("new", seed=False)
    before = (Path(new.cfg.vault_dir) / "header.json").read_text()
    pg = open_console(browser, new)
    enter(pg)
    pg.wait_for_selector("#dv-cfg-restore:not([disabled])")
    pg.click("#dv-cfg-restore")
    pg.wait_for_selector("#dv-cfg-file")
    pg.set_input_files("#dv-cfg-file", str(f))
    pg.fill("#dv-cfg-pw", "not the password at all 1!")
    pg.click("button:has-text('Open the file')")
    pg.wait_for_selector(".toast.error, [role=alert]")
    assert "volume password" in pg.inner_text("body") and not pg.query_selector("#dv-cfg-ok")
    pg.fill("#dv-cfg-pw", VOL)
    pg.click("button:has-text('Open the file')")
    pg.wait_for_selector("#dv-cfg-ok")
    shown = pg.inner_text("#dv-cfg-out")
    assert "2 people" in shown and "3 machines" in shown and "has the server's certificate" in shown and "OLD server's volume password" in shown
    assert pg.is_disabled("button:has-text('Replace the configuration')")
    assert (Path(new.cfg.vault_dir) / "header.json").read_text() == before                                          # still nothing changed
    pg.check("#dv-cfg-ok")
    assert pg.is_enabled("button:has-text('Replace the configuration')")
    helper(new)
    pg.click("button:has-text('Replace the configuration')")
    want = configbak.open_file(data, VOL)["head"]["vault"]
    for _ in range(100):
        if json.loads((Path(new.cfg.vault_dir) / "header.json").read_text()) == want:
            break
        time.sleep(0.1)
    assert json.loads((Path(new.cfg.vault_dir) / "header.json").read_text()) == want
    for _ in range(100):
        if (new.ops / "status.json").exists():
            break
        time.sleep(0.1)
    assert (new.ops / "status.json").exists() and not (new.ops / "request" / "req.json").exists()
    assert [p.name for p in (Path(new.cfg.vault_dir)).glob("config-before-restore-*")]
    assert pg.errors == []
