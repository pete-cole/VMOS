"""The Developers page in a real browser, against the real program: the top-bar button, the admin-password gate, what is waiting, the Publish box with its tick, the progress while the
site updates, the list of earlier versions with pictures, and going back. The program is real (a real vault and server on a local port); the only pretend parts are the hypervisor and the
root helper, which the test plays by writing the same status file the real helper writes. GitHub is a local bare repository."""
import io
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, VOL, Site                                   # noqa: E402
from test_dev import Repo, git, manifest                              # noqa: E402

PIL = pytest.importorskip("PIL.Image")


def png(color, size=(640, 400)):
    from PIL import Image, ImageDraw
    im = Image.new("RGB", size, color)
    d = ImageDraw.Draw(im)
    d.rectangle((20, 20, size[0] - 20, 60), fill=(255, 255, 255))
    d.text((30, 30), "Home page", fill=(0, 0, 0))
    b = io.BytesIO()
    im.save(b, "PNG")
    return b.getvalue()


@pytest.fixture
def world(tmp_path):
    repo = Repo(tmp_path / "gh")
    repo.staging = repo.make_staging(man=manifest(pages=[{"title": "Home", "route": "home", "shot": "deploy/previews/home.png"}]), shot=png((40, 90, 160)))
    site = Site(tmp_path / "site", seed=True)
    ops = Path(site.cfg.devops_dir)
    (ops / "request").mkdir(parents=True)
    (ops / "conf.json").write_text(json.dumps({"checkout": str(repo.work), "owner": "root", "origin": "https://github.com/pete-cole/vmos.git", "fetch_url": str(repo.origin), "push_url": str(repo.origin)}))
    for d, sha in ((site.cfg.live_app, repo.main[4]), (site.cfg.staging_app, repo.staging)):
        Path(d).mkdir(parents=True, exist_ok=True)
        (Path(d) / "VERSION.json").write_text(json.dumps({"commit": sha, "subject": "x", "at": 1, "branch": "main"}))
    ents = []
    for i, sha in enumerate(repo.main):
        ents.append({"id": f"2026010{i}-120000-{sha[:7]}", "at": 1_767_225_600 + i * 86400, "kind": "install" if i == 0 else "publish", "commit": sha, "tree": repo.tree(sha), "title": f"Version {i}: " + ("start" if i == 0 else f"feature {i}"),
                     "summary": f"What version {i} brought.", "changes": [f"Added thing {i}a", f"Fixed thing {i}b"], "shots": [] if i == 0 else [{"title": "Home", "route": "home"}], "baseline": i == 0})
    (ops / "history.json").write_text(json.dumps({"entries": ents}))
    for e in ents[1:]:
        d = ops / "history" / e["id"]
        d.mkdir(parents=True)
        (d / "shot-0.png").write_bytes(png((20 + 30 * int(e["id"][7]), 120, 90)))
    site.repo, site.ents, site.ops = repo, ents, ops
    site.start()
    yield site
    site.stop()


@pytest.fixture
def browser():
    pw = pytest.importorskip("playwright.sync_api")
    p = pw.sync_playwright().start()
    try:
        b = p.chromium.launch()
    except Exception as e:                                                   # pragma: no cover
        p.stop()
        pytest.skip(f"no browser: {e}")
    yield b
    b.close()
    p.stop()


def open_console(browser, site, width=1200, height=1000, route="developers"):
    ctx = browser.new_context(viewport={"width": width, "height": height}, ignore_https_errors=True)
    ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'done'); } catch (e) {}")                  # no welcome tour in the way
    r = ctx.request.post(site.url + "/api/unlock", data=json.dumps({"volume_password": VOL}), headers={"X-VMOS": "1", "Content-Type": "application/json"})
    assert r.status == 200, r.text()
    pg = ctx.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto(f"{site.url}/#/{route}")
    pg.errors = errors
    return pg


def enter(pg, pw=ADM):
    pg.wait_for_selector("input[aria-label='Admin password']")
    pg.fill("input[aria-label='Admin password']", pw)
    pg.click("button:has-text('Open the Developers page')")


def request_file(site):
    return site.ops / "request" / "req.json"


def play_helper(site, steps_seconds=1.2, ok=True, message="The new version is live. Unlock the site with the volume password.", on_done=None):
    """What the root helper does: take the request, report progress, and (here) say it is done. Returns the thread."""
    def go():
        for _ in range(200):
            if request_file(site).exists():
                break
            time.sleep(0.05)
        req = json.loads(request_file(site).read_text())
        request_file(site).unlink()
        steps = ["Getting the latest version from GitHub", "Checking it is the version you approved", "Updating the VMOS folder (git pull)", "Installing"]
        st = {"job": req["id"], "action": req["action"], "expect": req.get("expect", ""), "state": "running", "message": "", "started": int(time.time()), "updated": int(time.time()), "finished": None,
              "steps": [{"title": t, "state": "pending"} for t in steps]}
        st["steps"][0]["state"] = "running"
        (site.ops / "status.json").write_text(json.dumps(st))
        time.sleep(steps_seconds)
        st["steps"][0]["state"], st["steps"][1]["state"] = "done", "running"
        st["updated"] = int(time.time())
        (site.ops / "status.json").write_text(json.dumps(st))
        time.sleep(steps_seconds)
        for s in st["steps"]:
            s["state"] = "done" if ok else s["state"]
        if on_done:
            on_done()
        st.update(state="done" if ok else "failed", message=message, finished=int(time.time()), updated=int(time.time()))
        if not ok:
            st["steps"][2]["state"] = "failed"
        (site.ops / "status.json").write_text(json.dumps(st))
    t = threading.Thread(target=go, daemon=True)
    t.start()
    return t


def stick_helper(site):
    """The helper reaches the install step and is then stopped by the site's own restart (install.sh's systemctl restart), so it never
    writes 'done' and its 'updated' goes stale. The page must still take the administrator to the sign-in screen rather than wait forever."""
    def go():
        for _ in range(200):
            if request_file(site).exists():
                break
            time.sleep(0.05)
        req = json.loads(request_file(site).read_text())
        request_file(site).unlink()
        steps = ["Getting the latest version from GitHub", "Checking it is the version you approved", "Updating the VMOS folder (git pull)",
                 "Saving a copy of your settings first", "Installing: Starting VMOS", "Writing down what changed"]
        st = {"job": req["id"], "action": req["action"], "expect": req.get("expect", ""), "state": "running", "step": 4, "message": "",
              "started": int(time.time()) - 90, "updated": int(time.time()) - 90, "finished": None,          # stale: no progress since the restart began
              "steps": [{"title": t, "state": "done"} for t in steps]}
        st["steps"][4]["state"], st["steps"][5]["state"] = "running", "pending"
        (site.ops / "status.json").write_text(json.dumps(st))                                                # then nothing more is ever written
    t = threading.Thread(target=go, daemon=True)
    t.start()
    return t


# ---- getting in ------------------------------------------------------------------------------------------------------------------------------------------------
def test_the_top_bar_has_a_developers_button_and_the_page_asks_for_the_admin_password(browser, world):
    pg = open_console(browser, world, route="home")
    pg.click("#dev-btn")
    enter_box = "input[aria-label='Admin password']"
    pg.wait_for_selector(enter_box)
    assert pg.url.endswith("#/developers") and "Administrator only" in pg.inner_text("main")
    assert pg.get_attribute("#dev-btn", "aria-current") == "page"
    assert not pg.query_selector("text=Publish Live")                                                # nothing about the changes is shown before the password
    assert not pg.is_visible("input[aria-label='Authenticator code']")                                  # two-factor is off: only the password is asked for
    enter(pg, "not-the-admin-password")
    pg.wait_for_selector("[role=alert]:not(:empty)")
    assert pg.query_selector(enter_box) and not pg.query_selector("text=Waiting for your approval")
    pg.fill(enter_box, VOL)                                                                              # the volume password is not the admin password
    pg.click("button:has-text('Open the Developers page')")
    pg.wait_for_function("() => { const a = document.querySelector('[role=alert]'); return !!a && a.textContent.length > 0; }")
    enter(pg)
    pg.wait_for_selector("text=Waiting for your approval")
    assert "Better Home page" in pg.inner_text("main") and pg.errors == []
    assert pg.get_attribute("a:has-text('How to use this page')", "href") == "/guide/developers.html"


def turn_on_two_factor(pg, site):
    from vmos import totp
    secret = totp.new_secret()
    r = pg.request.post(site.url + "/api/dev/totp/enroll", data=json.dumps({"admin_password": ADM, "secret": secret, "code": totp.code_now(secret)}), headers={"X-VMOS": "1", "Content-Type": "application/json"})
    assert r.status == 200, r.text()
    return lambda: totp.code_now(secret)


def test_with_two_factor_on_the_page_has_a_box_of_its_own_for_the_code(browser, world):
    pg = open_console(browser, world, width=412, height=900, route="home")                           # a phone
    pg.wait_for_selector("#dev-btn", state="attached")
    code = turn_on_two_factor(pg, world)
    pg.goto(f"{world.url}/#/developers")
    box = "input[aria-label='Authenticator code']"
    pg.wait_for_selector(box)                                                                        # both boxes are there before anything is sent
    enter(pg)                                                                                        # the password alone: it goes to the code box, nothing is refused
    assert pg.evaluate("document.activeElement.getAttribute('aria-label')") == "Authenticator code"
    pg.fill(box, "abcdef")
    pg.click("button:has-text('Open the Developers page')")
    pg.wait_for_selector("[role=alert]:not(:empty)")
    assert pg.input_value("input[aria-label='Admin password']") == ADM                               # a wrong code does not throw the password away
    pg.fill(box, code())
    pg.click("button:has-text('Open the Developers page')")
    pg.wait_for_selector("text=Waiting for your approval")
    assert pg.errors == []


def test_with_two_factor_on_the_admin_window_asks_for_the_code(browser, world):
    pg = open_console(browser, world, route="home")
    pg.wait_for_selector("#win-btn")
    code = turn_on_two_factor(pg, world)                                                             # after the console was opened: it notices
    pg.click("#win-btn")
    pg.click("button:has-text('Open admin window')")
    pg.fill("input[aria-label='Admin password']", ADM)
    pg.keyboard.press("Enter")
    box = "input[aria-label='Authenticator code']"
    pg.wait_for_selector(box)
    pg.fill(box, "abcdef")
    pg.keyboard.press("Enter")
    pg.wait_for_selector("[role=alert]:not(:empty)")
    pg.fill(box, code())
    pg.keyboard.press("Enter")
    pg.wait_for_selector(box, state="detached")
    pg.wait_for_selector("#win-btn.on")
    assert pg.errors == []


def test_it_locks_again_when_the_time_runs_out_or_when_asked(browser, world):
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector("text=Waiting for your approval")
    world.app.state.dev.gate.clear()                                                                    # twenty idle minutes later
    pg.click("button:has-text('Refresh')")
    pg.wait_for_selector("text=Administrator only")
    enter(pg)
    pg.wait_for_selector("text=Waiting for your approval")
    pg.click("button:has-text('Lock this page')")
    pg.wait_for_selector("text=Administrator only")
    assert "locked again" in pg.inner_text("main")
    assert pg.errors == []


# ---- reviewing -------------------------------------------------------------------------------------------------------------------------------------------------
def test_what_is_waiting_is_shown_with_its_description_pictures_and_the_zone(browser, world):
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector("text=Waiting for your approval")
    t = pg.inner_text("main")
    assert "Better Home page" in t and "The Home page now shows what to do next." in t and "A new card on Home" in t and "A clearer heading" in t and "1 change · 3 files" in t
    pg.wait_for_function("() => { const l = [...document.querySelectorAll('.dv-shot img')]; return l.length >= 1 && l.every(i => i.complete && i.naturalWidth > 0); }")
    assert pg.is_enabled("button:has-text('Publish Live')")
    assert "Hot Staging Zone" in t and "Copy the live site into it" in t and "PREVIEW" not in pg.title()
    href = pg.get_attribute("a:has-text('Open the Hot Staging Zone')", "href")
    assert href == f"http://127.0.0.1:{world.cfg.staging_port}/admin"                                    # the same computer's name, the zone's own port, through the administrator's door (the main address goes to the sign-in page)
    pg.click("text=Commits and files")
    assert "Preview: better Home page" in pg.inner_text("main") and "vmos/app.txt" in pg.inner_text("main")
    pg.click(".dv-shot")
    pg.wait_for_selector("dialog[open] img.dv-big")
    pg.click("dialog[open] button:has-text('Close')")


def test_the_hot_staging_link_uses_its_own_name_or_the_servers_address_when_the_page_was_opened_through_a_public_name(browser, world):
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector("text=Waiting for your approval")
    host = lambda name, ips, pub="": pg.evaluate("async ([n, a, p]) => (await import('/static/js/views/developers.js')).stagingHost(n, a, p)", [name, ips, pub])    # noqa: E731
    lan = ["192.168.192.7"]
    assert host("yado.one", lan) == {"host": "192.168.192.7", "via": "lan"}                                # a public name carries only the main port
    assert host("yado.one", []) == {"host": "yado.one", "via": ""}                                         # nothing better known: the name as before
    assert host("yado.one", lan, "staging.yado.one") == {"host": "staging.yado.one", "via": "public"}      # the zone's own name wins: no port
    for same in ("192.168.192.7", "10.0.0.5", "localhost", "ubuntu", "ubuntu.local", "nas.lan", "::1"):
        assert host(same, lan, "staging.yado.one") == {"host": same, "via": ""}, same                      # an address or a local name already reaches the port


def test_the_hot_staging_address_is_saved_checked_and_removed_from_the_page(browser, world, monkeypatch):
    from vmos.dev import Dev
    monkeypatch.setattr(Dev, "_probe_staging", lambda self, host: {"level": "ok", "code": "ok", "ok": True, "message": f"“{host}” reaches the Hot Staging Zone, showing abc1234."})
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector("#dv-stg-host")
    assert pg.is_disabled("#dv-stg-save") and pg.is_disabled("#dv-stg-check")                              # nothing typed and nothing saved: nothing to do
    pg.fill("#dv-stg-host", "staging.example.org")
    pg.wait_for_function("() => !document.getElementById('dv-stg-save').disabled")
    pg.click("#dv-stg-save")
    pg.wait_for_selector(".toast:has-text('The Hot Staging address is saved')")
    pg.wait_for_function("() => !document.getElementById('dv-stg-check').disabled")
    pg.click("#dv-stg-check")
    pg.wait_for_selector("[role=status]:has-text('reaches the Hot Staging Zone')")
    assert world.app.state.dev.staging_host() == "staging.example.org"
    pg.fill("#dv-stg-host", "staging.example.org:8444")                                                     # what cannot be a name is refused with a sentence
    pg.wait_for_function("() => !document.getElementById('dv-stg-save').disabled")
    pg.click("#dv-stg-save")
    pg.wait_for_selector(".toast.error:has-text('no port')")
    pg.fill("#dv-stg-host", "staging.example.org")
    pg.click("#dv-stg-clear")
    pg.wait_for_selector(".toast:has-text('removed')")
    assert world.app.state.dev.staging_host() == ""
    assert pg.errors == []


def test_opened_through_a_public_name_one_click_saves_the_suggested_name_and_the_link_uses_it(world, monkeypatch):
    """The page is opened as http(s)://yado.one:<port> (the name is mapped to this machine in the browser), the way it is through the tunnel: the note under the link offers the name, one click saves and checks it."""
    from urllib.parse import urlparse
    from vmos.dev import Dev
    pw = pytest.importorskip("playwright.sync_api")
    monkeypatch.setattr(Dev, "_probe_staging", lambda self, host: {"level": "ok", "code": "ok", "ok": True, "message": f"“{host}” reaches the Hot Staging Zone, showing abc1234."})
    u = urlparse(world.url)
    p = pw.sync_playwright().start()
    try:
        try:
            b = p.chromium.launch(args=["--host-resolver-rules=MAP yado.one 127.0.0.1"])
        except Exception as e:                                               # pragma: no cover
            pytest.skip(f"no browser: {e}")
        ctx = b.new_context(viewport={"width": 1200, "height": 1000}, ignore_https_errors=True)
        ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'done'); } catch (e) {}")
        pg = ctx.new_page()
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))
        base = f"{u.scheme}://yado.one:{u.port}"
        pg.goto(f"{base}/api/system/info")
        status = pg.evaluate("async (v) => (await fetch('/api/unlock', {method: 'POST', headers: {'X-VMOS': '1', 'Content-Type': 'application/json'}, body: JSON.stringify({volume_password: v})})).status", VOL)
        assert status == 200
        pg.goto(f"{base}/#/developers")
        enter(pg)
        pg.wait_for_selector("#dv-stg-use")
        assert "Use staging.yado.one" in pg.inner_text("#dv-stg-use")
        assert ":8444/admin" in pg.get_attribute("a:has-text('Open the Hot Staging Zone')", "href")            # before: the server's own address and the zone's port
        pg.click("#dv-stg-use")
        pg.wait_for_selector(".toast:has-text('The Hot Staging address is saved: staging.yado.one')")
        pg.wait_for_selector("[role=status]:has-text('reaches the Hot Staging Zone')")                        # it was checked at once
        assert world.app.state.dev.staging_host() == "staging.yado.one"
        assert pg.get_attribute("a:has-text('Open the Hot Staging Zone')", "href") == "https://staging.yado.one/admin"
        assert not pg.query_selector("#dv-stg-use")                                                           # the note is gone: the name is in use
        assert errors == []
        b.close()
    finally:
        p.stop()


def test_publishing_needs_the_tick_then_pushes_exactly_what_was_reviewed_and_follows_the_update(browser, world):
    pg = open_console(browser, world)
    enter(pg)
    pg.click("button:has-text('Publish Live')")
    pg.wait_for_selector("dialog[open]")
    d = pg.inner_text("dialog[open]")
    assert "Do you approve of and agree to publish all changes" in d and "everyone is signed out" in d and "Better Home page" in d
    assert pg.is_disabled("dialog[open] button:has-text('Publish')")                                     # not before the box is ticked
    assert not request_file(world).exists() and world.repo.rev("main") == world.repo.main[4]
    pg.check("dialog[open] #dv-approve")
    assert pg.is_enabled("dialog[open] button:has-text('Publish')")
    pg.uncheck("dialog[open] #dv-approve")
    assert pg.is_disabled("dialog[open] button:has-text('Publish')")
    pg.check("dialog[open] #dv-approve")
    helper = play_helper(world)
    pg.click("dialog[open] button:has-text('Publish')")
    pg.wait_for_selector("text=Updating the live site")
    pg.wait_for_selector(".dv-progress .chip:has-text('Working')")
    assert world.repo.rev("main") == world.repo.staging                                                  # GitHub has exactly the reviewed commit
    pg.wait_for_selector(".dv-steps2 li.running, .dv-steps2 li.done")
    pg.wait_for_selector(".toast:has-text('The live site was updated')", timeout=20000)
    helper.join(5)
    assert "Done" in pg.inner_text(".dv-progress")
    assert pg.errors == []


def test_a_deploy_whose_restart_stops_the_helper_still_sends_the_admin_to_the_sign_in_screen(browser, world):
    # The live site restarts in the middle of the install. If install.sh's own restart stops the helper before it can write "done",
    # the status is stuck at "Installing: Starting VMOS" with no further progress. The page must not sit there forever.
    pg = open_console(browser, world)
    enter(pg)
    helper = stick_helper(world)
    pg.click("button:has-text('Publish Live')")
    pg.check("dialog[open] #dv-approve")
    pg.click("dialog[open] button:has-text('Publish')")
    pg.wait_for_selector(".toast:has-text('Unlock it again to sign in')", timeout=20000)                    # taken to the sign-in screen, not left spinning
    helper.join(5)
    assert pg.errors == []


def wake(world, vid):
    """Make a machine count as awake (the demo site keeps a pool of pretend machines); wake(world, None) puts them all to sleep."""
    from demosite import DemoRuntime
    pool = world.core.runtime
    pool.rts.clear()
    pool.fg = None
    if vid:
        rt = DemoRuntime(world.cfg)
        rt.vm = vid
        pool.rts[vid] = rt
        pool.fg = vid


def test_a_refused_publish_is_explained_and_nothing_moves(browser, world):
    wake(world, world.core.index.vms()[0]["id"])                                                         # a machine is awake
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector("text=Waiting for your approval")
    assert pg.is_disabled("button:has-text('Publish Live')") and "is running" in pg.inner_text("main") and "Shut it down first" in pg.inner_text("main")
    assert "waits until the machine that is running is shut down" in pg.inner_text(".dv-update, main"), pg.inner_text("main")[:400]    # the reason sits next to the button, not only at the top of the page
    pg.click("button:has-text('Shut down this machine')")                                                  # one button for the machines that are awake: it asks first, and Cancel changes nothing
    pg.wait_for_selector("dialog[open]:has-text('may be lost')")
    pg.click("dialog[open] button:has-text('Cancel')")
    assert pg.is_enabled("button:has-text('Shut down this machine')")
    wake(world, None)
    pg.click("button:has-text('Refresh')")
    pg.wait_for_selector("button:has-text('Publish Live'):not([disabled])")
    git(world.repo.work, "checkout", "-q", "main")
    (world.repo.work / "vmos" / "late.txt").write_text("late\n")
    git(world.repo.work, "add", "-A")
    git(world.repo.work, "commit", "-q", "-m", "Pushed to main from elsewhere")
    git(world.repo.work, "push", "-q", "origin", "main")                                                 # main moved after the page was opened
    pg.click("button:has-text('Publish Live')")
    pg.check("dialog[open] #dv-approve")
    pg.click("dialog[open] button:has-text('Publish')")
    pg.wait_for_selector(".toast.error")
    assert "Publish" in pg.inner_text("dialog[open]")                                                    # the box stays open, nothing was sent
    assert not request_file(world).exists() and world.repo.rev("main") != world.repo.staging


# ---- rejecting --------------------------------------------------------------------------------------------------------------------------------------------------
def test_rejecting_asks_first_needs_the_tick_removes_the_preview_from_github_and_follows_the_rebuild(browser, world):
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector("text=Waiting for your approval")
    assert pg.is_enabled("button:has-text('Reject these changes')") and pg.is_enabled("button:has-text('Publish Live')")
    pg.click("button:has-text('Reject these changes')")
    pg.wait_for_selector("dialog[open]")
    d = pg.inner_text("dialog[open]")
    assert "Reject these changes?" in d and "Better Home page" in d and "deleted from GitHub" in d and "main branch" in d and "nothing restarts except the Hot Staging Zone" in d
    assert "I do not approve of these changes and want them thrown away" in d
    assert pg.is_disabled("dialog[open] button:has-text('Reject and delete the preview')")                         # not before the box is ticked
    pg.check("dialog[open] #dv-reject")
    assert pg.is_enabled("dialog[open] button:has-text('Reject and delete the preview')")
    pg.uncheck("dialog[open] #dv-reject")
    assert pg.is_disabled("dialog[open] button:has-text('Reject and delete the preview')")
    assert git(world.repo.origin, "for-each-ref", "refs/heads/staging") and not request_file(world).exists()      # nothing has happened yet
    pg.check("dialog[open] #dv-reject")
    helper = play_helper(world, message="The rejected changes are gone. The Hot Staging Zone is a copy of the live version again.")
    pg.click("dialog[open] button:has-text('Reject and delete the preview')")
    pg.wait_for_selector("text=Throwing away the rejected changes")
    assert not git(world.repo.origin, "for-each-ref", "refs/heads/staging") and world.repo.rev("main") == world.repo.main[4]      # main is untouched
    pg.wait_for_selector(".toast:has-text('The rejected changes are gone')", timeout=20000)
    helper.join(5)
    pg.wait_for_selector("text=Nothing is waiting")
    assert not pg.query_selector("button:has-text('Reject these changes')") and not pg.query_selector("button:has-text('Publish Live')")
    assert pg.errors == []


def zone_shows(site, sha):
    (Path(site.cfg.staging_app) / "VERSION.json").write_text(json.dumps({"commit": sha, "subject": "x", "at": 1, "branch": "staging" if sha == site.repo.staging else "main", "pending": sha == site.repo.staging}))


def test_a_preview_the_zone_does_not_show_yet_is_brought_in_with_a_button_instead_of_the_update_command(browser, world):
    zone_shows(world, world.repo.main[4])                                                                          # the zone still shows the live version: the preview has not been built into it
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector("text=Waiting for your approval")
    t = pg.inner_text("main")
    assert "These changes are not in the Hot Staging Zone yet" in t and "GitHub has newer changes than the Hot Staging Zone is showing" in t
    assert pg.locator("main .dv-update").count() == 2 and all(pg.locator("main .dv-update").nth(i).is_enabled() for i in range(2))
    pg.click("text=Or run the update command on the server")                                                      # the command is still there for when it is wanted
    assert "git pull && sudo ./deploy/install.sh --lan" in pg.inner_text("main")
    assert not request_file(world).exists()                                                                          # looking is not asking
    helper = play_helper(world, steps_seconds=0.8, message="The Hot Staging Zone is now showing the changes waiting for you (abc1234).", on_done=lambda: zone_shows(world, world.repo.staging))
    pg.locator("main .dv-update").first.click()
    pg.wait_for_selector("text=Updating the Hot Staging Zone")
    req = json.loads(request_file(world).read_text()) if request_file(world).exists() else None
    assert req is None or req["action"] == "update-staging"                                                          # the helper may already have taken it
    pg.wait_for_selector(".toast:has-text('now showing the changes waiting for you')", timeout=20000)
    helper.join(5)
    pg.wait_for_function("() => !document.querySelector('main').innerText.includes('These changes are not in the Hot Staging Zone yet')")
    assert "GitHub has newer changes" not in pg.inner_text("main") and pg.is_enabled("button:has-text('Publish Live')")
    assert git(world.repo.origin, "for-each-ref", "refs/heads/staging") and world.repo.rev("main") == world.repo.main[4]     # nothing was published or thrown away
    assert pg.errors == []


def test_the_update_button_asks_the_helper_for_exactly_one_thing_and_nothing_else_moves(browser, world):
    zone_shows(world, world.repo.main[4])
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector("text=Waiting for your approval")
    before = git(world.repo.origin, "for-each-ref", "refs/heads")
    pg.locator("main .dv-update").first.click()
    for _ in range(100):
        if request_file(world).exists():
            break
        time.sleep(0.05)
    req = json.loads(request_file(world).read_text())
    assert req["action"] == "update-staging" and set(req) == {"id", "action", "at"}
    assert git(world.repo.origin, "for-each-ref", "refs/heads") == before
    assert pg.is_disabled("main .dv-update >> nth=0")                                                                # not a second time while the first is running
    assert pg.errors == []


def test_without_the_update_helper_the_button_is_off_and_says_why(browser, world):
    import shutil
    shutil.rmtree(world.ops / "request")
    zone_shows(world, world.repo.main[4])
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector("text=Waiting for your approval")
    assert pg.is_disabled("main .dv-update >> nth=0")
    assert "run the update command on the server once" in pg.get_attribute("main .dv-update >> nth=0", "title")
    assert pg.errors == []


def test_closing_the_reject_window_changes_nothing(browser, world):
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector("text=Waiting for your approval")
    pg.click("button:has-text('Reject these changes')")
    pg.check("dialog[open] #dv-reject")
    pg.click("dialog[open] button:has-text('Cancel')")
    pg.wait_for_selector("dialog[open]", state="detached")
    assert git(world.repo.origin, "for-each-ref", "refs/heads/staging") and not request_file(world).exists()
    assert "Better Home page" in pg.inner_text("main") and pg.errors == []


def test_a_refused_reject_is_explained_and_the_preview_stays(browser, world):
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector("text=Waiting for your approval")
    world.repo.make_staging(man=manifest(title="A newer preview"))                                                 # a corrected preview arrives while the page is open
    pg.click("button:has-text('Reject these changes')")
    pg.check("dialog[open] #dv-reject")
    pg.click("dialog[open] button:has-text('Reject and delete the preview')")
    pg.wait_for_selector(".toast.error")
    assert "not the one you were looking at" in pg.inner_text(".toast.error") and "Reject and delete the preview" in pg.inner_text("dialog[open]")
    assert git(world.repo.origin, "for-each-ref", "refs/heads/staging") and not request_file(world).exists()


# ---- going back -------------------------------------------------------------------------------------------------------------------------------------------------
def test_the_list_shows_the_live_version_and_earlier_ones_with_when_what_and_a_picture(browser, world):
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector("text=Versions you can go back to")
    rows = pg.query_selector_all(".dv-ver")
    assert len(rows) == 4                                                                                 # live + three earlier (the first is where the list began: not offered)
    first = rows[0].inner_text()
    assert "Version 4: feature 4" in first and "Live now" in first and "Added thing 4a" in first
    assert "Version 3: feature 3" in rows[1].inner_text() and "Version 1: feature 1" in rows[3].inner_text() and "Version 0" not in pg.inner_text(".dv-ver:last-of-type")
    for r in rows[1:]:
        assert "2026" in r.inner_text() and "Go back to this" in r.inner_text()                          # a date and time on each
    pg.wait_for_function("() => [...document.querySelectorAll('.dv-ver img')].every(i => i.complete && i.naturalWidth > 0)")
    assert pg.query_selector_all(".dv-ver img").__len__() == 4
    big = pg.evaluate("document.querySelector('.dv-ver img').getBoundingClientRect().width")
    assert big <= 230                                                                                      # small windows, not the whole screenshot
    assert pg.errors == []


def test_going_back_shows_what_will_be_undone_needs_a_tick_and_makes_the_old_files_live_again(browser, world):
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector(".dv-ver")
    tip = world.repo.rev("main")
    row = pg.locator(".dv-ver", has_text="Version 2: feature 2")
    row.locator("button:has-text('Go back to this')").click()
    pg.wait_for_selector("dialog[open]")
    d = pg.inner_text("dialog[open]")
    assert "Version 2: feature 2" in d and "Going back will undo" in d and "Version 4: feature 4 (live now)" in d and "Version 3: feature 3" in d and "Version 2: feature 2" in d.split("Going back will undo")[0]
    assert "Nothing is deleted" in d and pg.is_disabled("dialog[open] button:has-text('Go back to this version')")
    assert world.repo.rev("main") == tip
    pg.check("dialog[open] #dv-undo")
    helper = play_helper(world)
    pg.click("dialog[open] button:has-text('Go back to this version')")
    pg.wait_for_selector("text=Updating the live site")
    new = world.repo.rev("main")
    assert new != tip and world.repo.tree(new) == world.repo.tree(world.repo.main[2]) and world.repo.file("main", "vmos/app.txt") == "v2"
    assert git(world.repo.origin, "rev-parse", f"{new}^") == tip                                         # on top of what was live: nothing erased
    q = json.loads(request_file(world).read_text()) if request_file(world).exists() else None
    helper.join(10)
    assert q is None or (q["kind"] == "rollback" and q["expect"] == new)
    pg.wait_for_selector(".toast:has-text('The live site was updated')", timeout=20000)
    assert pg.errors == []


def test_an_earlier_version_can_be_deleted_from_the_list_after_a_tick_but_the_live_one_cannot(browser, world):
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector(".dv-ver")
    assert pg.locator(".dv-ver.live button:has-text('Delete')").count() == 0                          # the live version has no Delete
    assert pg.locator(".dv-ver:not(.live) button:has-text('Delete')").count() == 3
    row = pg.locator(".dv-ver", has_text="Version 2: feature 2")
    row.locator("button:has-text('Delete')").click()
    pg.wait_for_selector("dialog[open]")
    d = pg.inner_text("dialog[open]")
    assert "Version 2: feature 2" in d and "no longer go back to it" in d and "live site, GitHub and your machines stay as they are" in d
    assert pg.is_disabled("dialog[open] button:has-text('Delete this version')") and not request_file(world).exists()
    pg.check("dialog[open] #dv-delver")
    pg.click("dialog[open] button:has-text('Delete this version')")
    pg.wait_for_selector("text=Deleting an old version")
    q = json.loads(request_file(world).read_text())
    ids = {e["title"]: e["id"] for e in json.loads((world.ops / "history.json").read_text())["entries"]}
    assert q["action"] == "forget-version" and q["version"] == ids["Version 2: feature 2"]
    assert pg.errors == []


def test_a_failed_update_is_reported_with_the_reason_and_a_way_to_see_the_details(browser, world):
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector("text=Waiting for your approval")
    pg.click("button:has-text('Publish Live')")
    pg.check("dialog[open] #dv-approve")
    helper = play_helper(world, 0.6, ok=False, message="The installer stopped with an error: apt said no")
    (world.ops / "log").mkdir(exist_ok=True)
    pg.click("dialog[open] button:has-text('Publish')")
    pg.wait_for_selector(".dv-progress .chip:has-text('Did not finish')", timeout=20000)
    helper.join(5)
    assert "apt said no" in pg.inner_text(".dv-progress") and pg.query_selector(".dv-progress button:has-text('Show the details')")
    assert pg.errors == []


# ---- the GitHub key ---------------------------------------------------------------------------------------------------------------------------------------------
def test_the_github_key_is_made_in_the_page_its_public_half_is_shown_and_the_private_half_never_is(browser, world):
    (world.ops / "conf.json").write_text(json.dumps({"checkout": str(world.repo.work), "owner": "root", "origin": "https://github.com/pete-cole/vmos.git"}))          # a real GitHub address
    subprocess.run(["git", "init", "--bare", "-q", str(Path(world.cfg.dev_dir) / "mirror.git")], check=True)                                                              # (so opening the page does not go to the Internet)
    pg = open_console(browser, world)
    enter(pg)
    pg.wait_for_selector("text=GitHub connection")
    pg.click("button:has-text('Make the GitHub key')")
    pg.wait_for_selector("text=Allow write access")
    t = pg.inner_text("main")
    pub = world.app.state.dev.key_info()["public"]
    assert pub in t and "github.com/pete-cole/vmos/settings/keys/new" in t and "SHA256:" in t
    private = world.app.state.dev._key()["private"]
    assert "PRIVATE KEY" not in pg.content() and private.splitlines()[1] not in pg.content()
    pg.click("button:has-text('Remove the key')")
    pg.wait_for_selector("button:has-text('Make the GitHub key')")
    assert world.app.state.dev.key_info() is None and pg.errors == []


# ---- the Hot Staging Zone itself ----------------------------------------------------------------------------------------------------------------------------------
def test_the_zone_is_marked_preview_on_every_page_and_cannot_publish(browser, tmp_path):
    with Site(tmp_path / "zone", staging=True) as zone:
        pg = open_console(browser, zone, route="home")
        pg.wait_for_selector("#vmos-preview-mark", state="attached")
        assert pg.title().startswith("PREVIEW")
        assert pg.evaluate("getComputedStyle(document.getElementById('vmos-preview-mark')).pointerEvents") == "none"
        assert pg.evaluate("document.getElementById('vmos-preview-badge').textContent") == "Hot Staging Zone · Preview"
        pg.click("#dev-btn")
        enter(pg)
        pg.wait_for_selector("text=You are looking at the Hot Staging Zone")
        assert not pg.query_selector("button:has-text('Publish Live')") or pg.is_disabled("button:has-text('Publish Live')")
        assert not pg.query_selector("text=GitHub connection")
        assert pg.errors == []


def test_nothing_overflows_on_a_phone(browser, world):
    pg = open_console(browser, world, width=390, height=844)
    enter(pg)
    pg.wait_for_selector("text=Versions you can go back to")
    pg.wait_for_timeout(300)
    assert pg.evaluate("document.documentElement.scrollWidth") <= 392
    assert pg.errors == []
