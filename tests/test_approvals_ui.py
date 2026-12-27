"""Phone approval in a real browser, against the real program: the "Unlock with my phone" button on the sign-in page, "Approve on my phone" in the admin window dialog, and "Approve on my
phone instead" in the admin password question (the People page's Turn off, here). Behind the buttons are the real approvals service and a real hub relay on loopback; the phone is a pretend
one that does what the Android app does (test_approvals_flow.PhoneSim). NOT exercised: a real phone, a real fingerprint, a real hub on the internet."""
import base64
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from demosite import ADM, VOL, Site                                   # noqa: E402
from test_approvals_flow import PhoneSim, wait_for                    # noqa: E402
from test_hub_relay import PHONE_PUB, Rig, VMOS_PUB                   # noqa: E402
from vmos import sealed as S                                          # noqa: E402

H = {"X-VMOS": "1", "Content-Type": "application/json"}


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


@pytest.fixture
def world(tmp_path):
    rig = Rig(tmp_path / "rig")
    rig.lanes(("a", PHONE_PUB, VMOS_PUB))
    site = Site(tmp_path / "site")
    site.start()
    core = site.core
    ap = core.approvals
    sim = PhoneSim(rig, None, "")
    vp, VP = S.new_pair()
    did = "p_ui00001"
    core.vault.add_phone_slot(did, sim.s_vol, sim.s_adm, core.vault.admin_key(ADM))
    ap.conf["phones"][did] = {"name": "Pete's Pixel", "vp": S.b64(vp), "VP": S.b64(VP), "PP": S.b64(sim.PP), "wg_phone": base64.b64encode(PHONE_PUB).decode(), "host": "127.0.0.1",
                              "port": rig.vmos_port(), "at": 0}
    ap._save()
    sim.VP = VP
    ap.ensure_running()
    assert wait_for(lambda: ap.peer.get(did, {}).get("ok_at"), 8), "VMOS did not reach the pretend hub"
    w = type("W", (), {})()
    w.site, w.rig, w.sim, w.did, w.core, w.ap = site, rig, sim, did, core, ap
    yield w
    ap.stop()
    site.stop()
    rig.close()


def new_page(browser, w, width=1100, height=900, signed_in=False, ua=None):
    ctx = browser.new_context(viewport={"width": width, "height": height}, ignore_https_errors=True, **({"user_agent": ua} if ua else {}))
    ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'done'); } catch (e) {}")
    if signed_in:
        r = ctx.request.post(w.site.url + "/api/unlock", data=json.dumps({"volume_password": VOL}), headers=H)
        assert r.status == 200, r.text()
    pg = ctx.new_page()
    pg.errors = []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    return ctx, pg


def sealed_page(browser, w, **kw):
    w.core.lock()
    ctx, pg = new_page(browser, w, **kw)
    pg.goto(w.site.url + "/")
    return ctx, pg


def the_request(w):
    reqs = wait_for(w.sim.requests, 12)
    assert reqs, "the phone was never asked"
    return reqs[0]


def answer(w, req, **kw):
    w.sim.answer(req, pick=kw.pop("pick", req[2]["code"]), **kw)


def shown_code(pg):
    code = pg.locator(".pcode")
    code.wait_for(timeout=8000)
    assert wait_for(lambda: code.inner_text().strip().isdigit(), 6)
    return code.inner_text().strip()


def open_windows(pg):
    pg.locator("#win-btn").wait_for(timeout=15000)
    pg.wait_for_timeout(600)                                                                     # the key button has asked the server whether a phone can approve
    pg.locator("#win-btn").click()
    dlg = pg.get_by_role("dialog", name="Admin and lock windows")
    dlg.wait_for(timeout=6000)
    return dlg


def test_the_sign_in_page_offers_the_phone_and_the_phone_unlocks_it(browser, world):
    w = world
    ctx, pg = sealed_page(browser, w)
    btn = pg.get_by_role("button", name="Unlock with my phone")
    btn.wait_for(timeout=10000)
    assert pg.get_by_label("Volume password").is_visible()                                      # the password is still right there
    btn.click()
    shown = shown_code(pg)
    assert len(shown) == 2
    req = the_request(w)
    assert req[2]["code"] == shown and req[2]["p"] == "unlock"                                  # the number on the page is the one the phone is asked to match
    assert shown in req[2]["choices"] and len(set(req[2]["choices"])) == 3
    assert not w.core.vault.unlocked
    answer(w, req)
    pg.locator(".lockcard").wait_for(state="detached", timeout=25000)             # (the "Approved. Opening VMOS" line is only there for a moment)
    assert w.core.vault.unlocked and not pg.errors
    assert any(e.get("event") == "vault.unlock" and e.get("via") == "phone" for e in w.core.audit.read(300))
    ctx.close()


def test_inside_the_app_the_unlock_page_asks_the_phone_without_a_tap(browser, world):
    w = world
    w.core.lock()
    ctx, pg = new_page(browser, w, ua="Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 VMOSApp/1")   # the Yado One app's web view
    pg.goto(w.site.url + "/")
    shown = shown_code(pg)                                                                       # the waiting panel is up on its own: no "Unlock with my phone" tap
    assert len(shown) == 2
    req = the_request(w)
    assert req[2]["code"] == shown and req[2]["p"] == "unlock"
    assert pg.get_by_label("Volume password").is_visible()                                       # the password is still there to fall back on
    assert not w.core.vault.unlocked
    answer(w, req)
    pg.locator(".lockcard").wait_for(state="detached", timeout=25000)
    assert w.core.vault.unlocked and not pg.errors
    ctx.close()


def test_a_wrong_number_leaves_the_page_waiting_for_the_password(browser, world):
    w = world
    ctx, pg = sealed_page(browser, w)
    pg.get_by_role("button", name="Unlock with my phone").click()
    shown_code(pg)
    req = the_request(w)
    other = next(c for c in req[2]["choices"] if c != req[2]["code"])
    answer(w, req, pick=other)
    note = pg.locator(".phoneunlock > p.hint")
    assert wait_for(lambda: "still type the volume password" in note.inner_text(), 10)
    assert "number picked on the phone" in note.inner_text() and not w.core.vault.unlocked
    pg.get_by_label("Volume password").fill(VOL)
    pg.get_by_role("button", name="Unlock", exact=True).click()
    pg.locator(".lockcard").wait_for(state="detached", timeout=25000)
    assert w.core.vault.unlocked and not pg.errors
    ctx.close()


def test_saying_no_on_the_phone_is_explained_on_the_page(browser, world):
    w = world
    ctx, pg = sealed_page(browser, w)
    pg.get_by_role("button", name="Unlock with my phone").click()
    shown_code(pg)
    answer(w, the_request(w), approve=False)
    note = pg.locator(".phoneunlock > p.hint")
    assert wait_for(lambda: "said no on the phone" in note.inner_text(), 10)
    assert not w.core.vault.unlocked
    ctx.close()


def test_cancelling_stops_the_request_and_a_late_answer_does_nothing(browser, world):
    w = world
    ctx, pg = sealed_page(browser, w)
    pg.get_by_role("button", name="Unlock with my phone").click()
    shown_code(pg)
    req = the_request(w)
    pg.get_by_role("button", name="Cancel").click()
    pg.get_by_role("button", name="Unlock with my phone").wait_for(timeout=6000)
    answer(w, req)                                                                               # the phone answers anyway
    pg.wait_for_timeout(1500)
    assert not w.core.vault.unlocked and not pg.errors
    ctx.close()


def test_without_a_phone_the_sign_in_page_is_the_old_one(browser, world):
    w = world
    w.ap.remove(w.did)
    w.core.lock()
    ctx, pg = new_page(browser, w)
    pg.goto(w.site.url + "/")
    pg.get_by_label("Volume password").wait_for(timeout=10000)
    assert pg.get_by_role("button", name="Unlock with my phone").count() == 0
    assert pg.locator(".orline").count() == 0
    ctx.close()


def test_the_admin_window_dialog_opens_a_window_by_fingerprint(browser, world):
    w = world
    ctx, pg = new_page(browser, w, signed_in=True)
    pg.goto(w.site.url + "/")
    dlg = open_windows(pg)
    card = dlg.locator("section.winCard[aria-label='Admin changes']")
    card.locator("select").select_option("30")
    card.get_by_role("button", name="Approve on my phone").click()
    pg.get_by_role("dialog", name="Approve on your phone").wait_for(timeout=6000)
    shown = shown_code(pg)
    req = the_request(w)
    assert req[2]["p"] == "admin" and req[2]["min"] == 30 and req[2]["code"] == shown
    answer(w, req)
    pg.get_by_text("Admin window open for 30 minutes").wait_for(timeout=10000)
    assert wait_for(lambda: "Admin open" in pg.locator("#win-btn").inner_text(), 6)
    assert not pg.errors
    ctx.close()


def test_the_lock_window_card_asks_the_phone_for_a_lock_window(browser, world):
    w = world
    ctx, pg = new_page(browser, w, signed_in=True)
    pg.goto(w.site.url + "/")
    dlg = open_windows(pg)
    card = dlg.locator("section.winCard[aria-label='Keep this console unlocked']")
    card.locator("select").select_option("60")
    card.get_by_role("button", name="Approve on my phone").click()
    shown = shown_code(pg)
    req = the_request(w)
    assert req[2]["p"] == "lock" and req[2]["min"] == 60 and req[2]["code"] == shown
    answer(w, req)
    pg.get_by_text("This console stays unlocked for 1 hour").wait_for(timeout=10000)
    assert not pg.errors
    ctx.close()


def test_the_password_question_can_ask_the_phone_instead_and_the_change_goes_ahead(browser, world):
    w = world
    ctx, pg = new_page(browser, w, signed_in=True)
    pg.goto(w.site.url + "/#/people")
    row = pg.locator(".card", has_text="alice").filter(has=pg.get_by_role("button", name="Turn off")).last
    row.wait_for(timeout=15000)
    pg.locator("#win-btn").wait_for(timeout=10000)
    pg.wait_for_timeout(600)
    row.get_by_role("button", name="Turn off").click()
    dlg = pg.get_by_role("dialog", name="Admin password")
    dlg.wait_for(timeout=6000)
    dlg.locator("select").select_option("15")
    dlg.get_by_role("button", name="Approve on my phone instead").click()
    pg.get_by_role("dialog", name="Approve on your phone").wait_for(timeout=6000)
    shown = shown_code(pg)
    req = the_request(w)
    assert req[2]["p"] == "admin" and req[2]["min"] == 15 and req[2]["code"] == shown
    answer(w, req)
    pg.get_by_text("alice is signed out").wait_for(timeout=15000)                                # the change ran on the window the phone opened
    users = json.loads(pg.request.get(w.site.url + "/api/users").text())["users"]
    assert next(u for u in users if u["name"] == "alice")["disabled"]
    assert not pg.errors
    ctx.close()


def test_the_phone_buttons_are_not_offered_when_no_phone_is_set_up(browser, world):
    w = world
    w.ap.remove(w.did)
    ctx, pg = new_page(browser, w, signed_in=True)
    pg.goto(w.site.url + "/")
    dlg = open_windows(pg)
    assert dlg.get_by_role("button", name="Open admin window").count() == 1
    assert dlg.get_by_role("button", name="Approve on my phone").count() == 0
    ctx.close()


def test_the_waiting_screen_fits_a_phone_sized_browser(browser, world):
    w = world
    ctx, pg = sealed_page(browser, w, width=390, height=800)
    pg.get_by_role("button", name="Unlock with my phone").click()
    shown_code(pg)
    box = pg.locator(".phonewait").bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= 391
    assert pg.locator("body").evaluate("() => document.documentElement.scrollWidth <= window.innerWidth")
    ctx.close()


def test_the_phones_secrets_never_reach_the_page(browser, world):
    w = world
    w.core.lock()
    ctx, pg = new_page(browser, w)
    seen = []

    def spy(route):
        resp = route.fetch()
        seen.append(resp.text())
        route.fulfill(response=resp)
    ctx.route("**/api/approve/**", spy)
    pg.goto(w.site.url + "/")
    pg.get_by_role("button", name="Unlock with my phone").click()
    shown_code(pg)
    answer(w, the_request(w))
    pg.locator(".lockcard").wait_for(state="detached", timeout=25000)
    assert w.core.vault.unlocked and seen
    blob = " ".join(seen)
    for secret in (w.sim.s_vol, w.sim.s_adm):
        assert S.b64(secret) not in blob and secret.hex() not in blob and base64.urlsafe_b64encode(secret).decode() not in blob
    ctx.close()


def test_the_developers_page_opens_by_fingerprint_for_an_app_that_knows_how(browser, world):
    w = world
    w.ap.set_caps(w.did, ["dev"])                                                              # what app 1.3 says in its state call
    ctx, pg = new_page(browser, w, signed_in=True)
    pg.goto(w.site.url + "/#/developers")
    pg.get_by_text("Administrator only").wait_for(timeout=15000)
    assert pg.get_by_role("button", name="Open the Developers page").is_visible()                # the password is still right there
    pg.get_by_role("button", name="Approve on my phone").click()
    shown = shown_code(pg)
    req = the_request(w)
    assert req[2]["p"] == "dev" and req[2]["code"] == shown and req[2]["min"] == 0
    answer(w, req)
    pg.get_by_role("heading", name="Developers").wait_for(timeout=10000)
    pg.get_by_text("Administrator only").wait_for(state="detached", timeout=15000)
    assert any(e.get("event") == "admin.ok" and e.get("via") == "phone" and e.get("action") == "dev.enter" for e in w.core.audit.read(300))
    assert not pg.errors
    ctx.close()


def test_the_developers_page_does_not_offer_the_phone_to_an_app_that_has_not_said_it_knows_how(browser, world):
    w = world
    ctx, pg = new_page(browser, w, signed_in=True)
    pg.goto(w.site.url + "/#/developers")
    pg.get_by_text("Administrator only").wait_for(timeout=15000)
    pg.wait_for_timeout(1200)                                                                    # the page has asked the server whether a phone can approve
    assert pg.get_by_role("button", name="Approve on my phone").count() == 0
    assert pg.get_by_role("button", name="Open the Developers page").is_visible()
    assert not pg.errors
    ctx.close()
