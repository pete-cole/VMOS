"""The APP page in a real browser, with made-up answers from the server: the switch at the very top, Tailscale sign-in, the one-time QR code, the phones and the rule."""
import functools
import http.server
import json
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "vmos" / "static"
JS = Path(__file__).resolve().parent / "js"
SHOTS = Path(__import__("os").environ.get("VMOS_SHOTS", ""))


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?")[0] == "/test/app.html":
            body = (JS / "app_page.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/static/"):                    # the real server serves the folder under /static (the fonts are asked for there)
            self.path = self.path[7:]
        super().do_GET()


@pytest.fixture(scope="module")
def site():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(STATIC)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture(params=[(1200, 1100), (390, 844)], ids=["desktop", "phone"])
def page(site, request):
    pw = pytest.importorskip("playwright.sync_api")
    with pw.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:                                  # pragma: no cover
            pytest.skip(f"no browser: {e}")
        w, h = request.param
        pg = b.new_context(viewport={"width": w, "height": h}, device_scale_factor=1).new_page()
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.on("console", lambda m: errors.append(m.text) if m.type == "error" and "favicon" not in m.location.get("url", "") else None)
        pg.goto(site + "/test/app.html")
        pg.wait_for_function("window.ready === true")
        pg.wait_for_selector(".appswitch")
        pg.size = w
        yield pg
        assert errors == []
        b.close()


def shot(pg, name):
    if SHOTS.name:
        SHOTS.mkdir(parents=True, exist_ok=True)
        pg.screenshot(path=str(SHOTS / f"{name}-{pg.size}.png"), full_page=True)


def calls(pg, url=None):
    c = pg.evaluate("window.calls")
    return [x for x in c if url is None or x["url"] == url]


def approve(pg, pw="test-admin-pw"):
    pg.wait_for_selector("dialog[open] input[type=password]")
    pg.fill("dialog[open] input[type=password]", pw)
    pg.click("dialog[open] button:has-text('Approve')")
    pg.wait_for_selector("dialog[open]", state="detached")


def test_switch_is_first_off_by_default_and_gates_the_qr_code(page):
    first = page.evaluate("document.querySelector('.apppage').children[1].firstChild.className")
    assert "appswitch" in first                                                               # right under the title: the very top of the page
    assert page.inner_text(".appswitch .chip") == "Off"
    assert page.get_attribute(".appswitch .sw", "aria-checked") == "false"
    btn = page.locator("button:has-text('Make a QR code')")
    assert btn.is_disabled() and "Switch phone access on first" in page.inner_text("#root")
    shot(page, "1-off")
    page.click(".appswitch .sw")
    approve(page)
    page.wait_for_function("document.querySelector('.appswitch .chip').textContent === 'On'")
    assert calls(page, "/api/app/enable")[-1]["body"] == {"on": True, "admin_password": "test-admin-pw"}
    assert page.get_attribute(".appswitch .sw", "aria-checked") == "true"
    assert btn.is_enabled()
    page.click(".appswitch .sw")
    approve(page)
    page.wait_for_function("document.querySelector('.appswitch .chip').textContent === 'Off'")
    assert btn.is_disabled()


def test_cancelled_or_refused_admin_password_changes_nothing(page):
    page.click(".appswitch .sw")
    page.wait_for_selector("dialog[open]")
    page.click("dialog[open] button:has-text('Cancel')")
    page.wait_for_selector("dialog[open]", state="detached")
    assert calls(page, "/api/app/enable") == [] and page.inner_text(".appswitch .chip") == "Off"
    page.click(".appswitch .sw")
    approve(page, "wrong")
    page.wait_for_selector(".toast.error")
    assert "not the admin password" in page.inner_text(".toast.error")
    assert page.inner_text(".appswitch .chip") == "Off" and page.get_attribute(".appswitch .sw", "aria-checked") == "false"


def test_tailscale_sign_in_goes_to_tailscales_own_page(page):
    assert "Not signed in" in page.inner_text("#root")
    page.click("button:has-text('Sign in to Tailscale')")
    approve(page)
    page.wait_for_selector("a:has-text('Open Tailscale sign-in')", timeout=8000)
    a = page.locator("a:has-text('Open Tailscale sign-in')")
    assert a.get_attribute("href") == "https://login.tailscale.com/a/0123456789ab" and a.get_attribute("target") == "_blank" and "noopener" in a.get_attribute("rel")
    assert "Google, Apple, Microsoft and GitHub" in page.inner_text("#root") and "never sees your password" in page.inner_text("#root")
    shot(page, "2-signin")
    page.evaluate("window.S.tailscale = { ...window.S.tailscale, state: 'running', auth_url: '', account: 'pete@example.com', tailnet: 'pete.example', peer_count: 2, me: { name: 'vmos', dns: 'vmos.tail1234.ts.net', ip4: '100.64.0.1', ips: [], user: '7' } }")
    page.wait_for_selector("text=pete@example.com", timeout=8000)
    assert page.locator("a:has-text('Open Tailscale sign-in')").count() == 0 and "Connected" in page.inner_text("#root")


def test_auth_key_is_sent_once_and_the_field_is_emptied(page):
    page.click("summary:has-text('auth key')")
    page.fill("input[aria-label='Tailscale auth key']", "tskey-auth-kABC123")
    page.click("button:has-text('Sign in'):not(:has-text('Tailscale'))")
    approve(page)
    page.wait_for_function("window.calls.some(c => c.url === '/api/app/tailscale/key')")
    assert calls(page, "/api/app/tailscale/key")[0]["body"]["key"] == "tskey-auth-kABC123"
    assert page.input_value("input[aria-label='Tailscale auth key']") in ("", None) or page.locator("input[aria-label='Tailscale auth key']").count() == 0


def test_tailscale_missing_and_refused_show_the_one_command_to_run(page):
    page.evaluate("window.S.tailscale = { ...window.S.tailscale, state: 'missing', message: 'Tailscale is not installed on this server.' }")
    page.wait_for_selector("text=curl -fsSL https://tailscale.com/install.sh | sh", timeout=8000)
    assert "The Yado One installer adds it" in page.inner_text("#root") and "sudo ./deploy/install.sh --lan" in page.inner_text("#root")     # the installer is the first answer, the two commands are the fallback
    page.evaluate("window.S.tailscale = { ...window.S.tailscale, state: 'no-access' }")
    page.wait_for_selector("text=Tailscale is installed. Yado One runs without special rights", timeout=8000)
    assert "sudo tailscale set --operator=vmos" in page.inner_text("#root")


def test_qr_code_for_one_phone_then_the_phone_appears_and_can_be_removed(page):
    page.click(".appswitch .sw")
    approve(page)
    page.wait_for_function("document.querySelector('.appswitch .chip').textContent === 'On'")
    page.fill("input[aria-label='A name for this phone']", "Pete's Pixel")
    page.click("button:has-text('Make a QR code')")
    approve(page)
    page.wait_for_selector(".qrimg img")
    assert calls(page, "/api/app/invite")[0]["body"] == {"label": "Pete's Pixel", "host": "100.64.0.1", "admin_password": "test-admin-pw"}
    assert page.get_attribute(".qrimg img", "alt") == "QR code that installs the Yado One app for Pete's Pixel"
    t = page.inner_text(".qrbox")
    assert "For Pete's Pixel" in t and "Shown once" in t and "check it is connected" in t and "Install anyway" in t and "downloads the Yado One app" in t
    assert page.locator(".qrleft").inner_text().startswith("14:") or page.locator(".qrleft").inner_text().startswith("15:")
    assert "Unused QR codes" in page.inner_text("#root")
    shot(page, "3-qr")
    # the phone used it: the code disappears, the phone is listed with its rule
    page.evaluate("""() => { const S = window.S; S.invites = []; S.devices = [{ id: 'p_0a1b2c3d', name: 'Pixel 8', created: 1, last_seen: Date.now() / 1000, ip: '100.101.102.103', node: 'pixel-8', state: 'ready', note: '', online: true, account: 'pete@example.com', install: 'aaaa', auth: true, hw: true,
      rule: 'Allow 100.101.102.103 to reach Yado One on port 8443, in and out, on tailscale0' }]; S.firewall.plan.devices = [{ id: 'p_0a1b2c3d', ip: '100.101.102.103' }]; }""")
    page.wait_for_selector(".appphone", timeout=8000)
    assert page.locator(".qrbox").count() == 0
    t = page.inner_text(".appphone")
    assert "Pixel 8" in t and "Paired" in t and "100.101.102.103" in t and "Allow 100.101.102.103 to reach Yado One on port 8443" in t
    assert "100.101.102.103" in page.inner_text("#root") and "In force" in page.inner_text("#root")
    shot(page, "4-paired")
    page.click(".appphone button:has-text('Remove')")
    page.wait_for_selector("dialog[open]")
    assert "app stops working at once" in page.inner_text("dialog[open]")
    page.click("dialog[open] button:has-text('Remove the phone')")
    approve(page)
    page.wait_for_selector(".appphone", state="detached", timeout=8000)
    assert calls(page, "/api/app/device/p_0a1b2c3d/remove")[0]["body"]["admin_password"] == "test-admin-pw"


def test_fingerprint_lock_is_on_by_default_and_the_administrator_can_change_it(page):
    page.evaluate("window.S.enabled = true")
    page.wait_for_selector(".appfp")
    t = page.inner_text(".appfp")
    assert "Fingerprint lock" in t and "On" in t and "no screen lock cannot be paired" in t
    assert page.get_attribute(".appfp .sw", "aria-checked") == "true"
    page.click(".appfp .sw")
    page.wait_for_selector("dialog[open]")
    assert "fingerprint" in page.inner_text("dialog[open]").lower()
    page.click("dialog[open] button:has-text('Cancel')")
    page.wait_for_selector("dialog[open]", state="detached")
    assert calls(page, "/api/app/security") == [] and page.get_attribute(".appfp .sw", "aria-checked") == "true"
    page.click(".appfp .sw")
    approve(page, "wrong")
    page.wait_for_selector(".toast.error")
    assert page.get_attribute(".appfp .sw", "aria-checked") == "true"
    page.click(".appfp .sw")
    approve(page)
    page.wait_for_function("document.querySelector('.appfp .chip').textContent === 'Off'")
    assert calls(page, "/api/app/security")[-1]["body"] == {"require_auth": False, "admin_password": "test-admin-pw"}
    assert "opens without asking" in page.inner_text(".appfp") and page.get_attribute(".appfp .sw", "aria-checked") == "false"
    shot(page, "5-fingerprint-off")


def test_screenshots_are_allowed_by_default_and_the_switch_blocks_them(page):
    page.evaluate("window.S.enabled = true")
    page.wait_for_selector(".appfp >> nth=1")
    box = page.locator(".appfp").nth(1)
    assert "Block screenshots" in box.inner_text() and box.locator(".chip").inner_text() == "Off" and "You can take screenshots" in box.inner_text()
    assert box.locator(".sw").get_attribute("aria-checked") == "false"
    box.locator(".sw").click()
    approve(page)
    page.wait_for_function("document.querySelectorAll('.appfp')[1].querySelector('.chip').textContent === 'On'")
    assert calls(page, "/api/app/screenshots")[-1]["body"] == {"block": True, "admin_password": "test-admin-pw"}
    assert "refuses screenshots" in page.locator(".appfp").nth(1).inner_text()
    page.locator(".appfp").nth(1).locator(".sw").click()
    approve(page)
    page.wait_for_function("document.querySelectorAll('.appfp')[1].querySelector('.chip').textContent === 'Off'")
    assert calls(page, "/api/app/screenshots")[-1]["body"]["block"] is False
    assert page.locator(".appfp").nth(0).locator(".chip").inner_text() == "On"                       # the fingerprint lock is untouched
    shot(page, "9-screenshots")


def test_each_phone_says_whether_its_key_is_locked(page):
    page.evaluate("""() => { const S = window.S; S.enabled = true; S.devices = [
      { id: 'p_aaaa1111', name: 'Locked phone', created: 1, last_seen: Date.now() / 1000, ip: '100.101.102.103', node: 'a', state: 'ready', note: '', online: true, account: '', install: 'a', rule: '', auth: true, hw: true },
      { id: 'p_bbbb2222', name: 'Open phone', created: 1, last_seen: Date.now() / 1000, ip: '100.101.102.104', node: 'b', state: 'ready', note: '', online: true, account: '', install: 'b', rule: '', auth: false, hw: false }]; }""")
    page.wait_for_selector(".appphone")
    rows = page.locator(".appphone")
    assert rows.count() == 2
    a, b = rows.nth(0).inner_text(), rows.nth(1).inner_text()
    assert "Fingerprint lock" in a and "No fingerprint lock" not in a and "paired without the lock" not in a
    assert "No fingerprint lock" in b and "Remove it and pair it again to lock it" in b
    page.click(".appfp .sw")
    approve(page)
    page.wait_for_function("document.querySelector('.appfp .chip').textContent === 'Off'")
    assert "paired without the lock" not in page.inner_text(".appphone >> nth=1")                     # the lock is not asked for any more: nothing to fix
    shot(page, "6-phone-locks")


def test_the_qr_code_defaults_to_the_tailscale_address_and_says_who_can_open_it(page):
    page.evaluate("window.S.enabled = true")
    page.wait_for_selector("select[aria-label='Address the phone uses to download the app']")
    opts = page.eval_on_selector_all("select[aria-label='Address the phone uses to download the app'] option", "os => os.map(o => [o.value, o.textContent])")
    assert opts[0][0] == "100.64.0.1" and "Tailscale" in opts[0][1] and opts[1][0] == "192.168.1.20" and "home network only" in opts[1][1]      # Tailscale first, and chosen
    assert page.input_value("select[aria-label='Address the phone uses to download the app']") == "100.64.0.1"
    assert "Keep the Tailscale address" in page.inner_text("#root")
    page.click("button:has-text('Make a QR code')")
    approve(page)
    page.wait_for_selector(".qrimg img")
    assert calls(page, "/api/app/invite")[0]["body"]["host"] == "100.64.0.1"
    # no Android phone on Tailscale yet: the page says what to do instead of leaving a code that cannot open
    assert "No Android phone is on your Tailscale network yet" in page.inner_text(".qrbox")
    shot(page, "7-qr-no-phone")
    page.evaluate("""() => { const S = window.S; S.enrolling = [{ ip: '100.101.102.103', name: 'pixel-8', online: true }]; S.firewall.plan.enrolling = ['100.101.102.103']; }""")
    page.wait_for_selector(".appopen", timeout=8000)
    assert "Can open this code now: pixel-8" in page.inner_text(".qrbox") and "No Android phone" not in page.inner_text(".qrbox")
    assert "may also reach the same port" in page.inner_text("#root") and "100.101.102.103" in page.inner_text("#root")
    page.click(".qrbox summary:has-text('Link instead of the picture')")
    links = page.eval_on_selector_all(".qrbox .appcode code", "es => es.map(e => e.textContent)")
    assert links[0].endswith("/VMOS.apk") and links[0].startswith("https://100.64.0.1:8443/app/i/") and not links[1].endswith("/VMOS.apk")          # the picture and the first link are the file itself
    shot(page, "8-qr-phone-seen")


def test_a_public_address_can_be_saved_and_then_leads_the_qr_code_with_no_port(page):
    page.evaluate("window.S.enabled = true")
    assert "Not set" in page.inner_text("#root") and "public address" not in page.inner_text("select[aria-label='Address the phone uses to download the app']")
    page.fill("input[aria-label='Public address of this server']", "Yado.One")
    page.click("button:has-text('Save')")
    approve(page)
    page.wait_for_function("document.querySelector('#root').innerText.includes('On: yado.one')")
    assert calls(page, "/api/app/public")[-1]["body"] == {"host": "Yado.One", "admin_password": "test-admin-pw"}
    sel = "select[aria-label='Address the phone uses to download the app']"
    page.wait_for_function("(s) => document.querySelector(s).options[0].value === 'yado.one'", arg=sel)
    assert "public address" in page.eval_on_selector(sel + " option", "o => o.textContent") and page.input_value(sel) == "yado.one"     # first, and chosen
    shot(page, "9-public-address")
    page.click("button:has-text('Make a QR code')")
    approve(page)
    page.wait_for_selector(".qrimg img")
    assert calls(page, "/api/app/invite")[-1]["body"]["host"] == "yado.one"
    q = page.inner_text(".qrbox")
    assert "only needs the internet" in q and "warns about the certificate" not in q and "Tailscale" not in q.split("Link instead")[0]
    page.click(".qrbox summary:has-text('Link instead of the picture')")
    links = page.eval_on_selector_all(".qrbox .appcode code", "es => es.map(e => e.textContent)")
    assert links[0].startswith("https://yado.one/app/i/") and ":8443" not in links[0]
    page.click("button:has-text('Remove it')")
    approve(page)
    page.wait_for_function("document.querySelector('#root').innerText.includes('Not set')")
    assert calls(page, "/api/app/public")[-1]["body"]["host"] == ""


def test_a_home_network_address_can_still_be_chosen_and_then_says_nothing_about_tailscale(page):
    page.evaluate("window.S.enabled = true")
    page.wait_for_selector("select[aria-label='Address the phone uses to download the app']")
    page.select_option("select[aria-label='Address the phone uses to download the app']", "192.168.1.20")
    page.click("button:has-text('Make a QR code')")
    approve(page)
    page.wait_for_selector(".qrimg img")
    assert calls(page, "/api/app/invite")[0]["body"]["host"] == "192.168.1.20"
    assert "No Android phone" not in page.inner_text(".qrbox") and "Can open this code now" not in page.inner_text(".qrbox")


def test_without_a_tailscale_address_the_page_says_the_code_works_only_at_home(page):
    page.evaluate("window.S.enabled = true; window.S.addresses = window.S.addresses.filter(a => a.kind === 'lan')")
    page.wait_for_selector("text=has no Tailscale address yet", timeout=8000)
    assert "could only use it on your home Wi-Fi" in page.inner_text("#root")


def test_a_phone_whose_address_is_not_known_asks_the_administrator(page):
    page.evaluate("""() => { const S = window.S; S.enabled = true; S.devices = [{ id: 'p_11112222', name: 'Phone', created: 1, last_seen: 1, ip: '', node: '', state: 'waiting', note: 'That Tailscale device belongs to a different Tailscale account than this server.', online: false, account: '', install: 'bbbb', rule: '',
      choices: [{ ip: '100.90.0.1', name: 'tablet', os: 'ios', online: true }, { ip: '100.90.0.2', name: 'phone', os: 'ios', online: true }] }]; }""")
    page.wait_for_selector(".appphone")
    t = page.inner_text(".appphone")
    assert "Looking for it on Tailscale" in t and "different Tailscale account" in t
    page.select_option(".appphone select", "100.90.0.2")
    page.click(".appphone button:has-text('This is the phone')")
    approve(page)
    page.wait_for_function("window.calls.some(c => c.url.endsWith('/bind'))")
    assert calls(page, "/api/app/device/p_11112222/bind")[0]["body"]["ip"] == "100.90.0.2"
    page.wait_for_selector(".appphone .chip:has-text('Paired')", timeout=8000)


def test_a_firewall_that_would_not_take_the_rule_is_said_plainly(page):
    page.evaluate("window.S.firewall.applied = { ok: false, error: 'The firewall service did not answer in time.', at: 1, applying: false }")
    page.wait_for_selector("text=The firewall did not take the phone rule", timeout=8000)
    assert "Not applied" in page.inner_text("#root") and "vmos-fw" in page.inner_text("#root")


def test_https_missing_is_explained_and_blocks_the_code(page):
    page.evaluate("window.S.enabled = true; window.S.https = { ok: false, fingerprint: '', note: 'Set VMOS_TLS_CERT and VMOS_TLS_KEY.' }")
    page.wait_for_selector("text=Yado One has to use HTTPS", timeout=8000)
    assert page.locator("button:has-text('Make a QR code')").is_disabled()


def test_a_server_that_listens_only_on_one_address_is_called_out(page):
    page.evaluate("window.S.listen = { host: '172.28.101.198', ok: false, note: 'Yado One only listens on 172.28.101.198, so a phone cannot reach it over Tailscale. Set VMOS_HOST=0.0.0.0.' }")
    page.wait_for_selector("text=Phones cannot reach Yado One over Tailscale yet", timeout=8000)
    assert "VMOS_HOST=0.0.0.0" in page.inner_text("#root")


# ---- the second app: the Yado One VPN app ------------------------------------------------------------------------------------------------
def test_the_vpn_card_waits_for_the_cloud_hub_and_says_what_it_is(page):
    page.evaluate("window.S.enabled = true")
    page.wait_for_function("(document.querySelector('.appvpn button.primary') || {}).title === 'Set up the cloud hub first (VPN page, Cloud hub).'", timeout=8000)
    t = page.inner_text(".appvpn")
    assert "Yado One VPN app, no Tailscale" in t and "Cloud hub not set up" in t and "Set up the cloud hub first" in t
    assert "cannot read them" in t and "One VPN at a time" in t and "Tailscale VPN on that phone is off" in t and "App version 1.0" in t
    btn = page.locator("button:has-text('Make a VPN QR code')")
    assert btn.is_disabled() and btn.get_attribute("title") == "Set up the cloud hub first (VPN page, Cloud hub)."
    assert page.locator("button:has-text('Make a QR code')").is_enabled()                                  # the Tailscale app's own button is not touched by any of this
    page.evaluate("window.S.vpn.ready = true; window.S.vpn.hub_host = '130.61.140.128'")
    page.wait_for_function("!document.querySelector(\".appvpn button.primary\").disabled", timeout=8000)
    assert "Cloud hub ready" in page.inner_text(".appvpn") and "Cloud hub: 130.61.140.128" in page.inner_text(".appvpn")
    shot(page, "5-vpn-card")


def test_a_vpn_qr_code_is_made_for_the_vpn_app_and_kept_apart_from_the_tailscale_one(page):
    page.evaluate("window.S.enabled = true; window.S.vpn.ready = true; window.S.vpn.hub_host = '130.61.140.128'")
    page.wait_for_function("!document.querySelector('.appvpn button.primary').disabled", timeout=8000)
    sel = page.locator(".appvpn select")
    assert sel.input_value() == "192.168.1.20"                                                              # the home address first: this phone has no Tailscale
    page.fill("input[aria-label='A name for this VPN phone']", "Pete's Pixel")
    page.click("button:has-text('Make a VPN QR code')")
    approve(page)
    page.wait_for_selector(".appvpn .qrimg img")
    body = calls(page, "/api/app/invite")[0]["body"]
    assert body == {"label": "Pete's Pixel", "host": "192.168.1.20", "app": "vpn", "admin_password": "test-admin-pw"}
    assert page.get_attribute(".appvpn .qrimg img", "alt") == "QR code that installs the Yado One VPN app for Pete's Pixel"
    t = page.inner_text(".appvpn .qrbox")
    assert "VPN app for Pete's Pixel" in t and "home Wi-Fi" in t and "Connect" in t and "Install anyway" in t
    assert page.locator(".qrbox").count() == 1 and page.locator("#root > div > :nth-child(4) .qrbox").count() == 0           # the Tailscale card shows nothing for it
    assert "Unused VPN QR codes" in page.inner_text(".appvpn") and "Unused QR codes" not in page.inner_text("#root").replace("Unused VPN QR codes", "")
    shot(page, "6-vpn-qr")
    page.click(".appvpn .libitem button:has-text('Cancel')")
    approve(page)
    page.wait_for_selector(".appvpn .qrbox", state="detached", timeout=8000)


def test_with_a_public_address_the_vpn_card_can_make_a_code_that_pairs_from_anywhere(page):
    page.evaluate("window.S.enabled = true; window.S.vpn.ready = true; window.S.vpn.hub_host = '130.61.140.128'")
    page.fill("input[aria-label='Public address of this server']", "yado.one")
    page.click("button:has-text('Save')")
    approve(page)
    page.wait_for_function("document.querySelector('#root').innerText.includes('On: yado.one')")
    page.wait_for_function("[...document.querySelectorAll('.appvpn select option')].some((o) => o.value === 'yado.one')", timeout=8000)
    sel = page.locator(".appvpn select")
    assert sel.input_value() == "192.168.1.20"                                                              # still the home address unless the public one is chosen
    assert "public address, pairs from anywhere" in page.inner_text(".appvpn") and "Cloudflare can see the pairing" in page.inner_text(".appvpn")
    sel.select_option("yado.one")
    page.click("button:has-text('Make a VPN QR code')")
    approve(page)
    page.wait_for_selector(".appvpn .qrimg img")
    assert calls(page, "/api/app/invite")[-1]["body"]["host"] == "yado.one" and calls(page, "/api/app/invite")[-1]["body"]["app"] == "vpn"
    t = page.inner_text(".appvpn .qrbox")
    assert "any connection, at home or away" in t and "no certificate warning" in t and "Put the phone on your home Wi-Fi" not in t


def test_vpn_phones_are_listed_with_their_tunnel_address_and_removed_like_any_other(page):
    page.evaluate("""() => { const S = window.S; S.enabled = true; S.vpn.ready = true; S.vpn.hub_host = '130.61.140.128';
      S.vpn.applied = { up: true, error: '', phones: 1 }; S.vpn.phones = [{ id: 'p_5e6f7a8b', ip: '10.78.0.2' }];
      S.devices = [{ id: 'p_5e6f7a8b', name: 'Pixel 8', created: 1, last_seen: Date.now() / 1000, ip: '', node: '', state: 'ready', note: '', online: true, account: '', install: 'bbbb', auth: true, hw: true, app: 'vpn', vpn_ip: '10.78.0.2',
        rule: 'Allow 10.78.0.2 to reach Yado One on port 8443, inside the hub tunnel (vmoshub0), and nothing else' }]; }""")
    page.wait_for_selector(".appphone", timeout=8000)
    t = page.inner_text(".appphone")
    assert "Pixel 8" in t and "Paired" in t and "Yado One VPN app" in t and "Connected now" in t and "Tunnel address 10.78.0.2" in t and "inside the hub tunnel" in t
    assert "Tailscale address" not in t and "Looking for it on Tailscale" not in t
    f = page.inner_text("#root")
    assert "The VPN app's tunnel" in f and "Tunnel up" in f and "10.78.0.2" in f and "vmoshub0" in f and "TCP port 8443" in f and "Nothing is passed on" in f
    shot(page, "7-vpn-paired")
    page.click(".appphone button:has-text('Remove')")
    page.wait_for_selector("dialog[open]")
    assert "lane on the hub is closed" in page.inner_text("dialog[open]")
    page.click("dialog[open] button:has-text('Remove the phone')")
    approve(page)
    page.wait_for_selector(".appphone", state="detached", timeout=8000)
    assert "No VPN phones" in page.inner_text("#root")


def test_a_tunnel_that_did_not_come_up_is_said_plainly(page):
    page.evaluate("""() => { const S = window.S; S.enabled = true; S.vpn.ready = true; S.vpn.applied = { up: false, error: 'WireGuard tools are not installed on this server.', phones: 1 }; S.vpn.phones = [{ id: 'p_1', ip: '10.78.0.2' }]; }""")
    page.wait_for_function("document.querySelector('#root').innerText.includes('The VPN tunnel did not come up')", timeout=8000)
    assert "WireGuard tools are not installed" in page.inner_text(".appwarn, #root") and "Not up" in page.inner_text("#root")


def test_the_page_explains_the_daily_update_check(page):
    page.wait_for_selector("details.appkey summary:has-text('What to know before you rely on it')")
    page.click("summary:has-text('What to know before you rely on it')")
    t = page.inner_text("#root")
    assert "once a day" in t and "Update now or Later" in t and "24 hours" in t and "signed with this server's key" in t


def one_vpn_phone(page, approvals, appver=None):
    page.evaluate("""([approvals, appver]) => { const S = window.S; S.enabled = true; S.vpn.ready = true; S.vpn.hub_host = '130.61.140.128';
      S.vpn.applied = { up: true, error: '', phones: 1 }; S.vpn.phones = [{ id: 'p_5e6f7a8b', ip: '10.78.0.2' }];
      S.devices = [{ id: 'p_5e6f7a8b', name: 'Pixel 8', created: 1, last_seen: Date.now() / 1000, ip: '', node: '', state: 'ready', note: '', online: true, account: '', install: 'bbbb', auth: true, hw: true, app: 'vpn', vpn_ip: '10.78.0.2', approvals, appver,
        rule: 'Allow 10.78.0.2 to reach Yado One on port 8443, inside the hub tunnel (vmoshub0), and nothing else' }]; }""", [approvals, appver])
    page.wait_for_selector(".appphone", timeout=8000)


def test_fingerprint_approval_is_switched_on_with_the_admin_password_then_finished_in_the_app(page):
    one_vpn_phone(page, {"on": False, "armed": False, "why_not": ""})
    t = page.inner_text(".appphone .appappr")
    assert "Fingerprint approval" in t and "Off" in t and "like a bank app" in t
    page.click(".appphone button:has-text('Switch on fingerprint approval')")
    page.wait_for_selector("dialog[open] input[type=password]")
    assert "not an open admin window" in page.inner_text("dialog[open]") and page.locator("dialog[open] select").count() == 0      # the real password, no "stop asking" choice
    approve(page)
    page.wait_for_selector(".appphone .appappr :text('Waiting for the app')", timeout=8000)
    assert "tap Turn on fingerprint approval" in page.inner_text(".appphone .appappr") and "five minutes" in page.inner_text(".appphone .appappr")
    assert calls(page, "/api/app/device/p_5e6f7a8b/approvals/arm")[-1]["body"] == {"admin_password": "test-admin-pw"}
    shot(page, "8-approval-waiting")
    page.click(".appphone .appappr button:has-text('Cancel')")
    page.wait_for_selector(".appphone .appappr :text('Off')", timeout=8000)
    assert calls(page, "/api/app/device/p_5e6f7a8b/approvals/off")


def test_a_phone_that_is_on_but_whose_hub_does_not_answer_says_so(page):
    one_vpn_phone(page, {"on": True, "armed": False, "why_not": "", "note": "The cloud hub runs version 1.0 and phone approval needs 1.1. Update the hub. Until then the passwords still work."})
    t = page.inner_text(".appphone .appappr")
    assert "On, hub not answering" in t and "runs version 1.0" in t and "passwords still work" in t
    shot(page, "8b-approval-hub-silent")


def test_a_phone_with_fingerprint_approval_on_can_have_it_switched_off_after_a_question(page):
    one_vpn_phone(page, {"on": True, "armed": False, "why_not": ""})
    t = page.inner_text(".appphone .appappr")
    assert "On" in t and "asks for your fingerprint" in t and "The passwords still work" in t and "not answering" not in t       # the hub answers: no warning
    shot(page, "9-approval-on")
    page.click(".appphone .appappr button:has-text('Switch off')")
    page.wait_for_selector("dialog[open]")
    assert "deletes its copy of the keys" in page.inner_text("dialog[open]") and not calls(page, "/api/app/device/p_5e6f7a8b/approvals/off")
    page.click("dialog[open] button:has-text('Cancel')")
    page.wait_for_selector("dialog[open]", state="detached")
    assert not calls(page, "/api/app/device/p_5e6f7a8b/approvals/off")                                   # asking is not doing
    page.click(".appphone .appappr button:has-text('Switch off')")
    page.click("dialog[open] button:has-text('Switch off')")
    page.wait_for_selector(".appphone .appappr :text('Off')", timeout=8000)
    assert calls(page, "/api/app/device/p_5e6f7a8b/approvals/off")[-1]["body"] == {}                     # tightening needs no password


def test_when_the_hub_cannot_carry_approvals_the_page_says_why_and_the_button_waits(page):
    why = "The cloud hub runs version 1.0; approvals need 1.1 or newer. Update the hub: run its install command again on the cloud machine (VPN page, Cloud hub)."
    one_vpn_phone(page, {"on": False, "armed": False, "why_not": why})
    assert why in page.inner_text(".appphone .appappr")
    assert page.locator(".appphone .appappr button:has-text('Switch on fingerprint approval')").is_disabled()
    assert not calls(page, "/api/app/device/p_5e6f7a8b/approvals/arm")


def test_a_phone_with_an_app_update_waiting_says_so_and_the_button_tells_it_again(page):
    on = {"on": True, "armed": False, "why_not": ""}
    one_vpn_phone(page, on, {"state": "told", "ver": 5, "ver_name": "1.4", "latest": 9, "latest_name": "9.9", "can_notice": True})
    t = page.inner_text(".appphone .appver")
    assert "Update 9.9 is ready" in t and "Tap it and confirm the install" in t
    shot(page, "10-app-update-ready")
    assert not calls(page, "/api/app/device/p_5e6f7a8b/update-notice")                                  # looking is not doing
    page.click(".appphone .appver button:has-text('Push the update again')")
    page.wait_for_selector(".appphone .appver :text('Yado One is telling the phone')", timeout=8000)
    assert calls(page, "/api/app/device/p_5e6f7a8b/update-notice")[-1]["body"] == {}                      # no password: it only sends a notice, the phone still asks the person


def test_a_vpn_phone_not_seen_for_a_while_is_flagged_and_its_update_nudge_is_muted(page):
    page.evaluate("""() => { const S = window.S; S.enabled = true; S.vpn.ready = true; S.vpn.hub_host = '130.61.140.128';
      S.vpn.applied = { up: true, error: '', phones: 1 }; S.vpn.phones = [{ id: 'p_stale01', ip: '10.78.0.9' }];
      S.devices = [{ id: 'p_stale01', name: 'Pixel 8', created: 1, last_seen: Date.now() / 1000 - 10 * 86400, ip: '', node: '', state: 'ready', note: '', online: false, account: '', install: 'bbbb', auth: true, hw: true, app: 'vpn', vpn_ip: '10.78.0.9',
        approvals: { on: false, armed: false, why_not: '' }, appver: { state: 'unlistened', ver: 6, ver_name: '1.6', latest: 9, latest_name: '1.8', can_notice: false },
        rule: 'Allow 10.78.0.9 to reach Yado One on port 8443, inside the hub tunnel (vmoshub0), and nothing else' }]; }""")
    page.wait_for_selector(".appphone", timeout=8000)
    assert "If you re-paired this phone" in page.inner_text(".appphone .appstale")                         # the muted removal hint shows
    assert page.locator(".appphone .appver .chip.warn").count() == 0                                       # the 'update ready' nudge is greyed down, not orange
    assert "Update 1.8 is ready" in page.inner_text(".appphone .appver")                                   # but the fact is still shown honestly
    shot(page, "10b-app-stale-vpn")


def test_a_phone_with_the_newest_app_says_it_is_up_to_date_and_has_no_button(page):
    one_vpn_phone(page, {"on": True, "armed": False, "why_not": ""}, {"state": "current", "ver": 9, "ver_name": "9.9", "latest": 9, "latest_name": "9.9", "can_notice": False})
    t = page.inner_text(".appphone .appver")
    assert "Up to date" in t and "Version 9.9" in t
    assert page.locator(".appphone .appver button").count() == 0


def test_an_app_too_old_to_be_told_is_said_plainly_and_offers_no_button(page):
    one_vpn_phone(page, {"on": False, "armed": False, "why_not": ""}, {"state": "too-old", "ver": 4, "ver_name": "1.3", "latest": 9, "latest_name": "9.9", "can_notice": False})
    t = page.inner_text(".appphone .appver")
    assert "Update 9.9 is ready" in t and "version 1.3" in t and "once a day" in t
    assert page.locator(".appphone .appver button").count() == 0


def test_a_server_that_does_not_know_the_apps_version_says_nothing_about_it(page):
    one_vpn_phone(page, {"on": False, "armed": False, "why_not": ""}, None)
    assert page.locator(".appphone .appver").count() == 0
