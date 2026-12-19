"""The How-To Guide: served to everyone (even with the vault sealed), one page for every screen and tab, nothing out of date, no dead links,
and the two links ("How to use this page" and "Guide") wired into every part of the site."""
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import VOL, ADM
from vmos.api import create_app
from vmos.core import VMOS

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "vmos" / "static"
GUIDE = STATIC / "guide"
JS = STATIC / "js"
H = {"X-VMOS": "1"}


def pages():
    return sorted(p.stem for p in GUIDE.glob("*.html"))


def js(name):
    return (JS / name).read_text(encoding="utf-8")


def js_list(src, const):
    """The strings in `const NAME = [ ... ]` of a script."""
    m = re.search(rf"{const}\s*=\s*\[(.*?)\];", src, re.S)
    assert m, f"{const} not found"
    return re.findall(r'"([^"]+)"', m.group(1))


# ------------------------------------------------------------------------------------------------ served
@pytest.fixture
def site(cfg):
    core = VMOS(cfg)
    app = create_app(cfg, core)
    c = TestClient(app)
    yield c, core
    if core.vault.unlocked:
        core.lock()


def test_the_guide_is_served_to_anyone_even_before_the_vault_is_set_up_or_while_sealed(site):
    c, core = site
    for state in ("new", "unlocked", "sealed"):
        if state == "unlocked":
            assert c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
        if state == "sealed":
            core.lock()
        r = c.get("/guide/")
        assert r.status_code == 200 and "How-To Guide" in r.text, state
        assert c.get("/guide/net-vpn.html").status_code == 200, state
        pdf = c.get("/guide/Yado-One-How-To-Guide.pdf")
        assert pdf.status_code == 200 and pdf.content[:5] == b"%PDF-" and pdf.headers["content-type"] == "application/pdf", state
        assert "script-src 'self'" in r.headers["content-security-policy"]


def test_every_page_and_picture_in_the_guide_can_be_fetched(site):
    c, _ = site
    for slug in pages():
        r = c.get(f"/guide/{slug}.html")
        assert r.status_code == 200, slug
        for img in re.findall(r'src="(img/[^"]+)"', r.text):
            assert c.get(f"/guide/{img}").status_code == 200, (slug, img)
    assert c.get("/guide/nothing-here.html").status_code == 404


def test_guide_pages_need_no_script_and_no_outside_resources():
    """The server's Content-Security-Policy allows only its own scripts, styles and images, so a guide page that needed more would be broken in the browser."""
    for slug in pages():
        t = (GUIDE / f"{slug}.html").read_text(encoding="utf-8")
        scripts = re.findall(r"<script[^>]*>", t)
        # the one script a guide page may load is the program's own animated tour of the Directory, from the same server
        assert scripts == ([] if slug != "directory" else ['<script type="module" src="/static/js/dirtour.js">']), slug
        assert not re.search(r'(src|href)="https?://', t), slug
        assert not re.search(r"url\(\s*['\"]?https?:", t), slug


# ------------------------------------------------------------------------------------------------ every screen and tab has its page
def test_every_screen_of_the_console_has_a_guide_page():
    g = js("guide.js")
    routes = re.findall(r'\["(\w+)", "[^"]+", "\w+"', re.search(r"const ROUTES = \[(.*?)\];", js("main.js"), re.S).group(1))
    routes += re.findall(r'\["(\w+)", "[^"]+", "\w+"', re.search(r"const EXTRA = \[(.*?)\];", js("main.js"), re.S).group(1))       # screens reached from a button in the top bar (APP)
    mapped = dict(re.findall(r"(\w+): \"([\w-]+)\"", re.search(r"export const ROUTE_GUIDE = \{(.*?)\};", g, re.S).group(1)))
    assert set(routes) == set(mapped), "a screen in the menu has no entry in ROUTE_GUIDE (or the other way round)"
    for route, slug in mapped.items():
        assert slug in pages(), f"the {route} screen points at the missing guide page {slug}"


def test_every_tab_of_share_and_network_and_of_security_has_a_guide_page():
    g = js("guide.js")
    for area, file, const in (("net", "views/network.js", "NET_TABS"), ("sec", "views/security.js", "SEC_TABS")):
        src = js(file)
        tabs = re.findall(r'\["(\w+)", "[^"]+"\]', re.search(r"const TABS = \[(.*?)\];", src, re.S).group(1))
        assert tabs == js_list(g, f"export const {const}"), f"the tabs in {file} and {const} in guide.js differ"
        for t in tabs:
            assert f"{area}-{t}" in pages(), f"the {t} tab has no guide page {area}-{t}"
        assert "setTabHowto" in src, f"{file} must retarget the how-to link when the tab changes"


def test_the_pages_outside_the_console_have_guide_pages():
    g = js("guide.js")
    for slug in re.findall(r"PAGE_GUIDE = \{(.*?)\};", g, re.S)[0].split(","):
        s = slug.split(":")[1].strip().strip('"')
        assert s in pages(), s


# ------------------------------------------------------------------------------------------------ the links are on every part of the site
def test_the_console_top_bar_the_portal_and_the_sign_in_pages_carry_the_links():
    main, portal, g = js("main.js"), js("portal.js"), js("guide.js")
    assert re.search(r'h\("header", \{ class: "top" \}.*?guideLinks\(""', main, re.S), "console top bar"
    assert 'guideLinks("", devButton(), appButton(), signOutButton())' in main      # the DEV and APP buttons sit right of the Guide button, Sign out last
    assert re.search(r'class: "ptop" \}.*?guideLinks\(\)\)', portal, re.S), "portal top bar"
    assert "floatingGuide(PAGE_GUIDE.setup" in main and "floatingGuide(PAGE_GUIDE.unlock" in main and "floatingGuide(\"index\"" in main
    assert "floatingGuide(" in portal and "setHowto(" in portal and "removeFloatingGuide()" in portal
    assert "setHowto(ROUTE_GUIDE[id]" in main
    assert 'target: "_blank"' in g and 'rel: "noopener"' in g                       # the how-to opens in a new tab
    assert 'download: "Yado-One-How-To-Guide.pdf"' in g and 'GUIDE_PDF = "/guide/Yado-One-How-To-Guide.pdf"' in g
    assert (GUIDE / "Yado-One-How-To-Guide.pdf").read_bytes()[:5] == b"%PDF-"


# ------------------------------------------------------------------------------------------------ the built guide matches its sources, links resolve
def test_no_dead_links_in_the_guide():
    names = {p.name for p in GUIDE.glob("*.html")} | {"Yado-One-How-To-Guide.pdf"}
    for slug in pages():
        t = (GUIDE / f"{slug}.html").read_text(encoding="utf-8")
        for href in re.findall(r'href="([^"#]+)"', re.sub(r"<link [^>]*>", "", t)):      # the tab icon's <link> lines are not links a reader follows
            if href.startswith("/"):
                assert href in ("/portal", "/"), (slug, href)
            else:
                assert href in names, (slug, href)
        for img in re.findall(r'src="(img/[^"]+)"', t):
            assert (GUIDE / img).exists(), (slug, img)
    shots = {p.name for p in (GUIDE / "img").glob("*.jpg")}
    used = {m for slug in pages() for m in re.findall(r'src="img/([^"]+)"', (GUIDE / f"{slug}.html").read_text(encoding="utf-8"))}
    assert shots == used, f"unused pictures: {sorted(shots - used)}"


def test_the_built_guide_is_up_to_date_with_its_sources():
    pytest.importorskip("markdown")
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    import build_guide as bg
    topics = bg.load_topics()
    known = {t.slug for t in topics}
    for t in topics:
        t.html = bg.render_markdown(t, known, "page")
    assert sorted(t.slug for t in topics) == pages(), "run: python tools/build_guide.py"
    for t in topics:
        built = (GUIDE / f"{t.slug}.html").read_text(encoding="utf-8")
        assert built == bg.page_html(topics, t), f"{t.slug}.html is out of date: run python tools/build_guide.py"


def test_a_guide_page_has_the_same_title_in_its_header_and_a_next_and_previous_link():
    for slug in pages():
        t = (GUIDE / f"{slug}.html").read_text(encoding="utf-8")
        assert "<h1>" in t and "Yado One How-To Guide" in t
        assert 'href="Yado-One-How-To-Guide.pdf" download' in t
        if slug != "limits":
            assert "Next →" in t
        if slug != "index":
            assert "← Previous" in t


def test_the_directory_page_has_the_animated_tour_at_the_top_and_the_server_serves_its_script(site):
    t = (GUIDE / "directory.html").read_text(encoding="utf-8")
    assert t.index("data-vmos-tour") < t.index("An <strong>Active Directory</strong>")                       # the first thing under the title
    assert "The tour in short" in t and "Mac: one Terminal command" in t                                    # what a browser without scripts sees
    c, _ = site
    r = c.get("/static/js/dirtour.js")
    assert r.status_code == 200 and "mountTour" in r.text and "script-src 'self'" in r.headers["content-security-policy"]
    pdf = (ROOT / "tools" / "guide" / "src" / "46-directory.md").read_text(encoding="utf-8")
    assert "[[tour]]" in pdf and "Mac." in pdf and "always on" in pdf and "only available while Yado One is unlocked" not in pdf
