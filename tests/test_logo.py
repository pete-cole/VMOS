"""The Yado One logo: an orange tile with an old Japanese roof over a computer chip. Each roof line flashes orange and goes back to black, one after another from left to
right, and small beams of orange light run along the chip's wires. Everything that shows the logo is drawn by tools/logo.py, and everything stands still for people who
ask their system for less motion."""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "vmos" / "static"
sys.path.insert(0, str(ROOT / "tools"))
import logo  # noqa: E402


def test_the_mark_is_the_drawn_tile_with_a_plainer_one_for_small_sizes_and_the_old_squares_are_gone():
    dom = (STATIC / "js" / "dom.js").read_text()
    assert 'import { LOGO_FULL, LOGO_SMALL, LOGO_WORD, LOGO_TIGHT } from "./logo.js"' in dom and "size < 48 ? LOGO_SMALL : word ? LOGO_WORD : LOGO_FULL" in dom
    assert "function hop(" not in dom and "Math.random()" not in dom and 'fill="var(--line)"' not in dom       # the hopping squares are gone
    assert 'replaceAll("@"' in dom and "++logoCount" in dom                                                   # every logo drawn gets its own clip-path name
    assert "BRAND_NOTE" in dom and "Japanese word for" in dom                                                  # the hint when the mouse rests on it stays


def test_every_file_that_holds_the_logo_is_what_the_script_draws():
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "logo.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr                       # logo.js, the CSS, both browser-tab icons and the START-HERE page


def test_the_black_triangles_of_the_roof_light_one_at_a_time_then_a_quick_shimmer_runs_along_the_eave_and_the_light_runs_on_the_wires():
    full = logo.tile("t", "full")
    strips = re.findall(r'<polygon class="st" style="animation-delay:([\d.]+)s" points="([\d.]+),', full)
    delays = [float(d) for d, _ in strips]
    xs = [float(x) for _, x in strips]
    assert len(strips) == 21 and delays == sorted(delays) and len(set(delays)) == 21 and xs == sorted(xs)   # one after the next, left to right
    css = (STATIC / "css" / "app.css").read_text()
    cycle = float(re.search(r"\.mark \.st\{fill:#121212;animation:ywave ([\d.]+)s", css).group(1))
    kf = re.search(r"@keyframes ywave\{(.*?)\}\}", css).group(1)
    on, off = [float(v) for v in re.findall(r"(\d+(?:\.\d+)?)%\{fill:#F07A1A", kf)], float(re.search(r"(\d+(?:\.\d+)?)%\{fill:#121212\}100%", kf).group(1))
    assert on == [0.0] and abs(off - 2.29) < 1e-9 and "ywave 4s step-end infinite" in css      # on, then off, with no fade
    steps = {round(b - a, 2) for a, b in zip(delays, delays[1:])}
    assert steps == {0.09} and -1e-9 <= min(b - a for a, b in zip(delays, delays[1:])) - off / 100 * cycle < 0.0005     # an even pace, and one goes black at the instant the next one lights: never two at once
    for pts in re.findall(r'<polygon class="st"[^>]* points="([^"]*)"', full):
        (tx, ty), (rx, ry), (lx, ly) = [tuple(map(float, p.split(","))) for p in pts.split()]      # a triangle: one point at the top, the base at the bottom
        assert ry == ly > ty and lx < rx
    # the thin band of blocks under the eave is left out of that flow and shimmers by itself, faster, once the last roof line is done
    blocks = [float(d) for d in re.findall(r'<polygon class="bl" style="animation-delay:([\d.]+)s"', full)]
    assert len(blocks) == 21 and blocks == sorted(blocks) and (blocks[1] - blocks[0]) < 0.12 / 2             # left to right, at least twice as fast
    assert blocks[0] >= delays[-1] + (off / 100) * cycle - 0.1 and blocks[-1] + 0.2 < cycle                  # starts as the last line finishes, ends before the next round
    assert f"yshim {cycle:g}s linear infinite" in css and ".mark .bl{fill:#121212" in css
    assert ",87 " in full and ",93 " in full                         # the roof lines stop at the eave line (87); the blocks fill the band below it
    assert 'class="bl"' not in logo.tile("s", "small") and full.count('class="beam d14"') >= 20 and ".mark .beam" in css
    # the logo keeps moving on a phone or PC that is set to remove animations: its own rules do not switch it off, and the site-wide rule leaves it out
    assert "prefers-reduced-motion:reduce){.mark" not in css and "@media (prefers-reduced-motion:reduce){*:not(.mark *),*::before,*::after{animation-duration:.001ms!important" in css


def test_the_small_tile_is_plainer_and_a_still_one_has_no_moving_parts():
    small, still = logo.tile("s", "small"), logo.tile("f", "small", animate=False)
    assert len(small) < len(logo.tile("t", "full")) / 2 and small.count('class="st"') == 11
    assert 'class="st"' not in still and "animation-delay" not in still and "stroke-dashoffset" in still     # light resting on the wires
    assert "%23F07A1A" in (STATIC / "index.html").read_text() and "%23F07A1A" in (STATIC / "portal.html").read_text()   # the browser tab shows the tile
    assert "2e3a5c" not in (STATIC / "index.html").read_text()                                                 # not the old squares


def test_the_phone_app_icons_are_the_new_tile_and_the_vpn_one_has_a_teal_edge():
    from PIL import Image
    a, v = Image.open(ROOT / "android/res/drawable/ic_launcher.png").convert("RGBA"), Image.open(ROOT / "android/vpn/res/drawable/ic_launcher.png").convert("RGBA")
    assert a.size == v.size == (192, 192) and a.getpixel((0, 0))[3] == 0 and v.getpixel((0, 0))[3] == 0      # rounded corners are clear
    assert a.getpixel((96, 8))[:3] == (240, 122, 26)                                                          # the tile's orange
    assert v.getpixel((96, 5))[:3] == (70, 220, 180)                                                          # the VPN app's edge
    for manifest, label in (("android/AndroidManifest.xml", 'android:label="Yado One"'), ("android/vpn/AndroidManifest.xml", 'android:label="Yado One VPN"')):
        assert label in (ROOT / manifest).read_text()


def test_the_login_screens_show_a_larger_animated_logo_and_every_page_has_a_tab_icon():
    from PIL import Image
    dom = (STATIC / "js" / "dom.js").read_text()
    assert "export const HERO_MARK = 272;" in dom                                                              # as wide as "Your vault is sealed" (271 pixels at 30 pixel type)
    for f in ("unlock.js", "portal.js", "views/home.js"):                                                       # the vault unlock, the people's sign-in, and the Home page's empty bay
        assert "mark(HERO_MARK)" in (STATIC / "js" / f).read_text(), f
    for page in (STATIC / "index.html", STATIC / "portal.html", STATIC / "guide" / "index.html", STATIC / "guide" / "signin.html"):
        html = page.read_text()
        assert 'rel="icon" href="data:image/svg+xml,' in html and 'href="/static/img/favicon-32.png"' in html and 'rel="apple-touch-icon" href="/static/img/apple-touch-icon.png"' in html, page.name
    assert Image.open(STATIC / "img" / "favicon-32.png").size == (32, 32) and Image.open(STATIC / "img" / "apple-touch-icon.png").size == (180, 180)
    assert Image.open(STATIC / "img" / "apple-touch-icon.png").convert("RGBA").getpixel((0, 0))[3] == 255                              # the phone rounds this one itself


def test_the_sidebar_corner_has_a_big_tight_still_logo_and_the_name_beside_it_stays_white():
    css = (STATIC / "css" / "app.css").read_text()
    assert ".brand span{--b:#fff;display:inline-block;color:var(--b)}" in css and "vpulse" not in css       # white, no pulsing
    assert "[data-theme=light] .brand span{--b:var(--text)}" in css                                           # on the light theme the letters are dark instead of white
    assert ".rail .brand{gap:16px;padding:0 4px 8px;font-size:36px}" in css and ".rail .brand .mark{width:46px;height:46px}" in css   # the narrow, icon-only sidebar keeps the logo inside it
    main = (STATIC / "js" / "main.js").read_text()
    assert "brandMark(64)" in main and "export function brandMark(size = 64) { return drawMark(LOGO_TIGHT, size, false); }" in (STATIC / "js" / "dom.js").read_text()   # a still picture
    assert ".mark.still .st,.mark.still .bl,.mark.still .beam,.mark.still .halo{animation:none}.mark.still .beam,.mark.still .halo{display:none}" in css   # "still" stops every moving part
    tight = logo.tile("b", "tight")
    assert 'transform="translate(200 220) scale(1.2) translate(-200 -220)"' in tight                          # the 300 unit wide house becomes 360 of 400: 90% of the tile
    assert tight.count('class="st"') == 21 and tight.count('class="bl"') == 21                                # all the roof lines still flash one at a time, and the eave still shimmers
    assert 'stroke-width="3.4"' in tight and "LOGO_TIGHT" in (STATIC / "js" / "logo.js").read_text()          # heavier gaps so the lines show at 64 pixels


def test_from_64_pixels_up_the_word_yado_stands_under_the_house_in_black_and_the_phone_icons_have_it_too():
    word, plain = logo.tile("w", "full", word=True), logo.tile("p", "full")
    assert 'class="word"' in word and 'class="word"' not in plain and 'fill="#121212"' in word.split('class="word"')[1].split("/>")[0]   # black ink letters
    assert logo.tile("s", "small", word=True).count('class="word"') == 0                                    # a small logo has no room for letters
    js = (STATIC / "js" / "logo.js").read_text()
    assert "export const LOGO_WORD = " in js and 'class=\\"word\\"' in js
    dom = (STATIC / "js" / "dom.js").read_text()
    assert "word = size >= 64" in dom and "size < 48 ? LOGO_SMALL : word ? LOGO_WORD : LOGO_FULL" in dom       # the sidebar's 56 pixel logo stays without letters: the name sits beside it
    from PIL import Image
    icon = Image.open(ROOT / "android/res/drawable/ic_launcher.png").convert("RGBA")
    dark = [(x, y) for y in range(130, 175) for x in range(40, 152) if sum(icon.getpixel((x, y))[:3]) < 150]   # letters in the lower part of the icon
    assert len(dark) > 300, len(dark)
    assert 'android:versionCode="9"' in (ROOT / "android/AndroidManifest.xml").read_text() and 'android:versionCode="9"' in (ROOT / "android/vpn/AndroidManifest.xml").read_text()


def _bounds(d):
    from fontTools.pens.boundsPen import BoundsPen
    from fontTools.svgLib.path import parse_path
    bp = BoundsPen(None)
    parse_path(d, bp)
    return bp.bounds


def test_one_stands_under_yado_at_exactly_the_same_width_in_the_same_face_and_the_whole_name_fits_the_tile():
    y, o = _bounds(logo.WORD_D), _bounds(logo.ONE_D)
    assert abs(y[0] - o[0]) < 1.5 and abs(y[2] - o[2]) < 1.5                       # first and last letter end where "Yado" does: the same width
    assert o[3] - o[1] > 0 and -o[1] < -y[1]                                       # ONE is a line of capitals a little shorter than the tallest letter of Yado
    t = logo.tile("w", "full", word=True)
    assert t.count('class="word"') == 1 and t.count('class="word one"') == 1 and t.index('class="word"') < t.index('class="word one"')
    assert logo.LOCK["top"] >= 36 and logo.LOCK["bottom"] <= 364                   # house, Yado and ONE all stand inside the rounded tile with room to spare
    assert 'class="word one"' not in logo.tile("p", "full") and 'class="word one"' not in logo.tile("s", "small", word=True)


def test_the_name_beside_the_logo_is_yado_with_one_under_it_in_the_menu_and_the_portal_header():
    dom, css = (STATIC / "js" / "dom.js").read_text(), (STATIC / "css" / "app.css").read_text()
    assert 'export function wordmark()' in dom and 'h("b", { "aria-hidden": "true" }, "Yado")' in dom and '["O", "N", "E"]' in dom
    assert ".wm i{display:flex;justify-content:space-between" in css                  # ONE is spread across the width of Yado, flush at both ends
    for page in ("main.js", "portal.js"):
        assert "wordmark()" in (STATIC / "js" / page).read_text()
