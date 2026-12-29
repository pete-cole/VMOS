#!/usr/bin/env python3
"""The Yado One logo: a stamped orange tile with an old Japanese roof over a computer chip, and under it the name: "Yado One" with "ONE" beneath it at the same width. One place draws it for everything that shows it.

    python3 tools/logo.py            write every file that holds the logo (see WRITES below), then print what changed
    python3 tools/logo.py --icons    also draw the two phone-app icons (needs Playwright and Pillow); rebuild the phone apps after (android/build.sh, android/vpn/build.sh)
    python3 tools/logo.py --check    only say whether those files are up to date (exit 1 if not)

The tile has three levels of detail, because a logo 28 pixels wide cannot carry what one 200 pixels wide can:
  full   the roof with 21 tile lines, a chip die with bond pads and wires (used at 48 pixels and up, and for the phone-app icons)
  small  fewer roof lines and a plainer chip (used at 40 pixels and below, and for the browser tab icon)
  tight  all 21 roof lines with heavier gaps, the plain chip, and the house blown up so it fills 90% of the tile (the sidebar's corner logo, which must show the movement)
Moving versions (the program's own pages): each black triangle between the roof lines in turn is orange for a moment and black again, one at a time with no fade, from left to right, then a quick shimmer runs along the blocks under the eave, and small beams of orange light run along the chip's
wires. A still version (browser tab, phone icons) shows the same picture with the light resting on the wires.
The animations are plain CSS (vmos/static/css/app.css, `.mark ...`). They keep moving even when a phone or PC is set to remove animations (the logo is the one thing the
owner asked to always move); `mark(size, lit, false)` gives a still one.
Nothing here is a real photo of anything: every shape is drawn.
"""
from __future__ import annotations

import re
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
O, INK, TEAL = "#F07A1A", "#121212", "#46DCB4"
# The word "Yado One" drawn as letter shapes (the program's own display font, bold, kerned), so it looks the same in a page, an app icon and a printed sheet. Baseline at
# y = 0 and upward is negative; BOX is its outline: (left, top, right, bottom).
WORD_D = "M249 0V-206L6 -660H178L319 -336H324L464 -660H635L394 -207V0H249ZM759 14Q716 14 682 -4Q648 -21 628 -54Q609 -87 609 -136Q609 -179 626 -208Q642 -237 674 -255Q706 -273 753 -285Q800 -297 861 -306Q892 -311 912 -316Q933 -320 943 -331Q953 -341 953 -361Q953 -389 933 -409Q913 -429 869 -429Q841 -429 817 -419Q792 -409 775 -389Q757 -369 749 -338L622 -377Q634 -417 656 -448Q678 -478 710 -499Q742 -519 784 -529Q825 -539 873 -539Q949 -539 998 -514Q1047 -490 1070 -438Q1094 -387 1094 -306V-217Q1094 -182 1096 -145Q1097 -109 1100 -72Q1102 -36 1106 0H979Q975 -25 971 -58Q968 -90 966 -124H949Q934 -86 908 -54Q882 -22 845 -4Q807 14 759 14ZM821 -90Q839 -90 859 -97Q879 -103 897 -116Q915 -129 931 -148Q947 -167 956 -191L954 -275L978 -270Q959 -257 935 -250Q911 -242 886 -238Q860 -234 835 -229Q810 -224 791 -216Q771 -209 759 -195Q748 -181 748 -157Q748 -126 768 -108Q788 -90 821 -90ZM1415 14Q1348 14 1300 -20Q1251 -54 1224 -116Q1197 -178 1197 -263Q1197 -343 1221 -405Q1245 -466 1292 -502Q1339 -537 1408 -537Q1459 -537 1494 -518Q1529 -499 1551 -463Q1574 -426 1587 -374H1610Q1604 -407 1598 -438Q1593 -469 1589 -496Q1586 -524 1586 -545V-715H1730V-257V0H1611L1611 -152H1590Q1579 -96 1556 -59Q1533 -22 1497 -4Q1462 14 1415 14ZM1463 -104Q1496 -104 1519 -118Q1542 -132 1557 -155Q1572 -178 1579 -204Q1586 -230 1586 -253V-272Q1586 -291 1581 -312Q1576 -332 1566 -352Q1556 -372 1540 -387Q1525 -403 1505 -412Q1485 -422 1461 -422Q1425 -422 1399 -402Q1374 -382 1361 -346Q1348 -311 1348 -263Q1348 -215 1361 -179Q1375 -143 1401 -123Q1428 -104 1463 -104ZM2100 14Q2022 14 1961 -18Q1901 -49 1867 -111Q1833 -173 1833 -264Q1833 -356 1867 -417Q1902 -478 1963 -509Q2023 -539 2100 -539Q2178 -539 2239 -508Q2299 -477 2334 -415Q2368 -354 2368 -262Q2368 -169 2333 -107Q2298 -46 2237 -16Q2176 14 2100 14ZM2105 -93Q2144 -93 2170 -111Q2197 -129 2211 -165Q2224 -202 2224 -254Q2224 -309 2210 -348Q2195 -386 2167 -407Q2139 -428 2096 -428Q2059 -428 2032 -410Q2005 -392 1991 -356Q1977 -320 1977 -266Q1977 -181 2011 -137Q2045 -93 2105 -93Z"
WORD_BOX = (6.3, -715.2, 2368.5, 13.7)
# The word "ONE" in the same face (Bricolage Grotesque at weight 640), capitals 630 units tall, spaced out evenly so its first and last letters end exactly where "Yado One" does. Baseline at y = 0.
ONE_D = "M298.6 12.9Q229.9 12.9 175.8 -8.9Q121.7 -30.7 83.6 -72.4Q45.5 -114 25.9 -174.3Q6.3 -234.5 6.3 -312.4Q6.3 -423.8 44.4 -496.8Q82.5 -569.8 149.7 -606.3Q217 -642.9 302.3 -642.9Q368.5 -642.9 422.4 -621.5Q476.2 -600.1 514.7 -558.4Q553.1 -516.7 574.1 -455.2Q595.1 -393.6 595.1 -314.2Q595.1 -234.7 574.2 -173.9Q553.3 -113.1 514.6 -71.5Q475.9 -30 421.3 -8.6Q366.6 12.9 298.6 12.9ZM301.6 -89.3Q354.2 -89.3 390.5 -115Q426.8 -140.7 445.8 -189.3Q464.8 -237.9 464.8 -307.7Q464.8 -380.5 445.2 -431.7Q425.6 -482.9 388.6 -509.7Q351.6 -536.5 298.8 -536.5Q247.9 -536.5 211.7 -510.6Q175.5 -484.8 156 -435Q136.6 -385.3 136.6 -313Q136.6 -259.3 147.7 -217.6Q158.9 -175.9 179.3 -147.5Q199.8 -119.1 231 -104.2Q262.2 -89.3 301.6 -89.3ZM937.7 0V-630H1104.1L1398.9 -170.7H1408.8L1400.5 -630H1524.5V0H1373.8L1063.7 -478.5H1054.5L1061.8 0ZM1891.5 0V-630H2019.4V0ZM1976.4 0V-104.5H2368.5V0ZM1976.4 -271.5V-366.9H2321.1V-271.5ZM1976.4 -526.2V-630H2366.4V-526.2Z"
LOCK = dict(width=194, gap=86, top=42, bottom=358)       # the name under the house: "Yado One" is `width` pixels wide, `gap` drawing units between it and "ONE", and the whole picture (house and name) stands between y = `top` and y = `bottom` in the 400-pixel tile
ROOF = "M6 80 C34 78 60 62 82 34 L88 27 L152 27 L158 34 C180 62 206 78 234 80 L228 92 L12 92 Z"


def _lin(a, b, n):
    return [a + (b - a) * k / (n - 1) for k in range(n)]


def _f(v):
    return f"{v:.1f}".rstrip("0").rstrip(".")


# ---- the pieces -------------------------------------------------------------------------------------------------------------

STEP = 0.11 / 1.2 / 1.3    # seconds each triangle of the roof is lit (the small logo has half as many, twice as long)
CYCLE = 4.0          # seconds for one round: the roof lines in turn, a pause, then the shimmer along the eave
EAVE = 87            # the roof's bottom edge, a thin band of small blocks, lies below this line (in the roof's own box); the roof lines above it flow on their own


def _edge(top: float, bottom: float, y: float) -> float:
    """Where a tile line, running from (top, 28) to (bottom, 93), is at height y."""
    return top + (bottom - top) * (y - 28) / 65


def _wedge(ta, tb, a, b, w) -> str:
    """The black triangle seen between two tile lines: its point just under the ridge, its base just above the eave line, and a sliver of black left between it and the orange lines.
    Lit from line to line it would run into them, and look like one thick bar with a flat top."""
    top, base = 29.5, EAVE - 1.8
    def inset(t, e):
        return (w / 2 + .6) * (1 + ((e - t) / 65) ** 2) ** .5         # the lines slant, so they are wider measured straight across
    left, right = _edge(ta, a, base) + inset(ta, a), _edge(tb, b, base) - inset(tb, b)
    tip = (_edge(ta, a, top) + _edge(tb, b, top)) / 2
    return f"{tip:.2f},{top} {right:.2f},{base} {left:.2f},{base}"


def roof(uid: str, detail: str, animate: bool) -> str:
    """The roof, in its own 240 x 110 box. The black triangles between the tile lines turn orange one at a time, left to right; after the last one a quick shimmer runs
    along the thin band of blocks under the eave line (the full-size picture only: a small logo has no room for the band)."""
    fine = detail in ("full", "tight")          # 21 roof lines; the small logo has 11
    step = 11 if fine else 22
    xs = [2] + list(range(16, 232, step)) + [238]
    lines = "".join(f'<line x1="{_f(120 + (x - 120) * .33)}" y1="30" x2="{x}" y2="92"/>' for x in range(16, 232, step))
    w = {"full": "1.7", "tight": "3.4"}.get(detail, "4.6")
    strips = ""
    if animate:
        gap = STEP if fine else STEP * 2
        for k in range(len(xs) - 1):
            a, b = xs[k], xs[k + 1]
            ta, tb = 120 + (a - 120) * .33, 120 + (b - 120) * .33
            ea, eb = _edge(ta, a, EAVE), _edge(tb, b, EAVE)
            strips += (f'<polygon fill="{INK}" points="{_f(ta)},28 {_f(tb)},28 {_f(eb)},{EAVE} {_f(ea)},{EAVE}"/>'
                       f'<polygon class="st" style="animation-delay:{round(k * gap, 4):g}s" points="{_wedge(ta, tb, a, b, float(w))}"/>')
            if fine:
                strips += f'<polygon class="bl" style="animation-delay:{_f(1.8 + k * .03)}s" points="{_f(ea)},{EAVE} {_f(eb)},{EAVE} {b},93 {a},93"/>'
    return (f'<clipPath id="{uid}r"><path d="{ROOF}"/></clipPath>'
            f'<path d="{ROOF}" fill="{INK}"/><rect x="78" y="19" width="84" height="9" rx="4" fill="{INK}"/><circle cx="80" cy="22" r="7" fill="{INK}"/><circle cx="160" cy="22" r="7" fill="{INK}"/>'
            f'<g clip-path="url(#{uid}r)">{strips}<g stroke="{O}" stroke-width="{w}" opacity=".85">{lines}'
            f'{f"""<line x1="14" y1="{EAVE}" x2="226" y2="{EAVE}" stroke-width="{1.4 if detail == "full" else 2.4}"/>""" if fine else ""}</g></g>')


N = 13
TP, TT = _lin(130, 270, N), _lin(153, 247, N)       # pads along the top and bottom, and where their wires meet the die
LP, LT = _lin(231, 290, 7), _lin(236, 285, 7)       # the same down the sides
YC = 260.5


def chip_full() -> str:
    st = f'stroke="{INK}" stroke-linecap="round" stroke-linejoin="round" fill="none"'
    o = f'<g {st}><rect x="114" y="211" width="172" height="98" rx="4" stroke-width="2.8"/>'
    pads = "".join(f'<rect x="{_f(x - 3)}" y="214" width="6" height="6"/><rect x="{_f(x - 3)}" y="300" width="6" height="6"/>' for x in TP)
    pads += "".join(f'<rect x="118" y="{_f(y - 3)}" width="6" height="6"/><rect x="276" y="{_f(y - 3)}" width="6" height="6"/>' for y in LP)
    o += f'<g fill="{INK}" stroke="none">{pads}</g>'
    w = "".join(f"M{_f(TP[k])} 220L{_f(TT[k])} 229M{_f(TP[k])} 300L{_f(TT[k])} 292" for k in range(N))
    w += "".join(f"M124 {_f(LP[k])}L147 {_f(LT[k])}M276 {_f(LP[k])}L253 {_f(LT[k])}" for k in range(7))
    o += f'<path d="{w}" stroke-width="2.4"/>'
    o += '<rect x="147" y="229" width="106" height="63" rx="3" stroke-width="3.4"/><rect x="152" y="234" width="96" height="53" stroke-width="1.8"/>'
    o += f'<path d="M200 229V250M200 271V292M147 {YC}H184M216 {YC}H253" stroke-width="2.6"/>'
    o += f'<rect x="184" y="250" width="32" height="21" stroke-width="2.4"/><rect x="192" y="256" width="16" height="9" fill="{INK}" stroke="none"/>'
    blk, hatch = "", ""
    for bx, by in ((156, 238), (220, 238), (156, 267), (220, 267)):
        blk += f'<rect x="{bx}" y="{by}" width="24" height="16"/>'
        hatch += "".join(f"M{bx + 2} {_f(by + 3 + r * 3.6)}H{bx + 22}" for r in range(4))
    o += f'<g fill="{INK}" stroke="none">{blk}</g><path d="{hatch}" stroke="{O}" stroke-width="1.3"/>'
    cols = ""
    for x, y2 in ((184, 253), (188, 249), (192, 253), (196, 246)):
        for xx in (x, 400 - x):
            cols += f"M{xx} 238V{y2}M{xx} {_f(2 * YC - 238)}V{_f(2 * YC - y2)}"
    o += f'<path d="{cols}" stroke-width="2.2"/>'
    o += '<path d="M158 257H176M242 257H224M158 264H176M242 264H224" stroke-width="2.4"/></g>'
    return o


def beams_full(animate: bool) -> str:
    R = [("M200 220V252", 1.9, -.3), ("M200 270V300", 1.9, -1.1), (f"M125 {YC}H184", 2.1, -.7), (f"M216 {YC}H275", 2.0, -1.5)]
    for k, dl, rev in ((1, -.2, 0), (3, -.9, 1), (5, -1.4, 0), (8, -.5, 1), (10, -1.1, 0), (11, 0, 1)):
        a, b = f"{_f(TP[k])} 220", f"{_f(TT[k])} 229"
        R.append((f"M{b}L{a}" if rev else f"M{a}L{b}", 1.3 + .1 * k % .7, dl))
    for k, dl, rev in ((0, -.6, 1), (2, -1.3, 0), (4, -.1, 1), (7, -.8, 0), (9, -1.6, 1), (12, -.4, 0)):
        a, b = f"{_f(TP[k])} 300", f"{_f(TT[k])} 292"
        R.append((f"M{b}L{a}" if rev else f"M{a}L{b}", 1.4 + .1 * k % .6, dl))
    for k, dl, rev in ((1, -.3, 0), (5, -1.0, 1)):
        R.append((f"M147 {_f(LT[k])}L124 {_f(LP[k])}" if rev else f"M124 {_f(LP[k])}L147 {_f(LT[k])}", 1.2, dl))
    for k, dl, rev in ((2, -.5, 1), (4, -.9, 0)):
        R.append((f"M253 {_f(LT[k])}L276 {_f(LP[k])}" if rev else f"M276 {_f(LP[k])}L253 {_f(LT[k])}", 1.25, dl))
    return _beams(R, [("M152 234H248V287H152Z", 3.6, -.5), ("M184 250H216V271H184Z", 2.2, -.9)], animate)


def chip_small() -> str:
    """Plainer: frame, die, core, and a few thick pad ticks and wires that still show at 28 pixels."""
    o = f'<g stroke="{INK}" stroke-linecap="round" stroke-linejoin="round" fill="none">'
    o += '<rect x="117" y="214" width="166" height="92" rx="8" stroke-width="9"/>'
    o += '<rect x="157" y="238" width="86" height="44" rx="5" stroke-width="10"/>'
    o += f'<rect x="184" y="249" width="32" height="22" rx="2" fill="{INK}" stroke="none"/>'
    ticks = ""
    for x in (150, 175, 200, 225, 250):
        ticks += f"M{x} 214V238M{x} 306V282"
    for y in (250, 271):
        ticks += f"M117 {y}H157M283 {y}H243"
    o += f'<path d="{ticks}" stroke-width="9"/></g>'
    return o


def beams_small(animate: bool) -> str:
    R = [("M200 214V249", 1.9, -.3), ("M200 271V306", 1.9, -1.1), ("M117 260.5H184", 2.1, -.7), ("M216 260.5H283", 2.0, -1.5),
         ("M150 214V238", 1.4, -.2), ("M250 306V282", 1.5, -.8), ("M225 214V238", 1.6, -1.2), ("M175 306V282", 1.3, -.5)]
    return _beams(R, [("M157 238H243V282H157Z", 3.2, -.6)], animate, small=True)


def _beams(R, loops, animate: bool, small: bool = False) -> str:
    out = ""
    for i, (d, dur, dl) in enumerate(R):
        st = f' style="animation-duration:{_f(dur)}s;animation-delay:{dl}s"' if animate else f' style="stroke-dashoffset:{-20 - (i * 29) % 70}"'
        out += f'<path class="halo d14" pathLength="100"{st} d="{d}"/><path class="beam d14" pathLength="100"{st} d="{d}"/>'
    for i, (d, dur, dl) in enumerate(loops):
        st = f' style="animation-name:flow18;animation-duration:{_f(dur)}s;animation-delay:{dl}s"' if animate else f' style="stroke-dashoffset:{-10 - i * 40}"'
        out += f'<path class="halo d18" pathLength="100"{st} d="{d}"/><path class="beam d18" pathLength="100"{st} d="{d}"/>'
    return out


# ---- a whole tile -----------------------------------------------------------------------------------------------------------

def tile(uid: str, detail: str = "full", animate: bool = True, ring: str = "", size: int | None = None, stamp: bool = False, css: bool = False, label: str = "Yado One", rx: int = 96, word: bool = False) -> str:
    """One SVG, 400 x 400 inside. `uid` keeps clip-path names apart when many are on one page. `ring` adds a coloured edge (the VPN app). `css` puts the beam and
    wave rules inside the picture (for a page that is not the program's own); `stamp` adds the rough printed edge (large pictures only)."""
    sz = f' width="{size}" height="{size}"' if size else ""
    defs = ""
    if stamp:
        defs = ('<defs><filter id="yado-ink" x="-5%" y="-5%" width="110%" height="110%"><feTurbulence type="fractalNoise" baseFrequency="0.9" numOctaves="2" seed="3" result="n"/>'
                '<feDisplacementMap in="SourceGraphic" in2="n" scale="2.2" xChannelSelector="R" yChannelSelector="G"/></filter>'
                '<filter id="yado-ink2" x="-5%" y="-5%" width="110%" height="110%"><feTurbulence type="fractalNoise" baseFrequency="0.9" numOctaves="2" seed="3" result="n"/>'
                '<feDisplacementMap in="SourceGraphic" in2="n" scale="1.4" xChannelSelector="R" yChannelSelector="G"/></filter></defs>')
    f1, f2 = (' filter="url(#yado-ink)"', ' filter="url(#yado-ink2)"') if stamp else ("", "")
    body_chip = chip_full() if detail == "full" else chip_small()      # "small" and "tight" use the plain, bold chip
    posts = ('<rect x="100" y="205" width="11" height="112"/><rect x="289" y="205" width="11" height="112"/><rect x="76" y="314" width="248" height="9" rx="4"/>' if detail == "full"
             else '<rect x="96" y="205" width="18" height="112"/><rect x="286" y="205" width="18" height="112"/><rect x="70" y="312" width="260" height="14" rx="6"/>')
    beams = beams_full(animate) if detail == "full" else beams_small(animate)
    zoom = ' transform="translate(200 220) scale(1.22) translate(-200 -220)"' if detail == "small" else ' transform="translate(200 220) scale(1.2) translate(-200 -220)"' if detail == "tight" else ""
    text = ""
    if word and detail == "full":     # the house moves up and gets a little smaller; the name goes under it in black: "Yado One", and "ONE" spread to the same width beneath
        k = LOCK["width"] / (WORD_BOX[2] - WORD_BOX[0])
        one_base = LOCK["bottom"]
        yado_base = one_base - 630 * k - LOCK["gap"] * k
        sc = (yado_base + WORD_BOX[1] * k - 22 - LOCK["top"]) / 207          # the house is 207 units tall (from the top of the roof to the base)
        zoom = f' transform="translate(200 {LOCK["top"]}) scale({sc:.4f}) translate(-200 -116)"'
        tx = 200 - (WORD_BOX[0] + WORD_BOX[2]) / 2 * k
        text = (f'<g{f2}><path class="word" transform="translate({_f(tx)} {_f(yado_base)}) scale({k:.4f})" d="{WORD_D}" fill="{INK}"/>'
                f'<path class="word one" transform="translate({_f(tx)} {_f(one_base)}) scale({k:.4f})" d="{ONE_D}" fill="{INK}"/></g>')
    edge = f'<rect x="9" y="9" width="382" height="382" rx="88" fill="none" stroke="{ring}" stroke-width="18"/>' if ring else ""
    style = f"<style>{RULES}</style>" if css else ""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" class="mark" viewBox="0 0 400 400"{sz} role="img" aria-label="{label}">{style}{defs}<rect width="400" height="400" rx="{rx}" fill="{O}"/>'
            f'<g{zoom}><g{f1}><g transform="translate(50 92) scale(1.25)">{roof(uid, detail, animate)}</g></g>'
            f'<g{f2} fill="{INK}">{posts}{body_chip}</g><g>{beams}</g></g>{text}{edge}</svg>')


RULES = (f".mark .st{{fill:{INK};animation:ywave {CYCLE:g}s step-end infinite}}"
         # one triangle at a time and no fade: each is orange for exactly one step of `gap` (STEP, of the CYCLE seconds of a round), and goes black at the instant the next one lights
         f"@keyframes ywave{{0%{{fill:{O}}}{STEP / CYCLE * 100 - .005:.2f}%{{fill:{INK}}}100%{{fill:{INK}}}}}"
         f"@keyframes ywave2{{0%{{fill:{O}}}{STEP / CYCLE * 200 - .005:.2f}%{{fill:{INK}}}100%{{fill:{INK}}}}}.mark.small .st{{animation-name:ywave2}}"     # the small logo has fewer triangles, so each has two steps
         f".mark .bl{{fill:{INK};animation:yshim {CYCLE:g}s linear infinite}}@keyframes yshim{{0%{{fill:{INK}}}1.2%{{fill:{O}}}2.5%{{fill:{O}}}4%{{fill:{INK}}}100%{{fill:{INK}}}}}"
         f".mark .beam,.mark .halo{{fill:none;stroke:{O};stroke-linecap:round;animation-name:yflow;animation-timing-function:linear;animation-iteration-count:infinite}}"
         ".mark .beam{stroke-width:1.9}.mark .halo{stroke-width:3.6;opacity:.55}.mark .d14{stroke-dasharray:20 80}.mark .d18{stroke-dasharray:24 76}"
         "@keyframes yflow{from{stroke-dashoffset:20}to{stroke-dashoffset:-80}}@keyframes flow18{from{stroke-dashoffset:24}to{stroke-dashoffset:-76}}")


def favicon_uri() -> str:
    """The browser tab icon: the small tile, still, with the few rules its beams need written inside it (a tab icon has no page stylesheet)."""
    svg = tile("fav", "small", animate=False).replace(' class="mark"', "").replace(' role="img" aria-label="Yado One"', "")
    rules = ("<style>.beam,.halo{fill:none;stroke:" + O + ";stroke-linecap:round}.beam{stroke-width:9}.halo{stroke-width:16;opacity:.5}"
             ".d14{stroke-dasharray:20 80}.d18{stroke-dasharray:24 76}</style>")
    svg = svg.replace('<rect width="400"', rules + '<rect width="400"', 1).replace('"', "'")
    return "data:image/svg+xml," + urllib.parse.quote(svg, safe="/:=' ,;()")


# ---- the files that hold the logo --------------------------------------------------------------------------------------------

def icons() -> list[str]:
    """The pictures that are files: the two phone-app icons (192 x 192, rounded corners clear; the VPN app has a teal edge so the two can be told apart), the
    browser tab icon as a small PNG for browsers that do not draw SVG icons, and the icon for a phone's home screen (square, the phone rounds it).
    Needs Playwright with Chromium and Pillow; each is drawn four times larger and shrunk, so the stamped edge stays clean."""
    import io
    from PIL import Image
    from playwright.sync_api import sync_playwright
    done = []
    jobs = [(ROOT / "android/res/drawable/ic_launcher.png", 192, dict(detail="full", stamp=True, word=True)),
            (ROOT / "android/vpn/res/drawable/ic_launcher.png", 192, dict(detail="full", stamp=True, ring=TEAL, word=True)),
            (ROOT / "vmos/static/img/favicon-32.png", 32, dict(detail="small")),
            (ROOT / "vmos/static/img/apple-touch-icon.png", 180, dict(detail="full", stamp=True, rx=0)),
            (ROOT / "vmos/static/img/app-192.png", 192, dict(detail="full", stamp=True, word=True)),             # "Install as an app" in Edge or Chrome (vmos/api.py: /manifest.webmanifest)
            (ROOT / "vmos/static/img/app-512.png", 512, dict(detail="full", stamp=True, word=True)),
            (ROOT / "vmos/desktopapp/app/icon.png", 512, dict(detail="full", stamp=True, word=True)),            # the desktop apps (Windows, Ubuntu)
            (ROOT / "vmos/desktopapp/linux/icon-128.png", 128, dict(detail="full", stamp=True, word=True)),
            (ROOT / "vmos/desktopapp/linux/icon-48.png", 48, dict(detail="small"))]
    with sync_playwright() as pw:
        b = pw.chromium.launch()
        for path, px, kw in jobs:
            big = px * 4 if px >= 100 else 512
            pg = b.new_page(viewport={"width": big, "height": big}, device_scale_factor=1)
            pg.set_content(f"<!doctype html><style>html,body{{margin:0;background:transparent}}{RULES}</style>" + tile("ic", animate=False, size=big, **kw))
            png = pg.screenshot(omit_background=True, clip={"x": 0, "y": 0, "width": big, "height": big})
            pg.close()
            im = Image.open(io.BytesIO(png)).convert("RGBA").resize((px, px), Image.LANCZOS)
            buf = io.BytesIO(); im.save(buf, "PNG")
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists() or path.read_bytes() != buf.getvalue():
                path.write_bytes(buf.getvalue()); done.append(str(path.relative_to(ROOT)))
        b.close()
    ico = ROOT / "vmos/desktopapp/app/icon.ico"                  # Windows wants one file holding several sizes
    big = Image.open(ROOT / "vmos/desktopapp/app/icon.png").convert("RGBA")
    buf = io.BytesIO(); big.save(buf, "ICO", sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    if not ico.exists() or ico.read_bytes() != buf.getvalue():
        ico.write_bytes(buf.getvalue()); done.append(str(ico.relative_to(ROOT)))
    return done


def head_links() -> str:
    """The lines that give a page its tab icon: the drawn one, a small PNG for browsers that cannot draw it, the home-screen icon, and the manifest that lets a browser install the page as an app."""
    return (f'<link rel="icon" href="{favicon_uri()}">\n<link rel="icon" type="image/png" sizes="32x32" href="/static/img/favicon-32.png">\n'
            '<link rel="apple-touch-icon" href="/static/img/apple-touch-icon.png">\n<link rel="manifest" href="/manifest.webmanifest">')


def main(argv: list[str]) -> int:
    check = "--check" in argv
    changed = []

    def put(path: Path, text: str):
        old = path.read_text() if path.exists() else None
        if old != text:
            changed.append(str(path.relative_to(ROOT)))
            if not check:
                path.write_text(text)

    import json
    put(ROOT / "vmos/static/js/logo.js",
        "// GENERATED by tools/logo.py: the Yado One logo as four pictures (small below 48 pixels, full detail, full detail with the name Yado One under the house, and a tight one for the sidebar: the house fills 90% of the tile). Do not edit by hand.\n"
        "// \"@\" in the clip-path names stands for a number that mark() puts in, so many logos can share one page.\n"
        f"export const LOGO_FULL = {json.dumps(tile('@', 'full').replace(' xmlns=\"http://www.w3.org/2000/svg\"', ''))};\n"
        f"export const LOGO_SMALL = {json.dumps(tile('@', 'small').replace(' xmlns=\"http://www.w3.org/2000/svg\"', '').replace('class=\"mark\"', 'class=\"mark small\"'))};\n"
        f"export const LOGO_WORD = {json.dumps(tile('@', 'full', word=True).replace(' xmlns=\"http://www.w3.org/2000/svg\"', ''))};\n"
        f"export const LOGO_TIGHT = {json.dumps(tile('@', 'tight').replace(' xmlns=\"http://www.w3.org/2000/svg\"', '').replace('class=\"mark\"', 'class=\"mark small\"'))};\n")
    css = ROOT / "vmos/static/css/app.css"
    t = css.read_text()
    block = "/*logo*/" + RULES + ".mark.small .beam{stroke-width:9}.mark.small .halo{stroke-width:16}.mark.still .st,.mark.still .bl,.mark.still .beam,.mark.still .halo{animation:none}.mark.still .beam,.mark.still .halo{display:none}/*end logo*/"
    if "/*logo*/" in t:
        t = re.sub(r"/\*logo\*/.*?/\*end logo\*/", lambda m: block, t, count=1, flags=re.S)
    else:
        t = re.sub(r"\.mark rect\{transition[^\n]*\n", lambda m: block + "\n", t, count=1)
    put(css, t)
    sh = ROOT / "docs/START-HERE.html"
    t = sh.read_text()
    hero = "<!--logo-->" + tile("sh", "full", animate=True, css=True, stamp=True, word=True, label="Yado One: an old Japanese roof over a computer chip").replace(' class="mark"', ' class="mark"') + "<!--end logo-->"
    if "<!--logo-->" in t:
        t = re.sub(r"<!--logo-->.*?<!--end logo-->", lambda m: hero, t, count=1, flags=re.S)
    else:
        t = re.sub(r'<svg viewBox="0 0 156 156".*?</svg>', lambda m: hero, t, count=1, flags=re.S)
    put(sh, t)
    for name in ("index.html", "portal.html"):
        p = ROOT / "vmos/static" / name
        t = p.read_text()
        n = re.sub(r'<link rel="icon" href="[^"]*">(\n<link rel="icon" type="image/png"[^\n]*>\n<link rel="apple-touch-icon"[^\n]*>(\n<link rel="manifest"[^\n]*>)?)?', lambda m: head_links(), t, count=1)
        put(p, n)
    if "--icons" in argv:
        changed += icons()
    print(("out of date: " if check and changed else "written: " if changed else "up to date") + ", ".join(changed))
    return 1 if (check and changed) else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
