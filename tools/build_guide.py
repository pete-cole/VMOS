#!/usr/bin/env python3
"""Build the Yado One How-To Guide that the web app links to.

Sources:  tools/guide/src/NN-slug.md   (one file per page or function of the site)
Output:   vmos/static/guide/           (committed, so the installer ships it as is)
            index.html                 the start page and contents
            <slug>.html                one standalone page per topic (opens in a new tab from the app)
            img/*.jpg                  screenshots, scaled down
            Yado-One-How-To-Guide.pdf      the whole guide in one file (the "Download" link)

Usage:
    python tools/build_guide.py                    # pages and PDF from the sources and the images already in place
    python tools/build_guide.py --no-pdf           # pages only (fast)
    python tools/build_guide.py --shots DIR        # first convert DIR/*.png into img/*.jpg
    python tools/build_guide.py --check            # only verify sources and links; write nothing

The pages use only inline CSS and same-origin images, because the server sends a strict
Content-Security-Policy (no outside scripts, fonts or styles). The PDF needs Chromium through
Playwright; everything else needs only the "markdown" package (and Pillow for --shots).

Source file format: a small header, a blank line, then Markdown.

    title: Zones
    group: Share & network
    lead: One sentence under the title.

    ## Heading ...
    ![Caption](shot:32-zones)        a screenshot (img/32-zones.jpg)
    [Access rules](topic:net-rules)  a link to another topic
    !!! tip "Title"                  a call-out box (note, tip, warning)
"""
from __future__ import annotations

import argparse
import html
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import logo  # noqa: E402  (tools/logo.py: the tab icon every page of the program shows)

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "tools" / "guide" / "src"
OUT = ROOT / "vmos" / "static" / "guide"
IMG = OUT / "img"
PDF_NAME = "Yado-One-How-To-Guide.pdf"

sys.path.insert(0, str(ROOT))
try:
    from vmos import __version__ as VERSION
except Exception:  # pragma: no cover
    VERSION = ""

GROUPS = ["Start", "Everyday", "People and access", "Share & network", "Security and Vulnerabilities", "System and help", "Testing"]


# ----------------------------------------------------------------------------------------------- sources
class Topic:
    def __init__(self, path: Path):
        self.path = path
        m = re.match(r"^(\d+)-(.+)\.md$", path.name)
        if not m:
            raise SystemExit(f"{path.name}: file names look like 12-some-slug.md")
        self.order, self.slug = int(m.group(1)), m.group(2)
        raw = path.read_text(encoding="utf-8")
        head, _, body = raw.partition("\n\n")
        meta = {}
        for line in head.splitlines():
            k, _, v = line.partition(":")
            meta[k.strip().lower()] = v.strip()
        for need in ("title", "group", "lead"):
            if not meta.get(need):
                raise SystemExit(f"{path.name}: missing '{need}:' in the header")
        if meta["group"] not in GROUPS:
            raise SystemExit(f"{path.name}: group must be one of {GROUPS}")
        self.title, self.group, self.lead = meta["title"], meta["group"], meta["lead"]
        self.body = body.strip() + "\n"
        self.html = ""


def load_topics() -> list[Topic]:
    topics = sorted((Topic(p) for p in SRC.glob("*.md")), key=lambda t: t.order)
    slugs = [t.slug for t in topics]
    dup = {s for s in slugs if slugs.count(s) > 1}
    if dup:
        raise SystemExit(f"duplicate topic names: {sorted(dup)}")
    if "index" not in slugs:
        raise SystemExit("there must be a topic called index (00-index.md)")
    return topics


# ----------------------------------------------------------------------------------------------- rendering
# The Directory's animated tour. On a page it is drawn by vmos/static/js/dirtour.js (the one script a guide page may load: it is the program's own file, which the server's
# Content-Security-Policy allows); the list inside is what a reader without scripts, and the printed PDF, sees.
TOUR_STEPS = [
    ("Set it up", ["Check: Yado One looks at memory, disk, the private network and the always-on directory service.", "Name: choose the domain, for example lab.local.", "Network: tick the zones whose computers may sign in. The directory server sits alone in its own protected zone with no Internet.",
                   "Security: the safe settings are already on.", "Password: let Yado One make the Administrator password and save it in your password manager.", "Create: one button, 10 to 25 minutes the first time.", "Ready: “Your Active Directory service is ready”, with the exact commands for your computers."]),
    ("Connect computers", ["Windows PC or Server: Add-Computer in PowerShell, then sign in as SHORTNAME\\username.", "Linux: run the ready-made script with bash.", "Mac: one Terminal command (dsconfigad), plus one setting for a .local domain."]),
    ("Run it", ["Dashboard: status, alerts, people, computers, last self-test.", "People and groups: add, disable, reset passwords. Each change asks for your admin password.", "Computers: see who joined, remove retired ones.", "Watching for flaws: automatic fixes with a restore point first, and Pause access when no fix exists.",
                "Restore points: daily, before updates, and on demand.", "Locks and restarts: it keeps running; after a server shutdown it starts by itself at your first unlock; only your admin password switches it off."]),
]


def _tour_list() -> str:
    return "".join(f"<h3>{html.escape(part)}</h3><ol>" + "".join(f"<li>{html.escape(x)}</li>" for x in items) + "</ol>" for part, items in TOUR_STEPS)


TOUR_PAGE = f'<div class="gtour" data-vmos-tour><div class="gtour-fallback"><p><b>The tour in short</b> (the animated version needs scripts, which your browser is not running here):</p>{_tour_list()}</div></div>'
TOUR_PDF = f'<div class="gtour"><p><b>The tour in short.</b> The animated version is on this page in Yado One itself.</p>{_tour_list()}</div>'


def render_markdown(topic: Topic, known: set[str], mode: str) -> str:
    """mode 'page' links topics as slug.html; mode 'pdf' links them as #slug (one combined document)."""
    import markdown

    problems: list[str] = []

    def fig(m):
        alt, name = m.group(1), m.group(2)
        if not (IMG / f"{name}.jpg").exists():
            problems.append(f"missing screenshot {name}")
        src = f"img/{name}.jpg"
        return f'<figure><img src="{src}" alt="{html.escape(alt, quote=True)}" loading="lazy"><figcaption>{html.escape(alt)}</figcaption></figure>'

    text = re.sub(r"!\[([^\]]*)\]\(shot:([\w-]+)\)", lambda m: "\n\n@@FIG@@" + fig(m) + "@@/FIG@@\n\n", topic.body)

    def link(m):
        label, slug = m.group(1), m.group(2)
        if slug not in known:
            problems.append(f"link to unknown topic {slug}")
        return f"[{label}]({'#' + slug if mode == 'pdf' else ('index.html' if slug == 'index' else slug + '.html')})"

    text = re.sub(r"\[([^\]]+)\]\(topic:([\w-]+)\)", link, text)
    text = re.sub(r"^\[\[tour\]\]\s*$", "\n@@TOUR@@\n", text, flags=re.M)        # the animated tour of the Directory (tools: vmos/static/js/dirtour.js)
    md = markdown.Markdown(extensions=["tables", "fenced_code", "sane_lists", "admonition", "attr_list"], output_format="html")
    out = md.convert(text)
    out = re.sub(r"<p>@@FIG@@(.*?)@@/FIG@@</p>", r"\1", out, flags=re.S)
    out = out.replace("<p>@@TOUR@@</p>", TOUR_PDF if mode == "pdf" else TOUR_PAGE)
    if problems:
        raise SystemExit(f"{topic.path.name}: " + "; ".join(sorted(set(problems))))
    if "@@" in out:
        raise SystemExit(f"{topic.path.name}: a picture line is mixed into other text; put each picture on its own line")
    if mode == "pdf":
        out = out.replace(' loading="lazy"', "")        # a printed page must have every picture loaded
    return out


CSS = """
:root{--bg:#f6f7f9;--card:#fff;--text:#1d2430;--muted:#5a6678;--line:#dfe3ea;--brand:#2f5fd0;--brand2:#e8eefc;--ok:#1d7a46;--warn:#9a5b00;--warnbg:#fff4de;--bad:#b3261e;--badbg:#fde8e6;--tipbg:#e7f5ec;--code:#eef1f6}
@media (prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1a2029;--text:#e6e9ef;--muted:#9aa5b6;--line:#2b3441;--brand:#8fb0ff;--brand2:#202b45;--ok:#6fd39b;--warn:#f0b35a;--warnbg:#3a2d12;--bad:#ff9c93;--badbg:#3d1c1a;--tipbg:#16301f;--code:#222a36}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--brand)}
header.gtop{position:sticky;top:0;z-index:5;background:var(--card);border-bottom:1px solid var(--line);display:flex;align-items:center;gap:12px;padding:10px 20px;min-height:56px}
header.gtop .brand{font-weight:700;color:var(--text);text-decoration:none;font-size:17px;white-space:nowrap}
header.gtop .sp{flex:1}
.gbtn{display:inline-flex;align-items:center;gap:8px;padding:8px 14px;border-radius:10px;border:1px solid var(--line);background:var(--card);color:var(--text);text-decoration:none;font-size:14px;font-weight:600;white-space:nowrap}
.gbtn.primary{background:var(--brand);border-color:var(--brand);color:#fff}
.gbtn:hover{filter:brightness(.96)}
.wrap{display:flex;gap:28px;max-width:1180px;margin:0 auto;padding:24px 20px 60px}
nav.gnav{flex:0 0 250px;position:sticky;top:76px;align-self:flex-start;max-height:calc(100vh - 96px);overflow:auto;font-size:14px}
nav.gnav h4{margin:18px 0 6px;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
nav.gnav h4:first-child{margin-top:0}
nav.gnav a{display:block;padding:5px 10px;border-radius:8px;color:var(--text);text-decoration:none}
nav.gnav a:hover{background:var(--brand2)}
nav.gnav a.on{background:var(--brand2);color:var(--brand);font-weight:700}
details.gnavm{display:none}
main{flex:1;min-width:0;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:30px 36px}
main h1{margin:0 0 6px;font-size:30px;line-height:1.2}
main p.lead{margin:0 0 22px;font-size:18px;color:var(--muted)}
main .crumb{font-size:13px;color:var(--muted);margin-bottom:10px}
main h2{margin:34px 0 10px;font-size:22px;padding-top:6px;border-top:1px solid var(--line)}
main h2:first-of-type{border-top:0;margin-top:20px}
main h3{margin:24px 0 6px;font-size:18px}
main ol{padding-left:0;counter-reset:step;list-style:none}
main ol>li{counter-increment:step;position:relative;padding:4px 0 8px 44px;min-height:34px}
main ol>li::before{content:counter(step);position:absolute;left:0;top:2px;width:28px;height:28px;border-radius:50%;background:var(--brand);color:#fff;font-weight:700;font-size:14px;display:grid;place-items:center}
main ol ol{margin-top:6px}
main ul{padding-left:22px}
main li{margin:3px 0}
main code{background:var(--code);padding:1px 6px;border-radius:6px;font:0.9em ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
main pre{background:var(--code);padding:12px 14px;border-radius:10px;overflow:auto}
main pre code{padding:0;background:none}
main table{border-collapse:collapse;width:100%;margin:12px 0;font-size:15px;display:block;overflow-x:auto}
main th,main td{border:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}
main th{background:var(--brand2)}
main figure{margin:16px 0;text-align:center}
main figure img{max-width:100%;height:auto;border:1px solid var(--line);border-radius:10px;box-shadow:0 2px 10px rgba(0,0,0,.08)}
main figcaption{font-size:13px;color:var(--muted);margin-top:6px}
.admonition{border-left:4px solid var(--brand);background:var(--brand2);border-radius:10px;padding:10px 16px;margin:16px 0}
.admonition p{margin:6px 0}
.admonition-title{font-weight:700;margin:0 0 2px!important}
.admonition.tip{border-color:var(--ok);background:var(--tipbg)}
.admonition.warning{border-color:var(--warn);background:var(--warnbg)}
.admonition.danger{border-color:var(--bad);background:var(--badbg)}
.gtour{margin:18px 0}.gtour h3{margin:14px 0 4px;font-size:16px}.gtour ol{margin:4px 0 0}
.pn{display:flex;gap:12px;justify-content:space-between;margin-top:34px;padding-top:18px;border-top:1px solid var(--line)}
.pn a{flex:1;border:1px solid var(--line);border-radius:12px;padding:10px 14px;text-decoration:none;color:var(--text)}
.pn a small{display:block;color:var(--muted);font-size:12px}
.pn a.next{text-align:right}
.toc{columns:2;column-gap:28px;padding:0;list-style:none}
.toc li{break-inside:avoid;margin:0 0 4px;padding:0}
.toc li::before{display:none}
.toc h3{margin-top:14px}
footer.gfoot{max-width:1180px;margin:0 auto;padding:0 20px 40px;color:var(--muted);font-size:13px}
@media (max-width:900px){
 .wrap{display:block;padding:14px 12px 40px}
 nav.gnav{display:none}
 details.gnavm{display:block;margin-bottom:14px;border:1px solid var(--line);border-radius:12px;background:var(--card);padding:2px 12px;font-size:15px}
 details.gnavm summary{cursor:pointer;font-weight:700;padding:12px 2px}
 details.gnavm nav{padding-bottom:10px}
 details.gnavm h4{margin:14px 0 4px;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
 details.gnavm a{display:block;padding:7px 8px;border-radius:8px;color:var(--text);text-decoration:none}
 details.gnavm a.on{background:var(--brand2);color:var(--brand);font-weight:700}
 main{padding:20px 16px;border-radius:12px}
 main h1{font-size:25px}
 .toc{columns:1}
 header.gtop{padding:8px 12px}
 .gbtn .t{display:none}
 .gbtn.primary .t{display:inline}
}
"""

PRINT_CSS = """
@page{size:A4;margin:16mm 14mm 18mm}
@media print{
 body{background:#fff;color:#111;font-size:11pt}
 header.gtop,nav.gnav,.pn,footer.gfoot,.noprint{display:none!important}
 .wrap{display:block;padding:0;max-width:none}
 main{border:0;padding:0;border-radius:0;background:#fff}
 section.topic{break-before:page}
 section.topic:first-of-type{break-before:auto}
 main figure{break-inside:avoid;margin:10px 0}
 main figure img{max-height:105mm;width:auto;max-width:100%;box-shadow:none}
 main h2,main h3{break-after:avoid}
 main table,.admonition{break-inside:avoid}
}
"""


def nav_label(t: Topic) -> str:
    """The short name shown in the contents ("Zones" rather than "Share & network: Zones"): the group heading already says where it belongs."""
    return re.sub(r"^(Share & network|Security): ", "", t.title)


def nav_html(topics: list[Topic], current: str | None) -> str:
    """The contents: a column down the left on a wide screen, and a closed box above the page on a narrow one (no scripts are allowed, so both are in the page)."""
    parts = []
    for g in GROUPS:
        items = [t for t in topics if t.group == g]
        if not items:
            continue
        parts.append(f"<h4>{html.escape(g)}</h4>")
        for t in items:
            href = "index.html" if t.slug == "index" else f"{t.slug}.html"
            on = ' class="on" aria-current="page"' if t.slug == current else ""
            parts.append(f'<a href="{href}"{on}>{html.escape(nav_label(t))}</a>')
    body = "".join(parts)
    return f'<nav class="gnav" aria-label="Guide contents">{body}</nav><details class="gnavm"><summary>Contents</summary><nav aria-label="Guide contents">{body}</nav></details>'


TOUR_SCRIPT = '<script type="module" src="/static/js/dirtour.js"></script>\n'


def page_html(topics: list[Topic], t: Topic) -> str:
    i = topics.index(t)
    prev_t = topics[i - 1] if i > 0 else None
    next_t = topics[i + 1] if i + 1 < len(topics) else None

    def pn(x, cls, label):
        if not x:
            return "<span></span>"
        href = "index.html" if x.slug == "index" else f"{x.slug}.html"
        return f'<a class="{cls}" href="{href}"><small>{label}</small>{html.escape(x.title)}</a>'

    toc = ""
    if t.slug == "index":
        rows = []
        for g in GROUPS:
            items = [x for x in topics if x.group == g and x.slug != "index"]
            if items:
                rows.append(f"<li><h3>{html.escape(g)}</h3></li>")
                rows += [f'<li><a href="{x.slug}.html">{html.escape(x.title)}</a><br><span style="color:var(--muted);font-size:14px">{html.escape(x.lead)}</span></li>' for x in items]
        toc = '<h2>All the pages in this guide</h2><ul class="toc">' + "".join(rows) + "</ul>"
    crumb = "" if t.slug == "index" else f'<div class="crumb">{html.escape(t.group)}</div>'
    body = f"{crumb}<h1>{html.escape(t.title)}</h1><p class=\"lead\">{html.escape(t.lead)}</p>{t.html}{toc}<div class=\"pn\">{pn(prev_t, 'prev', '← Previous')}{pn(next_t, 'next', 'Next →')}</div>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
{logo.head_links()}
<title>{html.escape(t.title)} · Yado One How-To Guide</title>
<meta name="robots" content="noindex">
<style>{CSS}{PRINT_CSS}</style></head><body>
<header class="gtop"><a class="brand" href="index.html">Yado One How-To Guide</a><span class="sp"></span>
<a class="gbtn" href="{PDF_NAME}" download><span class="t">Download the whole guide (PDF)</span><span aria-hidden="true">⬇</span></a>
<a class="gbtn primary" href="/portal"><span class="t">Open Yado One</span></a></header>
<div class="wrap">{nav_html(topics, t.slug)}<main id="top">{body}</main></div>
{TOUR_SCRIPT if "data-vmos-tour" in t.html else ""}<footer class="gfoot">Yado One {html.escape(VERSION)} · This guide is served by your Yado One server, so it is always the version that matches what you installed.</footer>
</body></html>
"""


def full_html(topics: list[Topic]) -> str:
    sections = []
    for t in topics:
        sections.append(f'<section class="topic" id="{t.slug}"><div class="crumb">{html.escape(t.group)}</div><h1>{html.escape(t.title)}</h1><p class="lead">{html.escape(t.lead)}</p>{t.pdf}</section>')
    toc = []
    for g in GROUPS:
        items = [x for x in topics if x.group == g]
        if items:
            toc.append(f"<li><h3>{html.escape(g)}</h3></li>")
            toc += [f'<li><a href="#{x.slug}">{html.escape(x.title)}</a></li>' for x in items]
    cover = f"""<section class="topic" id="cover"><h1 style="font-size:44px;margin-top:90px">Yado One How-To Guide</h1>
<p class="lead">Every page and function of Yado One, step by step. Version {html.escape(VERSION)}.</p>
<h2>Contents</h2><ul class="toc">{''.join(toc)}</ul>
<p class="lead" style="margin-top:30px">The same pages are available inside Yado One: every screen has a <b>How to use this page</b> link at the top right, and this file can be downloaded again from the <b>Guide</b> button next to it.</p></section>"""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Yado One How-To Guide</title>
{logo.head_links()}
<style>{CSS}{PRINT_CSS}:root{{color-scheme:light}}</style></head><body><div class="wrap"><main>{cover}{''.join(sections)}</main></div></body></html>"""


# ----------------------------------------------------------------------------------------------- images
def convert_shots(src_dir: Path) -> int:
    from PIL import Image

    IMG.mkdir(parents=True, exist_ok=True)
    n = 0
    for p in sorted(src_dir.glob("*.png")):
        im = Image.open(p).convert("RGB")
        if im.width > 1100:
            im = im.resize((1100, round(im.height * 1100 / im.width)), Image.LANCZOS)
        im.save(IMG / f"{p.stem}.jpg", "JPEG", quality=72, optimize=True, progressive=True)
        n += 1
    return n


# ----------------------------------------------------------------------------------------------- main
def make_pdf(topics: list[Topic]) -> None:
    from playwright.sync_api import sync_playwright

    tmp = OUT / "_full.html"
    tmp.write_text(full_html(topics), encoding="utf-8")
    try:
        with sync_playwright() as p:
            b = p.chromium.launch()
            pg = b.new_page()
            pg.goto(tmp.as_uri(), wait_until="load")
            pg.wait_for_function("Array.from(document.images).every(i => i.complete)")
            pg.emulate_media(media="print")
            footer = '<div style="font:9px sans-serif;color:#777;width:100%;text-align:center">Yado One How-To Guide · page <span class="pageNumber"></span> of <span class="totalPages"></span></div>'
            pg.pdf(path=str(OUT / PDF_NAME), format="A4", print_background=True, display_header_footer=True, header_template="<span></span>", footer_template=footer, margin={"top": "16mm", "bottom": "18mm", "left": "14mm", "right": "14mm"})
            b.close()
    finally:
        tmp.unlink(missing_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--no-pdf", action="store_true", help="skip the PDF")
    ap.add_argument("--check", action="store_true", help="verify sources and links only")
    ap.add_argument("--shots", type=Path, help="folder of PNG screenshots to convert into img/*.jpg first")
    a = ap.parse_args()

    if a.shots and not a.check:
        print(f"converted {convert_shots(a.shots)} screenshots")
    topics = load_topics()
    known = {t.slug for t in topics}
    for t in topics:
        t.html = render_markdown(t, known, "page")
        t.pdf = render_markdown(t, known, "pdf")
    if a.check:
        print(f"{len(topics)} topics fine")
        return 0

    OUT.mkdir(parents=True, exist_ok=True)
    keep = {f"{t.slug}.html" for t in topics}
    for old in OUT.glob("*.html"):
        if old.name not in keep:
            old.unlink()
    for t in topics:
        (OUT / f"{t.slug}.html").write_text(page_html(topics, t), encoding="utf-8")
    used = {m for t in topics for m in re.findall(r"shot:([\w-]+)", t.body)}
    for j in IMG.glob("*.jpg"):
        if j.stem not in used:
            j.unlink()
    print(f"{len(topics)} pages, {len(used)} pictures")
    if not a.no_pdf:
        make_pdf(topics)
        print(f"{PDF_NAME}: {(OUT / PDF_NAME).stat().st_size // 1024} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
