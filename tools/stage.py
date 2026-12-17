#!/usr/bin/env python3
"""Publish a PREVIEW of the work done so far to the "staging" branch on GitHub, never to "main".

Claude (or anyone) uses this at the end of a piece of work instead of pushing it live. It

  1. checks that the work is committed and carries on from what is already live (GitHub's "main"),
  2. takes a picture of each page that changed, from a real copy of the program on made-up data,
  3. writes deploy/change.json (what was added or changed, in plain words) and commits it with the pictures,
  4. pushes that to the "staging" branch (only ever "staging": this tool refuses to push anywhere else).

The administrator then runs  cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan  on the server, looks at the Hot Staging Zone, and presses "Push to GitHub" on the Developers
page when satisfied. That publishes exactly the commit pushed here to "main" and updates the live site; the Developers page also keeps the four previous versions to go back to.

    python3 tools/stage.py --title "Clearer Home page" --summary "Home says what to do next." \\
        --change "A new card on Home" --change "The heading is clearer" --page home:"Home" --page machines:"Machines"

    --page ROUTE:TITLE   a screen of the console (the part after #/ in its address), or a path that starts with / (for example /portal). Up to four; each gets a picture.
    --no-push            do everything except pushing (to look at the result first)
    --dry-run            only check, and print what would be written
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
SHOT_MAX = 850 * 1024
TRAILERS = "Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>\nClaude-Session: https://claude.ai/code/session_01YMn1cwNYWZQMsKgrq6VdwL"
BRANCH = "staging"                           # the only branch this tool will ever push to
CLEAN_ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def git(*a, check=True) -> str:
    r = subprocess.run(["git", "-C", str(ROOT), *a], capture_output=True, text=True, env=CLEAN_ENV)
    if check and r.returncode != 0:
        raise SystemExit(f"git {' '.join(a)} failed: {(r.stderr or r.stdout).strip()}")
    return (r.stdout or "").strip()


def slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:40] or "page"


def shoot(pages: list[tuple[str, str]], out_dir: Path) -> list[dict]:
    """A picture of each page, taken from a real copy of the program on made-up data (a throw-away vault, no machines running)."""
    shots = []
    keep = os.environ.get("VMOS_TLS_CERT")
    if any(r.rstrip("/") == "/trust" for r, _ in pages):                                   # the Trust page talks about a certificate: make a throw-away one (as the installer does) for the picture
        tls = tempfile.mkdtemp(prefix="vmos-demo-tls-")
        subprocess.run(["bash", "-c", f". {ROOT}/deploy/cert.sh && make_cert {tls}"], check=True, capture_output=True,
                       env={**os.environ, "VMOS_CERT_HOST": "vmos-demo", "VMOS_CERT_IPS": "192.168.1.50"})
        os.environ["VMOS_TLS_CERT"] = f"{tls}/cert.pem"
    try:
        return _shoot(pages, out_dir, shots)
    finally:
        if keep is None:
            os.environ.pop("VMOS_TLS_CERT", None)
        else:
            os.environ["VMOS_TLS_CERT"] = keep


def _shoot(pages, out_dir, shots):
    from PIL import Image
    from playwright.sync_api import sync_playwright
    from demosite import ADM, VOL, Site
    with Site() as site, sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={"width": 1280, "height": 800}, ignore_https_errors=True, device_scale_factor=1)
        r = ctx.request.post(site.url + "/api/unlock", data=json.dumps({"volume_password": VOL}), headers={"X-VMOS": "1", "Content-Type": "application/json"})
        if r.status != 200:
            raise SystemExit("the demo site would not unlock")
        if any(r == "databases" for r, _ in pages):                                       # the Databases page opens with the admin password: open it for the picture, like a person would
            ctx.request.post(site.url + "/api/db/enter", data=json.dumps({"admin_password": ADM}), headers={"X-VMOS": "1", "Content-Type": "application/json"})
        ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'later'); } catch (e) {}")        # no "Welcome to VMOS" question over the picture
        pg = ctx.new_page()
        for route, title in pages:
            pg.goto(site.url + (route if route.startswith("/") else f"/#/{route}"))
            pg.wait_for_load_state("networkidle")
            pg.wait_for_timeout(900)
            try:                                                                              # pages that read the server first (Performance) are shown with their numbers in
                pg.wait_for_function("!/Reading memory|Collecting the first|Measuring the disk/.test(document.body.innerText)", timeout=5000)
            except Exception:
                pass
            name = slug(route if not route.startswith("/") else route.strip("/") or "home")
            f = out_dir / f"{name}.png"
            pg.screenshot(path=str(f), full_page=True)                                       # the whole page, not only the top of it
            im = Image.open(f).convert("RGB")
            for width in (1280, 1100, 960, 800):                                      # keep the picture small enough to travel with the commit
                if width < im.width:
                    im = im.resize((width, round(im.height * width / im.width)), Image.LANCZOS)
                im.save(f, "PNG", optimize=True)
                if f.stat().st_size <= SHOT_MAX:
                    break
            else:
                im.quantize(128).save(f, "PNG", optimize=True)
            shots.append({"title": title, "route": route.lstrip("/") if route.startswith("/") else route, "shot": f"deploy/previews/{name}.png"})
        b.close()
    return shots


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--title", required=True, help="a short name for this change, in plain words")
    ap.add_argument("--summary", default="", help="one or two sentences: what is different for the person using VMOS")
    ap.add_argument("--change", action="append", default=[], help="one thing added or changed (repeat for each)")
    ap.add_argument("--page", action="append", default=[], help="ROUTE:TITLE of a page to picture (up to four)")
    ap.add_argument("--no-push", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    if not a.change:
        raise SystemExit("Say what changed: give at least one --change.")
    pages = []
    for spec in a.page[:4]:
        route, _, title = spec.partition(":")
        if not re.match(r"^(/[\w/.-]*|[a-z0-9/_-]+)$", route):
            raise SystemExit(f"Not a page: {route!r}")
        pages.append((route, title.strip() or route))

    git("fetch", "--quiet", "--prune", "origin")                                            # --prune: a preview the administrator rejected is deleted on GitHub, and must not linger here
    if git("status", "--porcelain", "--untracked-files=no"):
        raise SystemExit("There are changes that are not committed. Commit them first (with explicit paths), then run this again.")
    main_tip = git("rev-parse", "--verify", "origin/main")
    if subprocess.run(["git", "-C", str(ROOT), "merge-base", "--is-ancestor", main_tip, "HEAD"], env=CLEAN_ENV).returncode != 0:
        raise SystemExit("This work does not carry on from GitHub's main (it moved: for example after a rollback or a publish). Bring it up to date first:  git merge origin/main")
    if git("rev-list", "--count", f"{main_tip}..HEAD") == "0":
        raise SystemExit("Nothing to preview: this is already what is live.")
    cid = "c-" + time.strftime("%Y%m%d-%H%M%S")
    manifest = {"id": cid, "title": a.title.strip()[:120], "summary": a.summary.strip()[:600], "changes": [c.strip()[:300] for c in a.change][:30], "pages": []}
    if a.dry_run:
        print(json.dumps({**manifest, "pages": [{"title": t, "route": r} for r, t in pages]}, indent=1))
        return 0

    prev = ROOT / "deploy" / "previews"
    for old in prev.glob("*.png") if prev.is_dir() else []:                                 # only this change's pictures travel with it
        old.unlink()
    prev.mkdir(parents=True, exist_ok=True)
    if pages:
        manifest["pages"] = shoot(pages, prev)
    (ROOT / "deploy" / "change.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n")
    paths = ["deploy/change.json", *[p["shot"] for p in manifest["pages"]]]
    git("add", "-A", "--", "deploy/change.json", "deploy/previews")
    git("commit", "-q", "-m", f"Preview: {manifest['title']}\n\n{manifest['summary']}\n\n{TRAILERS}", "--", *paths, check=False)
    head = git("rev-parse", "HEAD")
    if a.no_push:
        print(f"Committed {head[:7]}; not pushed (--no-push).")
        return 0
    known = git("rev-parse", "--verify", "--quiet", f"refs/remotes/origin/{BRANCH}", check=False)
    lease = f"--force-with-lease=refs/heads/{BRANCH}:{known}" if known else f"--force-with-lease=refs/heads/{BRANCH}:"
    git("push", "-q", lease, "origin", f"HEAD:refs/heads/{BRANCH}")                         # never "main": the administrator publishes with the Developers page
    print(f"Preview pushed to the {BRANCH} branch ({head[:7]}): {manifest['title']}")
    print("Tell the administrator to press Refresh and then Update the Hot Staging Zone on the Developers page")
    print("(or, if the live site does not have that button yet, or the progress card says the preview needs more, to run:  cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan)")
    print("then look at the Hot Staging Zone, and press Push to GitHub when happy.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
