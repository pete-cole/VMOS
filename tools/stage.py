#!/usr/bin/env python3
"""Publish a PREVIEW of the work done so far to the "staging" branch on GitHub, never to "main".

Claude (or anyone) uses this at the end of a piece of work instead of pushing it live. It

  1. checks that the work is committed and carries on from what is already live (GitHub's "main"),
  2. takes a picture of each page that changed, from a real copy of the program on made-up data,
  3. writes deploy/change.json (what was added or changed, in plain words) and commits it with the pictures,
  4. pushes that to the "staging" branch (only ever "staging": this tool refuses to push anywhere else).

The administrator then runs  cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan  on the server, looks at the Hot Staging Zone, and presses "Publish Live" on the Developers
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


def shoot(pages: list[tuple[str, str]], out_dir: Path, previewer: bool = False) -> list[dict]:
    """A picture of each page, taken from a real copy of the program on made-up data (a throw-away vault, no machines running)."""
    shots = []
    keep = os.environ.get("VMOS_TLS_CERT")
    if any(r.rstrip("/") == "/trust" for r, _ in pages):                                   # the Trust page talks about a certificate: make a throw-away one (as the installer does) for the picture
        tls = tempfile.mkdtemp(prefix="vmos-demo-tls-")
        subprocess.run(["bash", "-c", f". {ROOT}/deploy/cert.sh && make_cert {tls}"], check=True, capture_output=True,
                       env={**os.environ, "VMOS_CERT_HOST": "vmos-demo", "VMOS_CERT_IPS": "192.168.1.50"})
        os.environ["VMOS_TLS_CERT"] = f"{tls}/cert.pem"
    try:
        return _shoot(pages, out_dir, shots, previewer)
    finally:
        if keep is None:
            os.environ.pop("VMOS_TLS_CERT", None)
        else:
            os.environ["VMOS_TLS_CERT"] = keep


def _shoot(pages, out_dir, shots, previewer=False):
    from PIL import Image
    from playwright.sync_api import sync_playwright
    from demosite import VOL, Site
    with Site(templates=True, previewer=previewer) as site, sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={"width": 1280, "height": 800}, ignore_https_errors=True, device_scale_factor=1)
        r = ctx.request.post(site.url + "/api/unlock", data=json.dumps({"volume_password": VOL}), headers={"X-VMOS": "1", "Content-Type": "application/json"})
        if r.status != 200:
            raise SystemExit("the demo site would not unlock")
        ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'later'); } catch (e) {}")        # no "Welcome to VMOS" question over the picture
        pg = ctx.new_page()
        dbsite = dbctx = polsite = polctx = stsite = stctx = smsite = smctx = None
        for route, title in pages:
            where, page = site, pg
            if route == "databases":                                                      # behind the admin password, and only worth a picture once the database server and a sample database exist: made in preview mode
                if dbsite is None:
                    dbsite, dbctx = _databases_site(b, tempfile.mkdtemp(prefix="vmos-demo-db-"))
                where, page = dbsite, dbctx.new_page()
            if route in ("directory-policy", "directory-policy-windows", "directory-terminal", "directory-terminal-ps"):                 # the Policy and Terminal tabs of Directory Services: needs a running (made-up) directory, so it has its own copy in preview mode
                if polsite is None:
                    polsite, polctx = _policy_site(b, tempfile.mkdtemp(prefix="vmos-demo-pol-"))
                where, page = polsite, polctx.new_page()
            if route.startswith("storage"):                                               # the Storage page: made-up drives, so it has its own copy in preview mode
                if stsite is None:
                    stsite, stctx = _storage_site(b, tempfile.mkdtemp(prefix="vmos-demo-stor-"))
                where, page = stsite, stctx.new_page()
            if route in ("smartsecurity", "smartsecurity-normal"):                        # SmartSecurity: example alerts and pictures of normal life, made in preview mode, so it has its own copy
                if smsite is None:
                    smsite, smctx = _smart_site(b, tempfile.mkdtemp(prefix="vmos-demo-smart-"))
                where, page = smsite, smctx.new_page()
            page.goto(where.url + ("/#/smartsec" if route.startswith("smartsecurity") else "/#/directory" if route.startswith(("directory-policy", "directory-terminal")) else "/#/storage" if route.startswith("storage") else "/#/security" if route.startswith("security-") else route if route.startswith("/") else f"/#/{route}"))
            if route.startswith("storage"):
                _storage_tab(page, route)
            if route.startswith("security-"):
                _security_tab(page, route)
            if route == "directory-policy":
                page.wait_for_selector("#pol-dom-select", timeout=15000)
                page.select_option("#pol-dom-select", index=1)                            # the first recommended policy, so the description under the drop-down is in the picture
                page.wait_for_selector("#pol-domain .pol-desc", timeout=5000)
            if route in ("directory-terminal", "directory-terminal-ps"):                  # the Terminal tab: pick a maintenance command, press Send, and show the answer
                page.wait_for_selector(".dir-tab", timeout=15000)
                page.locator(".dir-tab", has_text="Terminal").first.click()
                page.wait_for_selector(".xterm-rows", timeout=15000)
                if route == "directory-terminal-ps":
                    page.get_by_role("tab", name="PowerShell").click()
                page.select_option("select[aria-label^='Maintenance']", index=4)
                page.get_by_role("button", name="Send").click()
                page.locator(".xterm-rows").filter(has_text="→").first.wait_for(timeout=15000)
                page.wait_for_timeout(400)
            if route == "smartsecurity-normal":                                           # "What is normal here": the Behaviour Engine's picture of one machine
                page.wait_for_selector(".ss-m", timeout=15000)
                page.locator(".ss-m").nth(2).get_by_role("button", name="What is normal here").click()
                page.wait_for_selector("dialog[open] .ss-pic", timeout=15000)
            if route == "directory-policy-windows":                                       # "All Windows policies": made-up template files (never Microsoft's), imported the way the page does it, then a search with one setting open
                _windows_policies(page, where)
            # The Performance page's processor grid now polls itself every eighth of a second (see performance.js), on purpose, for as long as the
            # page is open -- so the network there is never idle for "networkidle"'s own 500ms, and waiting for that would simply time out.
            page.wait_for_load_state("load" if route == "performance" else "networkidle")
            page.wait_for_timeout(900)
            try:                                                                              # pages that read the server first (Performance) are shown with their numbers in
                page.wait_for_function("!/Reading memory|Collecting the first|Measuring the disk/.test(document.body.innerText)", timeout=5000)
            except Exception:
                pass
            if page is not pg:                                                                # this copy runs in preview mode: its diagonal PREVIEW lettering would hide the page in the picture (the page's own "Preview" label stays)
                page.evaluate("for (const id of ['vmos-preview-mark', 'vmos-preview-badge', 'vmos-preview-css']) { const e = document.getElementById(id); if (e) e.remove(); }")
            name = slug(route if not route.startswith("/") else route.strip("/") or "home")
            f = out_dir / f"{name}.png"
            page.screenshot(path=str(f), full_page=route != "smartsecurity-normal")           # the whole page, not only the top of it (a window opened over the page is taken as it is seen)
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
            if page is not pg:
                page.close()
        if dbsite is not None:
            dbsite.stop()
        if polsite is not None:
            polsite.stop()
        if stsite is not None:
            stsite.stop()
        if smsite is not None:
            smsite.stop()
        b.close()
    return shots


def _windows_policies(page, where):
    """Fills the studio's *All Windows policies* side with made-up template files and opens one setting, so the picture shows what the administrator will get."""
    import base64
    sys.path.insert(0, str(ROOT / "tests"))
    from admx_fixtures import make_zip
    from demosite import ADM
    r = page.context.request.post(where.url + "/api/directory/policies/templates/import", headers={"X-VMOS": "1", "Content-Type": "application/json"},
                                  data=json.dumps({"admin_password": ADM, "file": base64.b64encode(make_zip()).decode(), "name": "Sample templates (made up).zip", "merge": False}))
    if r.status != 200:
        raise SystemExit("the demo site would not take the sample template files: " + r.text()[:200])
    page.reload()
    page.wait_for_selector("#pol-src-win", timeout=15000)
    page.evaluate("document.getElementById('pol-custom').scrollIntoView()")
    page.click("#pol-src-win")
    page.wait_for_selector("#pol-tq", timeout=5000)
    page.fill("#pol-tq", "many")
    page.wait_for_selector("#pol-custom .pol-tpl-results:has-text('1 setting found')", timeout=5000)           # the search answers after a short pause: open the setting only once the list is final
    page.wait_for_timeout(300)
    page.locator("#pol-custom .pol-tpl-h").first.click()
    page.click("#pol-custom .pol-tpl-panel button[data-state=enabled]")                                        # the values to fill in appear once the setting is on
    page.wait_for_selector("#pol-custom .pol-tpl-els", timeout=5000)


def _policy_site(b, tmp):
    """A throw-away copy in the Hot Staging Zone's preview mode, signed in, whose made-up directory is running, with the Policy tab of Directory Services open."""
    from demosite import VOL, Site
    site = Site(Path(tmp) / "polsite", staging=True)
    site.start()
    site.core.directory.update_conf(enabled=True, ready=True, demo=True, domain="corp.local", netbios="CORP", host="dc1", ip="10.247.0.2", created=int(time.time()))
    ctx = b.new_context(viewport={"width": 1280, "height": 800}, ignore_https_errors=True, device_scale_factor=1)
    ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'later'); sessionStorage.setItem('vmos.dir.section', 'policy'); } catch (e) {}")
    if ctx.request.post(site.url + "/api/unlock", data=json.dumps({"volume_password": VOL}), headers={"X-VMOS": "1", "Content-Type": "application/json"}).status != 200:
        raise SystemExit("the demo site would not unlock for the Policy tab")
    return site, ctx


def _databases_site(b, tmp):
    """A second throw-away copy in the Hot Staging Zone's preview mode, signed in, with the Databases page opened and a database server and two sample databases made in it (made-up answers)."""
    from demosite import ADM, VOL, Site
    hdr = {"X-VMOS": "1", "Content-Type": "application/json"}
    site = Site(Path(tmp) / "dbsite", staging=True)
    site.start()
    ctx = b.new_context(viewport={"width": 1280, "height": 800}, ignore_https_errors=True, device_scale_factor=1)
    ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'later'); } catch (e) {}")
    post = lambda path, body: ctx.request.post(site.url + path, data=json.dumps(body), headers=hdr)           # noqa: E731
    if post("/api/unlock", {"volume_password": VOL}).status != 200 or post("/api/db/enter", {"admin_password": ADM}).status != 200:
        raise SystemExit("the demo site would not open the Databases page")
    post("/api/db/server", {"admin_password": ADM, "form": {}})
    for _ in range(100):                                                                      # the pretend set-up takes a few seconds
        st = ctx.request.get(site.url + "/api/db/status", headers=hdr).json()
        if st.get("phase") == "ready":
            break
        time.sleep(0.3)
    vms = st.get("machines") or []
    if vms:
        post("/api/db/databases", {"admin_password": ADM, "form": {"engine": "mariadb", "app": "wordpress", "mode": "vm", "vid": vms[0]["vid"], "name": "wordpress", "label": f"WordPress on {vms[0]['name']}",
                                                                      "schedule": {"on": True, "every": "week", "day": 6, "time": "03:30", "level": "quick"}}})
    post("/api/db/databases", {"admin_password": ADM, "form": {"engine": "postgres", "mode": "later", "name": "reports", "label": "Reports, for a machine I will set up later"}})
    return site, ctx


def _smart_site(b, tmp):
    """A throw-away copy in the Hot Staging Zone's preview mode (SmartSecurity then shows example alerts): signed in, with a few machines."""
    from demosite import VOL, Site
    site = Site(Path(tmp) / "smartsite", staging=True)
    site.start()
    ctx = b.new_context(viewport={"width": 1280, "height": 800}, ignore_https_errors=True, device_scale_factor=1)
    ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'later'); } catch (e) {}")
    if ctx.request.post(site.url + "/api/unlock", data=json.dumps({"volume_password": VOL}), headers={"X-VMOS": "1", "Content-Type": "application/json"}).status != 200:
        raise SystemExit("the demo site would not unlock for SmartSecurity")
    return site, ctx


def _storage_site(b, tmp):
    """A second throw-away copy in the Hot Staging Zone's preview mode (made-up drives): signed in, with a mirrored pool made from two of them, one drive pair left free, and two volumes, one of them given to a machine."""
    from demosite import ADM, VOL, Site
    hdr = {"X-VMOS": "1", "Content-Type": "application/json"}
    site = Site(Path(tmp) / "storsite", staging=True)
    site.start()
    ctx = b.new_context(viewport={"width": 1280, "height": 800}, ignore_https_errors=True, device_scale_factor=1)
    ctx.add_init_script("try { localStorage.setItem('vmos.tour', 'later'); } catch (e) {}")
    post = lambda path, body: ctx.request.post(site.url + path, data=json.dumps(body), headers=hdr)           # noqa: E731
    if post("/api/unlock", {"volume_password": VOL}).status != 200:
        raise SystemExit("the demo site would not unlock for the Storage page")
    o = ctx.request.get(site.url + "/api/stor", headers=hdr).json()
    free = {d["name"]: d["key"] for d in o["disks"] if d["state"] == "free"}
    pair = [free[n] for n in ("sdb", "sdc") if n in free]
    if len(pair) == 2:
        r = post("/api/stor/pools", {"admin_password": ADM, "name": "Family files", "disks": pair, "level": "raid1", "fs": "ext4"})
        if r.status != 200:
            raise SystemExit("the demo site would not make the sample pool: " + r.text()[:200])
        for _ in range(100):                                                                   # the pretend job takes a moment
            o = ctx.request.get(site.url + "/api/stor", headers=hdr).json()
            if not (o.get("job") and o["job"].get("state") == "running"):
                break
            time.sleep(0.2)
        pool = next((p["id"] for p in o["pools"] if p["name"] == "Family files"), None)
        mach = next((m["id"] for m in o["machines"] if m.get("name") == "Accounts desk"), None)
        if pool:
            post("/api/stor/volumes", {"admin_password": ADM, "name": "Accounts data", "pool": pool, "size_gb": 200, "attach": [{"vm": mach, "ro": False}] if mach else []})
            post("/api/stor/volumes", {"admin_password": ADM, "name": "Photos and video", "pool": pool, "size_gb": 800})
            _storage_net_seed(post, ctx, site, hdr, ADM, pool, mach)
    return site, ctx


def _storage_net_seed(post, ctx, site, hdr, adm, pool, mach):
    """Made-up sharing for the Shares and Network pictures: two people, two shared folders, a NAS and a cloud bucket. Each change waits for the pretend helper to finish first (it takes one job at a time)."""
    def wait():
        time.sleep(0.3)
        for _ in range(150):
            j = ctx.request.get(site.url + "/api/stor/job", headers=hdr).json().get("job")
            if not (j and j.get("state") == "running"):
                return
            time.sleep(0.2)

    def go(path, body, what):
        r = post(path, body)
        if r.status != 200:
            raise SystemExit(f"the demo site would not take {what}: " + r.text()[:200])
        wait()
    for who in ("anna", "ben"):
        go("/api/stor/susers", {"admin_password": adm, "name": who, "password": "made-up-" + who + "-1"}, "a sample sharing user")
    go("/api/stor/shares", {"admin_password": adm, "name": "documents", "where": {"type": "pool", "pool": pool, "sub": "documents"}, "smb": True, "guest": "no", "comment": "Letters, bills and forms",
                            "users": [{"name": "anna", "rw": True}, {"name": "ben", "rw": False}], "machines": [mach] if mach else []}, "a sample share")
    go("/api/stor/shares", {"admin_password": adm, "name": "photos", "where": {"type": "pool", "pool": pool, "sub": "photos"}, "smb": True, "nfs": True, "guest": "ro", "nfs_clients": ["192.168.1.0/24"]}, "a second sample share")
    go("/api/stor/nas/connect", {"admin_password": adm, "kind": "smb", "name": "Office NAS", "host": "192.168.1.20", "share": "backup", "user": "yado", "password": "made-up-nas-1"}, "a sample NAS")
    go("/api/stor/cloud/connect", {"admin_password": adm, "pid": "backblaze-b2", "values": {"bucket": "family-archive", "account": "000made0up0key", "key": "K000madeupkeymadeupkeymadeup"}, "name": "Family archive (Backblaze)", "ro": False, "cache": "writes", "cache_gb": 10}, "a sample cloud connection")


def _storage_tab(page, route):
    """The Storage page opens on *Start here*; the other pictures open the tab named after the route."""
    want = {"storage-drives": "Drives", "storage-pools": "Pools", "storage-volumes": "Volumes", "storage-shares": "Shares", "storage-network": "Network and cloud"}.get(route)
    page.wait_for_selector(".stp .dir-tabs", timeout=15000)
    page.wait_for_timeout(400)
    done = page.locator(".stp button", has_text="Dismiss")                                  # the finished "making a pool" card from the set-up would fill the top of every picture
    if done.count():
        done.first.click()
        page.wait_for_timeout(200)
    if want:
        page.locator(".stp .dir-tab", has_text=want).first.click()
    if route in ("storage-cloud", "storage-azure"):                                          # the cloud wizard: from the Add storage drop-down, then (for Azure) its own page
        page.locator(".stp button[aria-label='Add storage']").first.click()
        page.locator(".menu-pop button", has_text="Cloud storage").first.click()
        page.wait_for_selector(".st-plats", timeout=15000)
        if route == "storage-azure":
            page.locator(".st-plat", has_text="Microsoft Azure Blob").first.click()
            page.wait_for_selector(".st-how", timeout=15000)
    page.wait_for_timeout(400)
    page.evaluate("window.scrollTo(0, 0); for (const e of document.querySelectorAll('main, .main, .content')) e.scrollTop = 0;")


def _security_tab(page, route):
    """Security and Vulnerabilities opens on its first tab (Vulnerabilities); the other pictures open the tab named after the route."""
    want = {"security-account": "Passwords & backups", "security-log": "Activity log"}.get(route)
    if not want:
        return
    page.wait_for_selector(".ntabs", timeout=15000)
    page.locator(".ntabs button", has_text=want).first.click()
    page.wait_for_timeout(400)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--title", required=True, help="a short name for this change, in plain words")
    ap.add_argument("--summary", default="", help="one or two sentences: what is different for the person using VMOS")
    ap.add_argument("--change", action="append", default=[], help="one thing added or changed (repeat for each)")
    ap.add_argument("--page", action="append", default=[], help="ROUTE:TITLE of a page to picture (up to four)")
    ap.add_argument("--previewer", action="store_true", help="take the pictures with the Public Preview switched on (made-up Preview person and notes)")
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
        manifest["pages"] = shoot(pages, prev, a.previewer)
    (ROOT / "deploy" / "change.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n")
    paths = ["deploy/change.json", "deploy/previews"]                                       # the whole folder, so the earlier change's pictures that were not taken again are removed in this commit, not left staged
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
    print("then look at the Hot Staging Zone (Open the Hot Staging Zone; from anywhere: https://staging.yado.one/admin), and press Publish Live when happy.")
    print("Publishing waits while any machine is awake (the Public Preview's too): the Developers page lists them and has a Shut down button.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
