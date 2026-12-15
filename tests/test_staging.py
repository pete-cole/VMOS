"""The Hot Staging Zone: the second copy of VMOS that runs the changes waiting for approval.

What is promised: every page it serves has the PREVIEW layer, and nothing else does; what the live site keeps private (a person's own machines, the GitHub key) never reaches it;
its machines start empty (contents are never copied); the live site is untouched by anything done there; and it cannot reach outside itself (no phone app, no machine network)."""
import dataclasses
import json
import re
import shutil

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from test_portal import ALICE, FakeRuntime
from vmos import stagemode
from vmos.api import create_app
from vmos.blockstore import SECTOR
from vmos.core import VMOS
from vmos.stagemode import MARK_CSS, MARK_ID, build_info, inject

H = {"X-VMOS": "1"}


def staging_cfg(cfg, tmp_path):
    return dataclasses.replace(cfg, vault_dir=tmp_path / "svault", run_dir=tmp_path / "srun", ram_dir=tmp_path / "sram", backup_dir=tmp_path / "sbk", images_dir=tmp_path / "simages",
                               cache_dir=tmp_path / "scache", staging=True, dev_dir=tmp_path / "sdev", devops_dir=tmp_path / "sops")


# ---- the PREVIEW layer ----------------------------------------------------------------------------------------------------------------------------------
def test_the_preview_layer_is_added_once_before_the_end_of_the_page():
    page = b"<html><body><h1>Hi</h1></body></html>"
    out = inject(page)
    assert out.count(b'id="vmos-preview-mark"') == 1
    assert out.index(b"vmos-preview-css") < out.index(b"</body>") and out.endswith(b"</body></html>") and inject(out) == out          # added once, not again
    assert inject(b"<p>no body tag</p>").startswith(b"<p>no body tag</p><style")
    assert inject(b"<body>a</body><body>b</body>").count(b'id="vmos-preview-mark"') == 1


def test_the_layer_is_big_bold_diagonal_see_through_and_never_in_the_way():
    css = MARK_CSS
    size = int(re.search(r"font-size='(\d+)'", css).group(1))
    opacity = float(re.search(r"fill-opacity='([0-9.]+)'", css).group(1))
    assert 40 <= size <= 50 and "font-weight='800'" in css and "PREVIEW" in css                                  # "size 40 or 50", bold
    assert 0.1 <= opacity <= 0.3                                                                                   # enough to read, not enough to hide the page
    assert "rotate(-28" in css and "pointer-events:none" in css and "position:fixed" in css and "inset:0" in css   # diagonal, covers the whole window, clicks go through
    assert "user-select:none" in css


@pytest.fixture
def zone(cfg, tmp_path):
    scfg = staging_cfg(cfg, tmp_path)
    core = VMOS(scfg, runtime=FakeRuntime(scfg))
    core.init(VOL, ADM)
    c = TestClient(create_app(scfg, core), base_url="https://testserver")
    c.headers.update(H)
    assert c.post("/api/unlock", json={"volume_password": VOL}).status_code == 200
    yield c, core
    core.lock()


def test_every_page_the_zone_serves_has_the_layer_and_data_and_scripts_do_not(zone):
    c, core = zone
    for path in ("/", "/portal"):
        r = c.get(path)
        assert r.status_code == 200 and "text/html" in r.headers["content-type"], path
        assert r.text.count('id="vmos-preview-mark"') == 1 and "Hot Staging Zone · Preview" in r.text and r.text.index('id="vmos-preview-mark"') < r.text.rindex("</body>"), path
        assert r.headers.get("content-encoding") == "gzip" and int(r.headers["content-length"]) < len(r.content)                    # sent squeezed, and still one layer once unpacked
        plain = c.get(path, headers={"Accept-Encoding": "identity"})
        assert "content-encoding" not in plain.headers and int(plain.headers["content-length"]) == len(plain.content) == len(r.content), path    # the length the layer's rewrite promises is the length sent
    for path in ("/api/system/info", "/static/js/main.js", "/static/css/app.css"):
        r = c.get(path)
        assert r.status_code == 200 and MARK_ID not in r.text, path
    assert c.get("/static/js/preview-mark.js").status_code == 200
    assert "PREVIEW" in c.get("/static/js/preview-mark.js").text
    info = c.get("/api/system/info").json()
    assert info["staging"] is True and "build" in info


def test_the_live_site_never_carries_the_layer(cfg):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    core.init(VOL, ADM)
    try:
        c = TestClient(create_app(cfg, core), base_url="https://testserver")
        for path in ("/", "/portal"):
            assert MARK_ID not in c.get(path).text, path
        assert c.get("/api/system/info").json()["staging"] is False
    finally:
        core.lock()


def test_the_zone_uses_its_own_cookies_because_browsers_share_cookies_between_ports(zone, cfg, tmp_path):
    c, core = zone
    names = {ck.name for ck in c.cookies.jar}
    assert "vmos_s" in names and "vmos" not in names
    live_cfg = dataclasses.replace(cfg, vault_dir=tmp_path / "lv", run_dir=tmp_path / "lr", ram_dir=tmp_path / "lram", backup_dir=tmp_path / "lb", images_dir=tmp_path / "li", cache_dir=tmp_path / "lc")
    lcore = VMOS(live_cfg, runtime=FakeRuntime(live_cfg))
    lcore.init(VOL, ADM)
    try:
        lc = TestClient(create_app(live_cfg, lcore), base_url="https://testserver")
        lc.headers.update(H)
        lc.post("/api/unlock", json={"volume_password": VOL})
        assert {ck.name for ck in lc.cookies.jar} == {"vmos"}
    finally:
        lcore.lock()


def test_the_phone_app_and_the_machine_network_are_not_part_of_the_zone(zone):
    c, core = zone
    assert core.phone is None
    r = c.get("/api/app")
    assert r.status_code == 400 and "Hot Staging Zone" in r.json()["error"]
    assert core.cfg.net_mode == "none"


def test_the_version_stamp_is_read_defensively(tmp_path):
    assert build_info(tmp_path) is None
    (tmp_path / "VERSION.json").write_text("{bad")
    assert build_info(tmp_path) is None
    (tmp_path / "VERSION.json").write_text(json.dumps({"commit": "not-a-sha"}))
    assert build_info(tmp_path) is None
    (tmp_path / "VERSION.json").write_text(json.dumps({"commit": "a" * 40, "subject": "S" * 500, "at": 5, "branch": "staging", "pending": True}))
    b = build_info(tmp_path)
    assert b == {"commit": "a" * 40, "short": "aaaaaaa", "subject": "S" * 200, "at": 5, "branch": "staging", "pending": True}


# ---- the clone -------------------------------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def clone(cfg, tmp_path):
    """The live site (with ordinary machines, a person's private one, a template, the GitHub key), and a Hot Staging Zone made the way the helper makes it: only header.json and index.enc are copied."""
    live = VMOS(cfg, runtime=FakeRuntime(cfg))
    live.init(VOL, ADM)
    alice = live.create_user("alice", ALICE, "user", ADM)
    desk = live.create_vm("Accounts desk", 0.01, 256, 1)
    private = live.create_vm("Alice private", 0.01, 256, 1, owner=alice["id"], recovery=True)
    st = live._store(desk["id"])
    st.write(0, b"SECRET LEDGER " * 100)
    st.write(20 * SECTOR, b"more secret data" * 50)
    st.flush()
    live.index.kv_set("dev:key", json.dumps({"private": "-----BEGIN OPENSSH PRIVATE KEY-----", "public": "ssh-ed25519 AAAA x"}))
    live.index.kv_set("guestpw:v1", "pending")
    live.index.save()
    scfg = staging_cfg(cfg, tmp_path)
    scfg.vault_dir.mkdir(parents=True)
    for n in ("header.json", "index.enc"):
        shutil.copyfile(cfg.vault_dir / n, scfg.vault_dir / n)
    (scfg.vault_dir / stagemode.MARKER).write_text("{}")
    yield live, scfg, desk["id"], private["id"], alice
    if live.vault.unlocked:
        live.lock()


def test_the_copy_has_the_live_sites_people_and_machines_but_none_of_what_is_private_or_inside(clone):
    live, scfg, desk, private, alice = clone
    z = VMOS(scfg, runtime=FakeRuntime(scfg))
    z.unlock(VOL)                                                                                                  # the same volume password opens the copy
    try:
        names = {v["name"] for v in z.index.vms()}
        assert names == {"Accounts desk"}                                                                          # the person's own machine is left out entirely
        assert [u["name"] for u in z.index.q("SELECT name FROM users")] == ["alice"]                              # people and roles are copied
        vid = next(v["id"] for v in z.index.vms() if v["name"] == "Accounts desk")
        store = z._store(vid)
        assert store.read(0, 4096) == bytes(4096) and store.read(20 * SECTOR, 4096) == bytes(4096)                # an empty disk: the contents were never copied
        assert z.index.vm(vid)["state"] == "dormant"
        assert z.index.kv_get("dev:key") is None and z.index.kv_get("guestpw:v1") is None                         # the GitHub key never reaches the copy
        assert z.index.q("SELECT COUNT(*) AS n FROM keywraps")[0]["n"] == 0 and z.index.kv_get("staging:cloned_at")
        assert not (scfg.vault_dir / stagemode.MARKER).exists()                                                    # it is done once
        assert "staging.cloned" in json.dumps(z.audit.read(50))
        z.index.save()
    finally:
        z.lock()
    # the live site was not touched by any of that
    assert {v["name"] for v in live.index.vms()} == {"Accounts desk", "Alice private"} and live._store(desk).read(0, 14) == b"SECRET LEDGER "
    assert live.index.kv_get("dev:key")


def test_what_happens_in_the_zone_stays_in_the_zone(clone):
    live, scfg, desk, private, alice = clone
    z = VMOS(scfg, runtime=FakeRuntime(scfg))
    z.unlock(VOL)
    try:
        z.create_vm("Trial machine", 0.01, 256, 1)
        z.create_user("trial-user", "Trial-Pass-2026!zz", "user", ADM)
        vid = next(v["id"] for v in z.index.vms() if v["name"] == "Accounts desk")
        z._store(vid).write(0, b"scribble")
        z._store(vid).flush()
        z.index.save()
    finally:
        z.lock()
    assert {v["name"] for v in live.index.vms()} == {"Accounts desk", "Alice private"} and "trial-user" not in [u["name"] for u in live.index.q("SELECT name FROM users")]
    assert live._store(desk).read(0, 14) == b"SECRET LEDGER "


def test_opening_the_zone_a_second_time_does_not_repeat_the_clone_or_lose_work(clone):
    live, scfg, desk, private, alice = clone
    z = VMOS(scfg, runtime=FakeRuntime(scfg))
    z.unlock(VOL)
    vid = next(v["id"] for v in z.index.vms() if v["name"] == "Accounts desk")
    z._store(vid).write(0, b"work in the zone")
    z._store(vid).flush()
    z.index.save()
    z.lock()
    z2 = VMOS(scfg, runtime=FakeRuntime(scfg))
    z2.unlock(VOL)
    try:
        assert z2._store(vid).read(0, 16) == b"work in the zone"                                                   # no marker, so nothing is wiped on the next unlock
        assert stagemode.after_open(z2) is False
    finally:
        z2.lock()
