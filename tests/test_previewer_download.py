"""Public Preview visitors make a machine by downloading a system from the list: several at the same time, each kept apart, the installer never left behind, and the 20 minutes hold."""
import hashlib
import time

import pytest

import vmos.catalog as C
from conftest import ADM
from test_catalog import ISO, srv                                      # noqa: F401
from test_previewer import H, PW, join, visitor, web, world            # noqa: F401
from test_previewer import _known_preview_password                     # noqa: F401
from test_previewer_console import pv                                  # noqa: F401
from test_previewer_own import later
from vmos import fetcher
from vmos.previewer import MAX_MADE_ALL, NOT_ALLOWED

SUM = hashlib.sha256(ISO).hexdigest()


@pytest.fixture
def shop(pv, web, srv, monkeypatch):                                   # noqa: F811
    """The administrator's client, a function that signs in another visitor, the core, and a list of systems whose files come from a local server."""
    c, first, core, mid = pv
    ents = [C.entry("debian", "13", "Live", srv + "/good.iso", SUM), C.entry("debian", "13", "Slow", srv + "/slow.iso", SUM), C.entry("debian", "13", "Bad", srv + "/good.iso?x", "0" * 64),
            C.entry("debian", "13", "Huge", srv + "/good.iso?h", size=12 << 30), C.entry("debian", "13", "Missing", srv + "/none.iso")]
    monkeypatch.setattr(core.catalog, "scan", lambda force=False: False)
    core.catalog.entries["debian"] = ents
    ids = {e["edition"]: e["id"] for e in ents}
    n = [0]

    def sign_in():
        n[0] += 1
        v = visitor(web[1])
        join(core, f"v{n[0]}@example.com", PW)
        assert v.post("/api/portal/login", json={"name": f"v{n[0]}@example.com", "password": PW}).status_code == 200
        return v
    yield c, first, sign_in, core, ids


def get(v, eid, **kw):
    return v.post("/api/downloads", json={"entry_id": eid, "name": "Mine", "size_gb": 10, "mem_mb": 1024, "cpus": 1, **kw})


def wait(v, states=("done", "error", "cancelled")):
    for _ in range(400):
        js = v.get("/api/downloads").json()["jobs"]
        if js and js[0]["state"] in states:
            return js[0]
        time.sleep(0.03)
    raise AssertionError(js)


def plain(core):
    d = core.cfg.images_dir
    return [p.name for p in d.iterdir()] if d.is_dir() else []


def test_the_iso_is_deleted_when_it_is_sealed_and_the_machine_with_its_copy_after_twenty_minutes(shop):
    c, v, sign_in, core, ids = shop
    r = get(v, ids["Live"], keep_iso=True, internet=True, owner="x", recovery=True)
    assert r.status_code == 200 and "by" not in r.json(), r.text
    j = wait(v)
    assert j["state"] == "done" and j["checked"] and plain(core) == []                       # keep_iso is not a visitor's to choose
    vid = j["vm_id"]
    m = core.index.vm(vid)
    assert m["has_cdrom"] and core.vm_settings(vid)["internet"] is False and not core.accounts.keyed(vid)
    assert core._store(vid, "cdrom").read(0, len(ISO)) == ISO
    assert abs(core.previewer.until(vid) - core.previewer.now() - 1200) < 5                  # counted from when it was ready
    assert v.post(f"/api/vms/{vid}/open", json={}).status_code == 200
    d = core._vmdir(vid)
    later(core, 1201)
    core.previewer.expire_made()
    assert not d.exists() and not core.is_running(vid) and core.previewer.made() == [] and plain(core) == []


def test_eight_visitors_download_the_same_system_at_the_same_time(shop):
    c, v, sign_in, core, ids = shop
    vs = [v] + [sign_in() for _ in range(MAX_MADE_ALL - 1)]
    late = sign_in()
    for x in vs:
        assert get(x, ids["Slow"]).status_code == 200
    assert "Other visitors" in get(late, ids["Slow"]).text                                   # a clear answer, not an endless wait, when all the room is taken
    most = 0
    for _ in range(60):
        most = max(most, sum(j["state"] == "downloading" for j in core.downloads.list()))
        time.sleep(0.02)
    assert most == MAX_MADE_ALL                                                              # really all at once: nobody queues behind anybody
    got = [wait(x) for x in vs]
    assert [j["state"] for j in got] == ["done"] * len(vs), got
    vids = [j["vm_id"] for j in got]
    assert len(set(vids)) == len(vs) and plain(core) == []
    for vid in vids:
        assert core._store(vid, "cdrom").read(0, len(ISO)) == ISO                            # each has the whole disc, nobody's file was deleted under them
    for x, vid in zip(vs, vids):
        assert {m["id"] for m in x.get("/api/vms").json()["vms"]} & set(vids) == {vid}


def test_visitors_and_the_administrator_do_not_wait_for_each_other(shop):
    c, v, sign_in, core, ids = shop
    core.cfg.max_downloads = 1
    for x in [v] + [sign_in() for _ in range(3)]:
        get(x, ids["Slow"])
    j = c.post("/api/downloads", json={"entry_id": ids["Slow"], "name": "Admin box", "size_gb": 8}).json()
    time.sleep(0.4)
    st = {x["id"]: x for x in c.get("/api/downloads").json()["jobs"]}
    assert st[j["id"]]["state"] in ("downloading", "verifying", "sealing", "done") and "visitor" not in st[j["id"]]
    assert sum("visitor" in x for x in st.values()) == 4                                     # the administrator sees whose they are


def test_a_download_is_seen_and_stopped_by_its_own_visitor_only(shop):
    c, v, sign_in, core, ids = shop
    w = sign_in()
    jid = get(v, ids["Slow"]).json()["id"]
    assert w.get("/api/downloads").json()["jobs"] == [] and "@" not in v.get("/api/downloads").text
    for m, p in (("POST", f"/api/downloads/{jid}/cancel"), ("DELETE", f"/api/downloads/{jid}")):
        r = w.request(m, p, json={})
        assert r.status_code == 403 and r.json()["detail"] == NOT_ALLOWED
    assert "still being downloaded" in get(v, ids["Live"]).text and "still being downloaded" in v.post("/api/vms", json={"name": "x", "size_gb": 1}).text
    assert v.post(f"/api/downloads/{jid}/cancel", json={}).status_code == 200
    assert wait(v)["state"] == "cancelled" and plain(core) == [] and core.previewer.made() == []
    assert v.delete(f"/api/downloads/{jid}").status_code == 200 and v.get("/api/downloads").json()["jobs"] == []


def test_only_systems_of_the_list_that_fit(shop, monkeypatch):
    c, v, sign_in, core, ids = shop
    assert get(v, "custom", url="https://example.com/x.iso").status_code == 400
    win = core.catalog.snapshot()["entries"]["windows"][0]["id"]
    assert "Windows" in get(v, win, url="https://software.download.prss.microsoft.com/x.iso").text
    assert "Larger than" in get(v, ids["Huge"]).text
    es = v.get("/api/catalog").json()["entries"]
    assert all(e["no"] for e in es["windows"]) and {e["edition"]: bool(e["no"]) for e in es["debian"]} == {"Live": False, "Slow": False, "Bad": False, "Huge": True, "Missing": False}
    assert "no" not in c.get("/api/catalog").json()["entries"]["debian"][0]                  # the administrator's list is as it was
    monkeypatch.setattr(fetcher, "VISITOR_MAX_ISO", 1 << 20)                                 # the publisher's list did not say how big it is: found out when the download answers
    get(v, ids["Live"])
    j = wait(v)
    assert j["state"] == "error" and "Public Preview allows" in j["error"] and plain(core) == []


@pytest.mark.parametrize("which", ["Bad", "Missing"])
def test_a_download_that_fails_leaves_nothing_and_another_can_be_started(shop, which):
    c, v, sign_in, core, ids = shop
    get(v, ids[which])
    assert wait(v)["state"] == "error" and plain(core) == [] and core.previewer.made() == []
    assert get(v, ids["Live"]).status_code == 200


def test_when_sealing_fails_a_visitors_iso_is_deleted_and_the_administrators_is_kept(shop, monkeypatch):
    c, v, sign_in, core, ids = shop
    monkeypatch.setattr(core, "_copy_raw", lambda *a, **k: (_ for _ in ()).throw(OSError("full")))
    get(v, ids["Live"])
    assert wait(v)["state"] == "error" and plain(core) == [] and core.previewer.made() == [] and not core._cloning
    c.post("/api/downloads", json={"entry_id": ids["Live"], "name": "Admin box", "size_gb": 8})
    j = next(j for j in c.get("/api/downloads").json()["jobs"] if "visitor" not in j)
    for _ in range(200):
        j = next(x for x in core.downloads.list() if x["id"] == j["id"])
        if j["state"] == "error":
            break
        time.sleep(0.03)
    assert "kept in the Image library" in j["error"] and [n for n in plain(core) if not n.startswith(".")]


def test_a_visitor_who_is_gone_takes_the_download_along_and_a_power_cut_leaves_no_iso(shop):
    c, v, sign_in, core, ids = shop
    get(v, ids["Slow"])
    wait(v, ("downloading",))
    core.signup.remove(next(iter(core.previewer.members())))
    core.previewer.expire_made()
    for _ in range(200):
        if not core.downloads.active_by():
            break
        time.sleep(0.03)
    core.previewer.expire_made()
    assert plain(core) == [] and core.downloads.list() == [] and core.previewer.made() == []
    d = core.cfg.images_dir
    (d / ".dl-v-0123456789.part").write_bytes(b"x")
    (d / ".dl-v-0123456780.iso").write_bytes(b"x")
    (d / "yours.iso").write_bytes(b"x")
    core.previewer.expire_made()
    assert plain(core) == ["yours.iso"]


def test_visitors_cannot_make_the_server_scan_the_vendors_over_and_over(shop, monkeypatch):
    c, v, sign_in, core, ids = shop
    seen = []
    monkeypatch.setattr(core.catalog, "scan", lambda force=False: seen.append(force))
    w = sign_in()
    for x in (v, w, v, w):
        x.get("/api/catalog?refresh=1")
    assert seen == [True, False, False, False]


def test_which_installers_need_a_network():
    from vmos.previewer import Previewer
    e = lambda fam, ed, url="https://x/y.iso": Previewer.needs_net({"family": fam, "edition": ed, "url": url})       # noqa: E731
    assert e("debian", "Small installer (netinst)") and e("fedora", "Everything") and e("arch", "Installer") and e("rocky", "Boot", "https://x/Rocky-9-x86_64-boot.iso") and e("opensuse", "NET x86_64")
    assert not e("debian", "Live GNOME") and not e("ubuntu", "Desktop") and not e("mint", "Cinnamon") and not e("rocky", "Minimal", "https://x/Rocky-9-x86_64-minimal.iso")


def test_a_nearly_full_drive_loses_the_visitors_machines_first(shop, monkeypatch):
    c, v, sign_in, core, ids = shop
    get(v, ids["Live"])
    vid = wait(v)["vm_id"]
    mine = core.create_vm("Yours", 0.02, 256, 1)["id"]
    real = core.disk_status
    monkeypatch.setattr(core, "disk_status", lambda: {**real(), "block": True})
    core.previewer.expire_made()
    have = [x["id"] for x in core.index.vms()]
    assert vid not in have and mine in have
