"""The storage section of the Performance page: how full the disk is, what is using it, and what VMOS may clear.

Sizes are checked on real files in a real vault (a throw-away one); the server is the real program with a pretend hypervisor."""
import dataclasses
import os
import time
import types
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import VOL, ADM
from vmos import storage
from vmos.api import create_app
from vmos.core import VMOS
from vmos.vault import AuthError

H = {"X-VMOS": "1"}
MB, GiB = 1 << 20, 1 << 30
DAY = 86400


def write(path, mb):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(os.urandom(1 << 20) * mb)


def age(path, days):
    t = time.time() - days * DAY
    os.utime(path, (t, t))


@pytest.fixture
def site(cfg, tmp_path):
    cfg = dataclasses.replace(cfg, dev_dir=tmp_path / "dev", guestfs_dir=tmp_path / "guestfs", filter_dir_env=str(tmp_path / "filter"))
    core = VMOS(cfg)
    c = TestClient(create_app(cfg, core))
    c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H)
    yield c, core, cfg
    if core.vault.unlocked:
        core.lock()


def machine(core, name="Old box", gb=4):
    vm = core.create_vm(name, gb, 1024, 1)
    return vm["id"] if isinstance(vm, dict) else vm


# ---- measuring -------------------------------------------------------------------------------------------------------------------
def test_a_sparse_disk_counts_only_what_was_written_to_it(tmp_path):
    f = tmp_path / "disk"
    with open(f, "wb") as fh:
        fh.truncate(2 * GiB)
        fh.seek(10 * MB)
        fh.write(b"x" * (3 * MB))
    got = storage.alloc(f)
    assert 3 * MB <= got <= 4 * MB                                        # the length is 2 GiB; the disk holds about 3 MB


def test_a_folder_adds_up_its_files_once_each_and_leaves_symbolic_links_alone(tmp_path):
    write(tmp_path / "a" / "one.bin", 2)
    os.link(tmp_path / "a" / "one.bin", tmp_path / "a" / "two.bin")        # the same file under two names
    os.symlink(tmp_path / "a", tmp_path / "loop")                         # would count it again, and could go round for ever
    write(tmp_path / "b" / "three.bin", 1)
    link = os.lstat(tmp_path / "loop").st_blocks * 512                      # the link itself may take a block; what it points at must not be counted again
    one, three = storage.alloc(tmp_path / "a" / "one.bin"), storage.alloc(tmp_path / "b" / "three.bin")
    assert storage.alloc(tmp_path) == one + three + link
    assert storage.alloc(tmp_path, skip=[tmp_path / "b"]) == one + link
    assert storage.alloc(tmp_path / "nothing") == 0


@pytest.mark.parametrize("total,avail,want", [(512 * GiB, 400 * GiB, "ok"), (512 * GiB, 40 * GiB, "low"), (512 * GiB, 8 * GiB, "critical"), (20 * GiB, 9 * GiB, "low"),
                                              (20 * GiB, 1 * GiB, "critical"), (100 * GiB, 11 * GiB, "ok"), (0, 0, "ok")])
def test_the_disk_is_called_low_or_critical_by_how_little_is_left(total, avail, want):
    assert storage.level(total, avail) == want


# ---- the report ------------------------------------------------------------------------------------------------------------------
def test_the_report_names_what_uses_the_disk_and_the_rest_is_everything_else(site):
    c, core, cfg = site
    vid = machine(core)
    write(Path(cfg.images_dir) / "ubuntu.iso", 5)
    write(Path(cfg.backup_dir) / "20260101-000000-000" / "x.diff", 2)
    r = core.storage.report(force=True)
    assert r["total"] > 0 and r["available"] > 0 and r["used"] > 0 and r["level"] in ("ok", "low", "critical")
    by = {u["key"]: u for u in r["uses"]}
    assert by["library"]["bytes"] >= 5 * MB and by["backups"]["bytes"] >= 2 * MB and "1 set" in by["backups"]["hint"]
    assert by["records"]["bytes"] > 0 and by["disks"]["bytes"] >= 0
    assert r["uses"][-1]["key"] == "outside" and r["uses"][-1]["bytes"] >= 0
    mine = sum(u["bytes"] for u in r["uses"] if u["key"] != "outside" and not u["elsewhere"])
    assert mine + r["uses"][-1]["bytes"] <= r["used"] + 1 or r["uses"][-1]["bytes"] == 0          # nothing is counted twice
    m = next(m for m in r["machines"] if m["id"] == vid)
    assert m["name"] == "Old box" and m["bytes"] > 0 and m["can_erase"] and m["private"] is False and m["template"] is False


def test_the_self_test_machine_is_not_listed(site):
    from vmos.selftest import NAME
    c, core, cfg = site
    machine(core, NAME)
    assert NAME not in [m["name"] for m in core.storage.report(force=True)["machines"]]


def test_a_report_is_reused_for_a_few_seconds_unless_asked_again(site):
    c, core, cfg = site
    a = core.storage.report(force=True, now=1000.0)
    assert core.storage.report(now=1000.0 + storage.CACHE_S - 1) is a
    assert core.storage.report(now=1000.0 + storage.CACHE_S + 1) is not a
    assert core.storage.report(force=True, now=1000.0) is not a


def test_each_machine_is_split_into_disk_restore_points_discs_and_frozen_memory(site):
    c, core, cfg = site
    vid = machine(core)
    d = core._vmdir(vid)
    write(d / "cdrom" / "disk.xts", 3)
    write(d / "ram.state.enc", 2)
    m = next(m for m in core.storage.report(force=True)["machines"] if m["id"] == vid)
    assert m["disc"] >= 3 * MB and m["frozen"] >= 2 * MB and m["bytes"] >= m["disc"] + m["frozen"] + m["disk"] + m["restore"]


# ---- what may be cleared ---------------------------------------------------------------------------------------------------------
def plan(core, now=None):
    return {i["id"]: i for i in core.storage.report(force=True, now=now)["cleanup"]["items"]}


def test_old_unfinished_downloads_and_temporary_files_are_offered_and_young_ones_are_not(site):
    c, core, cfg = site
    imgs, vault = Path(cfg.images_dir), Path(cfg.vault_dir)
    write(imgs / ".dl-old.part", 2)
    write(imgs / ".dl-new.part", 2)
    write(vault / "index.tmp", 1)
    age(imgs / ".dl-old.part", 1)
    age(vault / "index.tmp", 1)
    p = plan(core)
    t = p["temp"]
    assert t["risk"] == "safe" and t["default"] is True and "2 leftover" in t["detail"] and t["bytes"] >= 3 * MB
    assert core.storage.report()["cleanup"]["safe_bytes"] == t["bytes"]
    age(imgs / ".dl-new.part", 1)
    assert "3 leftover" in plan(core)["temp"]["detail"]


def test_a_download_that_is_still_being_written_is_left_alone(site):
    c, core, cfg = site
    write(Path(cfg.images_dir) / ".dl-now.part", 1)
    assert "temp" not in plan(core)


def test_a_vault_folder_with_no_machine_is_offered_for_review_after_a_day_and_never_ticked(site):
    c, core, cfg = site
    vid = machine(core)
    write(Path(cfg.vault_dir) / "vms" / "deadbeefdead" / "disk0" / "disk.xts", 3)
    p = plan(core)
    assert not any(k.startswith("leftover:") for k in p)                  # it may be in the middle of being made
    age(Path(cfg.vault_dir) / "vms" / "deadbeefdead", 2)
    p = plan(core)
    it = p["leftover:deadbeefdead"]
    assert it["risk"] == "review" and it["default"] is False and it["bytes"] >= 3 * MB
    assert f"leftover:{vid}" not in p                                    # a real machine is never a leftover


def test_a_machine_nobody_has_touched_for_weeks_is_offered_for_erasing_and_a_recent_one_is_not(site):
    c, core, cfg = site
    old, new = machine(core, "Old box"), machine(core, "New box")
    for f in (core._vmdir(old) / "disk0" / "disk.xts", core._vmdir(old) / "disk0" / "meta.enc"):
        age(f, 90)
    p = plan(core)
    assert p[f"machine:{old}"]["risk"] == "erase" and p[f"machine:{old}"]["default"] is False and "90 days" in p[f"machine:{old}"]["detail"]
    assert f"machine:{new}" not in p


def test_a_machine_that_is_awake_a_template_or_a_persons_is_never_offered(site):
    c, core, cfg = site
    a, t = machine(core, "Awake"), machine(core, "Template")
    for v in (a, t):
        for f in (core._vmdir(v) / "disk0" / "disk.xts", core._vmdir(v) / "disk0" / "meta.enc"):
            age(f, 90)
    core.runtime = types.SimpleNamespace(active=a, proc=None)
    core.index.x("INSERT INTO templates(vm_id,label,note,created) VALUES(?,?,?,?)", t, "T", "", time.time())
    p = plan(core)
    assert f"machine:{a}" not in p and f"machine:{t}" not in p
    rows = {m["id"]: m for m in core.storage.report()["machines"]}
    assert rows[a]["why_not"] == "It is awake now." and rows[t]["why_not"].startswith("It is a template")
    core.runtime = types.SimpleNamespace(active=None, proc=None)


def test_big_files_in_the_image_library_are_offered_for_review_and_small_ones_are_not(site, monkeypatch):
    c, core, cfg = site
    monkeypatch.setattr(storage, "MIN_IMAGE", 2 * MB)
    write(Path(cfg.images_dir) / "big.iso", 3)
    write(Path(cfg.images_dir) / "small.iso", 1)
    p = plan(core)
    assert p["image:big.iso"]["risk"] == "review" and p["image:big.iso"]["default"] is False and "image:small.iso" not in p


def test_the_safe_item_comes_first_and_the_erasing_ones_last(site, monkeypatch):
    c, core, cfg = site
    monkeypatch.setattr(storage, "MIN_IMAGE", 1 * MB)
    old = machine(core)
    age(core._vmdir(old) / "disk0" / "disk.xts", 90)
    age(core._vmdir(old) / "disk0" / "meta.enc", 90)
    write(Path(cfg.images_dir) / "a.iso", 2)
    write(Path(cfg.images_dir) / ".dl-x.part", 1)
    age(Path(cfg.images_dir) / ".dl-x.part", 1)
    assert [i["risk"] for i in core.storage.report(force=True)["cleanup"]["items"]] == ["safe", "review", "erase"]


# ---- clearing --------------------------------------------------------------------------------------------------------------------
def test_a_wrong_admin_password_clears_nothing(site):
    c, core, cfg = site
    f = Path(cfg.images_dir) / ".dl-old.part"
    write(f, 1)
    age(f, 1)
    with pytest.raises(AuthError):
        core.storage.clean(["temp"], "not the password")
    assert f.exists()


def test_clearing_removes_what_was_chosen_and_says_what_it_freed(site):
    c, core, cfg = site
    f, t = Path(cfg.images_dir) / ".dl-old.part", Path(cfg.vault_dir) / "index.tmp"
    write(f, 2)
    write(t, 1)
    age(f, 1)
    age(t, 1)
    keep = Path(cfg.images_dir) / ".dl-fresh.part"
    write(keep, 1)
    out = core.storage.clean(["temp"], ADM)
    assert out["done"] == ["temp"] and out["failed"] == [] and out["freed"] >= 3 * MB
    assert not f.exists() and not t.exists() and keep.exists()                # a download in progress is not touched
    assert "temp" not in {i["id"] for i in out["report"]["cleanup"]["items"]}
    log = core.audit.read(50)
    assert any(e["event"] == "admin.ok" and e["action"] == "storage.clean" for e in log)                 # the approval is written down
    done = next(e for e in log if e["event"] == "storage.cleaned")
    assert done["done"] == 1 and done["failed"] == 0 and done["bytes"] >= 3 * MB and done["items"] == ["temp"]


def test_only_things_in_the_current_plan_can_be_cleared_and_no_path_comes_from_the_page(site):
    c, core, cfg = site
    victim = Path(cfg.vault_dir).parent / "precious.txt"
    victim.write_text("keep me")
    out = core.storage.clean(["leftover:../../precious.txt", "leftover:..", "machine:not-a-machine", "image:../x", "nonsense", "temp"], ADM)
    assert out["done"] == [] and len(out["failed"]) == 6 and victim.read_text() == "keep me"
    assert all("any more" in f["why"] for f in out["failed"])


def test_a_leftover_folder_is_removed_and_a_real_machine_beside_it_is_not(site):
    c, core, cfg = site
    vid = machine(core)
    ghost = Path(cfg.vault_dir) / "vms" / "cafecafecafe"
    write(ghost / "disk0" / "disk.xts", 2)
    age(ghost, 3)
    out = core.storage.clean(["leftover:cafecafecafe"], ADM)
    assert out["done"] == ["leftover:cafecafecafe"] and not ghost.exists() and core._vmdir(vid).exists()


def test_an_old_machine_is_erased_for_good_with_the_same_check_as_the_machines_page(site):
    c, core, cfg = site
    old = machine(core, "Old box")
    for f in (core._vmdir(old) / "disk0" / "disk.xts", core._vmdir(old) / "disk0" / "meta.enc"):
        age(f, 100)
    out = core.storage.clean([f"machine:{old}"], ADM)
    assert out["done"] == [f"machine:{old}"] and not core._vmdir(old).exists() and old not in [v["id"] for v in core.index.vms()]


def test_one_that_cannot_be_cleared_does_not_stop_the_others(site, monkeypatch):
    c, core, cfg = site
    f = Path(cfg.images_dir) / ".dl-old.part"
    write(f, 1)
    age(f, 1)
    monkeypatch.setattr(storage, "MIN_IMAGE", 1 * MB)
    write(Path(cfg.images_dir) / "disc.iso", 2)
    monkeypatch.setattr(core, "image_delete", lambda n: (_ for _ in ()).throw(RuntimeError("it is in use")))
    out = core.storage.clean(["image:disc.iso", "temp"], ADM)
    assert out["done"] == ["temp"] and out["failed"] == [{"id": "image:disc.iso", "why": "it is in use"}] and (Path(cfg.images_dir) / "disc.iso").exists()


def test_nothing_is_cleared_while_machines_are_being_copied(site):
    from vmos.core import VMOSError
    c, core, cfg = site
    core._cloning.add("tpl")
    with pytest.raises(VMOSError, match="copying or changing"):
        core.storage.clean(["temp"], ADM)
    core._cloning.discard("tpl")
    with pytest.raises(VMOSError, match="Nothing was chosen"):
        core.storage.clean([], ADM)


# ---- the web API -----------------------------------------------------------------------------------------------------------------
def test_the_api_needs_a_signed_in_console_and_the_admin_password_to_clear(site):
    c, core, cfg = site
    j = c.get("/api/storage").json()
    assert j["total"] > 0 and j["uses"][-1]["key"] == "outside" and "cleanup" in j and j["thresholds"]["low"] > j["thresholds"]["critical"]
    f = Path(cfg.images_dir) / ".dl-old.part"
    write(f, 1)
    age(f, 1)
    bad = c.post("/api/storage/clean", json={"ids": ["temp"], "admin_password": "nope"}, headers=H)
    assert bad.status_code in (401, 403) and f.exists()
    ok = c.post("/api/storage/clean", json={"ids": ["temp"], "admin_password": ADM}, headers=H)
    assert ok.status_code == 200 and ok.json()["done"] == ["temp"] and not f.exists()
    assert c.get("/api/storage?refresh=true").status_code == 200
    c.cookies.clear()
    assert c.get("/api/storage").status_code == 401
    assert c.post("/api/storage/clean", json={"ids": ["temp"], "admin_password": ADM}, headers=H).status_code == 401
