"""Templates: a machine is copied into a template, a template is copied into a new, named machine, and that machine is given to a person."""
import threading
import time

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from test_portal import FakeRuntime
from test_portal_api import Echo, EchoHandler, FakeRuntime as ApiRuntime, H, post
from vmos.api import create_app
from vmos.core import VMOS, VMOSError

MB = 1 << 20
PATTERN = {0: b"BOOT" * 1024, 8 * MB: b"APPS" * 1024}


def fill(core, vid):
    st = core._store(vid)
    for off, data in PATTERN.items():
        st.write(off, data)
    st.flush()


def contents(core, vid):
    st = core._store(vid)
    return {off: st.read(off, len(data)) for off, data in PATTERN.items()}


@pytest.fixture
def world(cfg):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    core.init(VOL, ADM)
    g = core.create_vm("Golden Mint", 0.02, 512, 2)["id"]
    fill(core, g)
    yield core, g
    if core.vault.unlocked:
        for j in core.tpl_jobs.values():
            end = time.time() + 10
            while j["status"] in ("queued", "copying") and time.time() < end:
                time.sleep(0.05)
        try:
            core.lock()
        except Exception:
            pass


def raw(core, vid):
    return (core._vmdir(vid) / "disk0" / "disk.xts").read_bytes()[:512]


def wait_job(core, jid, secs=20):
    end = time.time() + secs
    while time.time() < end:
        j = next((x for x in core.template_jobs() if x["id"] == jid), None)
        if j and j["status"] in ("done", "error"):
            return j
        time.sleep(0.05)
    raise AssertionError("the copy never finished")


# ---- a machine into a template ----------------------------------------------------------------------------------------------------
def test_a_machine_is_copied_into_a_template_and_left_as_it_was(world):
    core, g = world
    before = {r["id"] for r in core.index.vms()}
    out = core.make_template(g, "Mint 22", "Browser and office", ADM)
    t = out["vm_id"]
    assert t != g and out == {"vm_id": t, "label": "Mint 22", "source": g}
    assert {r["id"] for r in core.index.vms()} == before | {t}
    assert core.index.vm(g)["name"] == "Golden Mint" and not core.index.q("SELECT 1 FROM templates WHERE vm_id=?", g)         # the machine is still an ordinary machine
    assert contents(core, t) == PATTERN == contents(core, g)
    assert raw(core, t) != raw(core, g)                                                                                      # re-encrypted: its own ciphertext
    assert core.accounts.keyed(t) is False and t not in core.vmkeys                                                           # sealed with the vault's keys, like any machine of the server
    assert core.index.vm(t)["size"] == core.index.vm(g)["size"] and core.index.vm(t)["mem"] == 512 and core.index.vm(t)["cpus"] == 2
    row = next(x for x in core.templates() if x["vm_id"] == t)
    assert row["label"] == "Mint 22" and row["note"] == "Browser and office" and row["copy"] is True and row["from_name"] == "Golden Mint" and row["vm_name"] == "Mint 22"
    assert core.is_template_copy(t) and not core.is_template_copy(g)
    ev = [e for e in core.audit.read(50) if e["event"] == "template.create"]
    assert ev and ev[-1]["vm"] == t and ev[-1]["source"] == g and ev[-1]["label"] == "Mint 22"
    assert not core._cloning and not any(j["status"] in ("queued", "copying") for j in core.tpl_jobs.values())


def test_the_template_keeps_the_machines_firmware_display_network_and_drivers_settings(world):
    core, g = world
    for k in ("uefi", "display", "offline", "drivers"):
        core.index.kv_set(f"{k}:{g}", "virtio" if k == "display" else 1)
    ns = core._new_store(g, 4096, "nvram")
    ns.write(0, b"NVRAM" * 100)
    ns.flush()
    t = core.make_template(g, "Win base", "", ADM)["vm_id"]
    assert [core.index.kv_get(f"{k}:{t}") for k in ("uefi", "display", "offline", "drivers")] == ["1", "virtio", "1", "1"]
    assert core._store(t, "nvram").read(0, 500) == b"NVRAM" * 100
    m = core.make_machine(t, "Win one", 0, 0, ADM)["vm_id"]
    assert [core.index.kv_get(f"{k}:{m}") for k in ("uefi", "display", "offline", "drivers")] == ["1", "virtio", "1", "1"]
    assert core._store(m, "nvram").read(0, 500) == b"NVRAM" * 100


def test_only_a_clean_switched_off_ordinary_machine_can_be_copied_into_a_template(world, monkeypatch):
    core, g = world
    iso = core.create_vm("Installing", 0.01, 256, 1)["id"]
    core.index.x("UPDATE vms SET has_cdrom=1 WHERE id=?", iso)
    with pytest.raises(VMOSError, match="installation"):
        core.make_template(iso, "x", "", ADM)
    u = core.accounts.create("zed", "Zed-Pass-2026!xyz", "user")
    private = core.create_vm("Zed's", 0.01, 256, 1, owner=u["id"])["id"]
    with pytest.raises(VMOSError, match="private"):
        core.make_template(private, "x", "", ADM)
    core.open_vm(g)
    with pytest.raises(VMOSError, match="switched off"):
        core.make_template(g, "Mint", "", ADM)
    core.stop_active()
    with pytest.raises(Exception):
        core.make_template(g, "Mint", "", "wrong admin password")
    assert not core.templates()                                                                                               # nothing was made by the refusals
    monkeypatch.setattr(core.domacc, "is_bound", lambda vid: vid == g)
    with pytest.raises(VMOSError, match="domain"):
        core.make_template(g, "Mint", "", ADM)
    monkeypatch.undo()
    t = core.make_template(g, "Mint", "", ADM)["vm_id"]
    with pytest.raises(VMOSError, match="already a template called"):
        core.make_template(g, "MINT", "", ADM)                                                                                # names tell templates apart
    with pytest.raises(VMOSError, match="already a template"):
        core.make_template(t, "Copy of it", "", ADM)                                                                          # to change one: make a machine from it first
    with pytest.raises(VMOSError, match="Give the template a name"):
        core._clean_name("\x01 ", "template")
    assert core.make_template(g, "", "", ADM)["label"] == "Golden Mint"                                                       # no name given: the machine's own


def test_it_will_not_copy_over_a_machine_that_wakes_up_meanwhile(world):
    core, g = world
    gate = threading.Event()
    real = core._copy_sparse

    def slow(src, dst, progress=None):
        gate.wait(10)
        return real(src, dst, progress)
    core._copy_sparse = slow
    job = core.make_template(g, "Mint", "", ADM, wait=False)
    end = time.time() + 5
    while g not in core._cloning and time.time() < end:
        time.sleep(0.02)
    with pytest.raises(VMOSError, match="copied"):
        core.open_vm(g)                                                                                                       # not while its disk is being copied
    with pytest.raises(VMOSError, match="copied"):
        core.delete_vm(g, ADM)
    gate.set()
    assert wait_job(core, job["id"])["status"] == "done"
    core.open_vm(g)


# ---- a template into a new machine ------------------------------------------------------------------------------------------------
def test_a_template_becomes_a_new_named_machine_that_is_listed_with_the_machines(world):
    core, g = world
    t = core.make_template(g, "Mint 22", "", ADM)["vm_id"]
    out = core.make_machine(t, "Front desk PC", 1024, 1, ADM)
    m = out["vm_id"]
    assert out["name"] == "Front desk PC" and out["template"] == t and m not in (g, t)
    vm = core.index.vm(m)
    assert vm["name"] == "Front desk PC" and vm["mem"] == 1024 and vm["cpus"] == 1 and vm["state"] == "dormant" and not vm["has_cdrom"]
    assert contents(core, m) == PATTERN and len({raw(core, g), raw(core, t), raw(core, m)}) == 3
    assert core.accounts.keyed(m) is False and not core.is_template_copy(m) and not core.index.q("SELECT 1 FROM templates WHERE vm_id=?", m)
    assert core.index.kv_get(f"madefrom:{m}") == "Mint 22"
    assert [e for e in core.audit.read(50) if e["event"] == "vm.from_template"][-1]["vm"] == m
    out2 = core.make_machine(t, "Back office PC", 0, 0, ADM)                                                                  # as many as are wanted, from the one template
    assert core.index.vm(out2["vm_id"])["mem"] == 512 and core.index.vm(out2["vm_id"])["cpus"] == 2
    assert raw(core, m) != raw(core, out2["vm_id"])
    core.open_vm(m)                                                                                                            # it starts like any machine of the server
    assert core.is_running(m)
    core.stop_active()


def test_the_new_machine_can_be_given_to_a_person_who_alone_can_then_open_it(world):
    core, g = world
    uid = core.create_user("alice", "Alice-Pass-2026!z", "user", ADM)["id"]
    t = core.make_template(g, "Mint", "", ADM)["vm_id"]
    m = core.make_machine(t, "Alice's PC", 0, 0, ADM)["vm_id"]
    core.assign_vm(m, uid, False, ADM)
    end = time.time() + 30
    while core.assign_status(m)["status"] == "copying" and time.time() < end:
        time.sleep(0.05)
    assert core.assign_status(m)["status"] == "done"
    assert core.accounts.keyed(m) and core.accounts.holders(m) == [uid]
    with pytest.raises(Exception, match="belongs to a person"):
        core.open_vm(m)
    with pytest.raises(VMOSError, match="template"):
        core.assign_vm(t, uid, False, ADM)                                                                                     # a template itself is nobody's


def test_the_new_machines_name_and_the_admin_password_are_required(world):
    core, g = world
    t = core.make_template(g, "Mint", "", ADM)["vm_id"]
    for bad in ("", "   ", "\x01\x02"):
        with pytest.raises(VMOSError, match="name"):
            core.make_machine(t, bad, 0, 0, ADM)
    with pytest.raises(VMOSError, match="already a machine called"):
        core.make_machine(t, "golden mint", 0, 0, ADM)                                                                         # the source machine has that name
    with pytest.raises(Exception):
        core.make_machine(t, "Desk 1", 0, 0, "wrong admin password")
    with pytest.raises(VMOSError, match="not a template"):
        core.make_machine(g, "Desk 1", 0, 0, ADM)                                                                              # only a template can be copied into a machine
    names = lambda: sorted(v["name"] for v in core.index.vms() if not core.is_template_copy(v["id"]))                          # noqa: E731
    assert names() == ["Golden Mint"]
    core.make_machine(t, "Desk 1", 0, 0, ADM)
    with pytest.raises(VMOSError, match="already a machine called"):
        core.make_machine(t, "DESK 1", 0, 0, ADM)
    assert core.make_machine(t, "Mint", 0, 0, ADM)["name"] == "Mint"                                                          # the template's own name is not a machine's
    assert names() == ["Desk 1", "Golden Mint", "Mint"]


def test_a_template_copy_cannot_be_started_and_is_not_scanned_or_bound_to_the_domain(world):
    core, g = world
    t = core.make_template(g, "Mint", "", ADM)["vm_id"]
    with pytest.raises(VMOSError, match="template"):
        core.open_vm(t)
    assert not core.is_running(t)
    if core.vuln:
        assert t not in {x["vid"] for x in core.vuln.targets()} and g in {x["vid"] for x in core.vuln.targets()}
    assert t not in {x["id"] for x in core.domacc.machines()}
    assert core.overview()["machines"] == 1
    core.fw.sync_machines()
    assert t not in {x["vid"] for x in core.fw.machines()} and core.index.kv_get(f"net:{t}") is None        # it never starts, so it gets no network address
    m = core.make_machine(t, "Desk 1", 0, 0, ADM)["vm_id"]
    core.fw.sync_machines()
    assert m in {x["vid"] for x in core.fw.machines()}                                                      # a machine made from it does, like any other


def test_removing_a_template_deletes_the_copy_only_and_not_while_in_use(world):
    core, g = world
    t = core.make_template(g, "Mint", "", ADM)["vm_id"]
    m = core.make_machine(t, "Desk 1", 0, 0, ADM)["vm_id"]
    core.save_role("mint", {"template": t}, ADM, True)
    with pytest.raises(VMOSError, match="mint"):
        core.drop_template(t, ADM)
    core.save_role("mint", {"template": ""}, ADM, False)
    with pytest.raises(Exception):
        core.drop_template(t, "wrong admin password")
    assert core.index.vm(t)
    vmdir = core._vmdir(t)
    assert vmdir.exists()
    core.drop_template(t, ADM)
    assert not core.templates() and not vmdir.exists() and not core.index.kv_get(f"tplcopy:{t}")
    with pytest.raises(Exception):
        core.index.vm(t)
    assert core.index.vm(g) and contents(core, g) == PATTERN                                                                   # the machine it came from
    assert core.index.vm(m) and contents(core, m) == PATTERN                                                                   # and machines made from it are untouched
    with pytest.raises(VMOSError, match="not a template"):
        core.drop_template(t, ADM)
    assert [e for e in core.audit.read(50) if e["event"] == "template.remove"][-1]["vm"] == t


def test_an_older_template_is_an_ordinary_machine_that_was_flagged_and_stays_one(world):
    core, g = world
    core.index.x("INSERT INTO templates(vm_id,label,note,created) VALUES(?,?,?,?)", g, "Old way", "", 1.0)
    row = core.templates()[0]
    assert row["copy"] is False and row["from_name"] == "" and row["vm_name"] == "Golden Mint"
    m = core.make_machine(g, "From old", 0, 0, ADM)["vm_id"]                                                                   # it can be copied into a machine like any template
    assert contents(core, m) == PATTERN
    core.drop_template(g, ADM)
    assert core.index.vm(g) and not core.templates()                                                                           # it only stops being a template


# ---- in the background, with progress -----------------------------------------------------------------------------------------------
def test_a_copy_in_the_background_reports_progress_and_the_vault_cannot_be_locked_meanwhile(world):
    core, g = world
    with core._prov_mu:                                                                                                         # another copy is running: this one waits its turn
        job = core.make_template(g, "Mint", "", ADM, wait=False)
        assert job["status"] in ("queued", "copying") and job["kind"] == "template" and job["name"] == "Mint" and job["src_name"] == "Golden Mint"
        with pytest.raises(VMOSError, match="already being made"):
            core._tpl_job("template", g, "Golden Mint", "Mint")
        with pytest.raises(VMOSError, match="template is being copied"):
            core.lock()
        assert [j["status"] for j in core.template_jobs()] == ["queued"]
    done = wait_job(core, job["id"])
    assert done["status"] == "done" and done["pct"] == 100 and core.index.vm(done["vm"])["name"] == "Mint"
    assert "run" not in done
    core.dismiss_template_job(job["id"])
    assert core.template_jobs() == []


def test_a_copy_that_fails_leaves_nothing_behind_and_says_so(world, monkeypatch):
    core, g = world
    before = {r["id"] for r in core.index.vms()}
    dirs = {p.name for p in core._vmdir(g).parent.iterdir()}

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(core, "_copy_sparse", boom)
    job = core.make_template(g, "Mint", "", ADM, wait=False)
    done = wait_job(core, job["id"])
    assert done["status"] == "error" and "could not be made" in done["error"] and done["vm"] is None
    assert {r["id"] for r in core.index.vms()} == before and not core.templates() and not core._cloning
    with pytest.raises(VMOSError, match="could not be made"):
        core.make_template(g, "Mint", "", ADM)
    assert [e for e in core.audit.read(50) if e["event"] == "template.copy_failed"]
    assert {p.name for p in core._vmdir(g).parent.iterdir()} == dirs                                                          # no half-made machine on the drive
    monkeypatch.undo()
    assert core.make_template(g, "Mint", "", ADM)["label"] == "Mint"


def test_there_must_be_room_for_the_copy(world, monkeypatch):
    core, g = world
    monkeypatch.setattr(core, "_free_bytes", lambda: 1 << 20)
    with pytest.raises(VMOSError, match="free space"):
        core.make_template(g, "Mint", "", ADM)
    monkeypatch.undo()
    t = core.make_template(g, "Mint", "", ADM)["vm_id"]
    monkeypatch.setattr(core, "_free_bytes", lambda: 1 << 20)
    with pytest.raises(VMOSError, match="free space"):
        core.make_machine(t, "Desk", 0, 0, ADM)
    assert [v["name"] for v in core.index.vms() if not core.is_template_copy(v["id"])] == ["Golden Mint"]


# ---- over HTTP ------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def site(cfg):
    srv = Echo(("127.0.0.1", 0), EchoHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    core = VMOS(cfg, runtime=ApiRuntime(cfg, srv.server_address[1]))
    app = create_app(cfg, core)
    op = TestClient(app)
    assert op.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    g = core.create_vm("Golden Mint", 0.02, 512, 2)["id"]
    fill(core, g)
    yield op, core, g
    app.state.portal.stop()
    if core.vault.unlocked:
        core.lock()
    srv.shutdown()


def api_wait(op, jid, secs=20):
    end = time.time() + secs
    while time.time() < end:
        got = op.get("/api/templates").json()
        j = next((x for x in got["jobs"] if x["id"] == jid), None)
        if j and j["status"] in ("done", "error"):
            return j
        time.sleep(0.1)
    raise AssertionError("the copy never finished")


def test_over_http_a_machine_becomes_a_template_then_a_machine_listed_on_the_machines_page(site):
    op, core, g = site
    r = post(op, "/api/templates", vm=g, label="Linux Mint", note="Browser, office", admin_password="nope")
    assert r.status_code == 401
    r = post(op, "/api/templates", vm=g, label="Linux Mint", note="Browser, office", admin_password=ADM)
    assert r.status_code == 200 and r.json()["status"] in ("queued", "copying", "done") and r.json()["kind"] == "template"
    done = api_wait(op, r.json()["id"])
    assert done["status"] == "done"
    t = done["vm"]
    got = op.get("/api/templates").json()
    row = next(x for x in got["templates"] if x["vm_id"] == t)
    assert row["label"] == "Linux Mint" and row["copy"] is True and row["from_name"] == "Golden Mint"
    vms = {v["id"]: v for v in op.get("/api/vms").json()["vms"]}
    assert g in vms and t not in vms and vms[g]["template"] is False                                                           # the template is not among the machines
    assert post(op, f"/api/templates/{t}/machine", name="", admin_password=ADM).status_code == 422
    assert post(op, f"/api/templates/{t}/machine", name="Front desk PC", admin_password="nope").status_code == 401
    r = post(op, f"/api/templates/{t}/machine", name="Front desk PC", mem_mb=1024, cpus=1, admin_password=ADM)
    assert r.status_code == 200 and r.json()["kind"] == "machine"
    done = api_wait(op, r.json()["id"])
    assert done["status"] == "done"
    vms = {v["id"]: v for v in op.get("/api/vms").json()["vms"]}
    made = vms[done["vm"]]
    assert made["name"] == "Front desk PC" and made["mem"] == 1024 and made["cpus"] == 1 and made["made_from"] == "Linux Mint" and made["private"] is False and made["template"] is False
    assert post(op, f"/api/templates/{t}/machine", name="front DESK pc", admin_password=ADM).status_code == 400                # the same name twice
    assert post(op, f"/api/templates/{g}/machine", name="Other", admin_password=ADM).status_code == 400                         # not a template
    assert post(op, f"/api/vms/{t}/open").status_code == 400
    assert post(op, f"/api/templates/jobs/{done['id']}/dismiss").status_code == 200
    assert all(j["id"] != done["id"] for j in op.get("/api/templates").json()["jobs"])
    assert post(op, f"/api/templates/{t}/delete", admin_password=ADM).status_code == 200
    assert op.get("/api/templates").json()["templates"] == []
    assert done["vm"] in {v["id"] for v in op.get("/api/vms").json()["vms"]}
