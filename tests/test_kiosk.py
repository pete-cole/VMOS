"""Browser-only (kiosk) machines: site lists, the configuration disc, building a person's machine from the kiosk disc,
picking up changed sites, and the portal's Shut down."""
import io
import json
import os
import time

import pycdlib
import pytest

from conftest import ADM, VOL
from test_portal import Clock, FakeRuntime
from vmos import kiosk
from vmos.core import VMOS, VMLocked, VMOSError
from vmos.crypto import PolicyError
from vmos.portal import Portal

FIRST, OWN = "First-Pass-2026!xy", "Alice-Own-2026!xyz"
SITES = [{"name": "Intranet", "url": "https://intranet.example.com/"}, {"name": "HR", "url": "https://hr.example.com/portal"}]


class PoweringRuntime(FakeRuntime):
    """A guest that answers the ACPI power button (or ignores it)."""
    down = False
    stubborn = False

    def request_powerdown(self):
        self.down = not self.stubborn

    def exited(self):
        return self.vm if self.down else None

    def kill(self):
        self.down = False
        if self.vm:
            self.stop()


def make_iso(path, mb=2, label="KIOSKTEST"):
    data = os.urandom(mb << 20)
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, vol_ident=label)
    iso.add_fp(io.BytesIO(data), len(data), "/DATA.BIN;1")
    iso.write(str(path))
    iso.close()
    return data


@pytest.fixture
def world(cfg):
    core = VMOS(cfg, runtime=PoweringRuntime(cfg))
    core.init(VOL, ADM)
    clock = Clock()
    portal = Portal(core, clock=clock)
    cfg.images_dir.mkdir(parents=True, exist_ok=True)
    yield core, portal, clock
    portal.stop()
    if core.vault.unlocked:
        core.lock()


def wait_done(core, uid, secs=20):
    end = time.time() + secs
    while time.time() < end:
        j = core.provisions.get(uid)
        if j and j["status"] in ("done", "error"):
            return j
        time.sleep(0.05)
    raise AssertionError(f"machine was not built: {core.provisions.get(uid)}")


def sign_up(core, portal, name="alice", sites=SITES, recovery=False):
    """Invite a person to the browser-only role, let them choose their own password, and wait for their machine. Returns (session, uid, vid)."""
    uid = core.invite_person(name, "kiosk", FIRST, name.title(), recovery, ADM, sites=sites)["user"]["id"]
    s = portal.first_password(portal.login(name, FIRST).token, FIRST, OWN)
    return s, uid, wait_done(core, uid)["vm"]


# ---- site lists -------------------------------------------------------------------------------------------------------------

def test_sites_are_cleaned_and_bad_ones_refused():
    out = kiosk.clean_sites([{"name": " Intranet ", "url": "intranet.example.com"}, "https://hr.example.com/x?y=1", {"url": "https://intranet.example.com"}, "intranet.example.com"])
    assert out == [{"name": "Intranet", "url": "https://intranet.example.com"}, {"name": "hr.example.com", "url": "https://hr.example.com/x?y=1"}]
    assert kiosk.clean_url("http://10.0.0.5:8080/app") == "http://10.0.0.5:8080/app"
    for bad in ("javascript:alert(1)", "http://user:pw@x.example.com/", "ftp://x.example.com", "exa mple.com", "http://", "https://x..example.com", "http://x.example.com:99999/",
                "file:///etc/passwd", "mailto:a@b.example", "data:text/html,hi", "https://x.example.com/\nnext", "a" * 600):
        with pytest.raises(PolicyError):
            kiosk.clean_url(bad)
    with pytest.raises(PolicyError):
        kiosk.clean_sites([{"url": f"https://h{i}.example.com"} for i in range(kiosk.MAX_SITES + 1)])
    with pytest.raises(PolicyError):
        kiosk.clean_sites("https://x.example.com")


def test_the_configuration_disc_carries_the_list_and_its_label():
    cfg = kiosk.config("Alice A", "Web apps only", kiosk.clean_sites(SITES), True)
    data = kiosk.config_iso(cfg)
    assert kiosk.read_config(data) == cfg and cfg["restrict"] is True
    iso = pycdlib.PyCdlib()
    iso.open_fp(io.BytesIO(data))
    assert iso.pvd.volume_identifier.strip().decode() == kiosk.LABEL == "VMOSKIOSK"
    iso.close()
    assert kiosk.digest(cfg) == kiosk.digest(json.loads(json.dumps(cfg))) != kiosk.digest({**cfg, "restrict": False})


# ---- roles and people ---------------------------------------------------------------------------------------------------------

def test_the_browser_only_role_is_built_in_and_roles_can_be_set_to_it(world):
    core, portal, clock = world
    r = {x["name"]: x for x in core.roles()}["kiosk"]
    assert r["builtin"] and r["machine"] == "kiosk" and r["kind"] == "user" and r["mem"] == 1024 and r["restrict"] is True and r["sites"] == []
    mine = core.save_role("web-staff", {"label": "Web staff", "machine": "kiosk", "sites": SITES, "restrict": False, "mem": 2048, "template": "ignored"}, ADM, True)
    assert mine["machine"] == "kiosk" and mine["template"] == "" and mine["sites"] == SITES and mine["restrict"] is False
    for bad in ({"kind": "admin"}, {"mem": 512}, {"machine": "floppy"}, {"sites": [{"url": "javascript:alert(1)"}]}):
        with pytest.raises(PolicyError):
            core.save_role("web-staff", bad, ADM, False)
    with pytest.raises(PolicyError):
        core.save_role("none-kiosk", {"machine": "template"}, ADM, True)       # a template role must name its template
    roles = {x["name"]: x for x in core.roles()}
    assert roles["user"]["machine"] == "none"


def test_people_get_their_own_copy_of_the_role_list(world):
    core, portal, clock = world
    core.save_role("kiosk", {"sites": SITES}, ADM, False)
    a = core.invite_person("alice", "kiosk", FIRST, "Alice A", False, ADM)
    b = core.invite_person("bobby", "kiosk", FIRST, "", False, ADM, sites=[SITES[1], {"name": "Payroll", "url": "payroll.example.com"}])
    assert a["user"]["sites"] == SITES
    assert [x["name"] for x in b["user"]["sites"]] == ["HR", "Payroll"] and b["user"]["sites"][1]["url"] == "https://payroll.example.com"
    core.save_role("kiosk", {"sites": SITES[:1]}, ADM, False)                  # changing the pool later does not move anyone's own list
    assert core.accounts.get(a["user"]["id"])["sites"] == SITES
    with pytest.raises(PolicyError):
        core.invite_person("carol", "user", FIRST, "", False, ADM, sites=SITES)  # a role without the browser machine has no use for sites
    with pytest.raises(PolicyError):
        core.invite_person("dave", "kiosk", FIRST, "", False, ADM, sites=[{"url": "ftp://x.example.com"}])
    u = core.set_sites(a["user"]["id"], [SITES[1]], ADM)
    assert u["sites"] == [SITES[1]]
    uid = core.invite_person("erin", "user", FIRST, "", False, ADM)["user"]["id"]
    with pytest.raises(PolicyError):
        core.set_sites(uid, SITES, ADM)
    core.set_user(uid, ADM, role="kiosk")                                       # moved into the browser role: starts from the role's list
    assert core.accounts.get(uid)["sites"] == SITES[:1]


# ---- building the machine -----------------------------------------------------------------------------------------------------

def test_without_the_disc_nothing_is_built_and_the_message_says_how(world):
    core, portal, clock = world
    st = core.kiosk_status()
    assert not st["ready"] and "build.sh" in st["build"]
    uid = core.invite_person("alice", "kiosk", FIRST, "Alice A", False, ADM, sites=SITES)["user"]["id"]
    core.accounts.activate(uid, FIRST, OWN)
    with pytest.raises(VMOSError, match="build.sh"):
        core.provision(uid)


def test_a_person_gets_a_private_browser_machine_with_their_sites(world):
    core, portal, clock = world
    iso = core.cfg.images_dir / kiosk.IMAGE
    make_iso(iso, mb=2)
    blob = iso.read_bytes()
    assert core.kiosk_status()["ready"]
    lib = {r["name"]: r for r in core.images_list()}
    assert kiosk.IMAGE in lib and "locked-down web browser" in lib[kiosk.IMAGE]["note"]
    r = core.invite_person("alice", "kiosk", FIRST, "Alice A", True, ADM, sites=SITES)
    uid = r["user"]["id"]
    s = portal.login("alice", FIRST)
    s = portal.first_password(s.token, FIRST, OWN)
    j = wait_done(core, uid)
    assert j["status"] == "done", j
    vm = core.index.vm(j["vm"])
    assert vm["name"] == "Alice A's browser" and vm["mem"] == 1024 and vm["cpus"] == 2 and vm["has_cdrom"] and vm["profile"] == "virtio"
    assert core.accounts.keyed(vm["id"]) and uid in core.accounts.holders(vm["id"])
    with pytest.raises(VMLocked):
        core._store(vm["id"], "unattend")                                       # the person running the server cannot read it, config disc included
    with pytest.raises(VMLocked):
        core.open_vm(vm["id"])
    # with the person's key: the sealed disc is the very one in the library, and the config disc holds exactly their sites
    pv = core.accounts.authenticate("alice", OWN)
    core.unlock_vm(vm["id"], uid, pv[1])
    try:
        cd = core._store(vm["id"], "cdrom")
        assert cd.read(0, 4096) == blob[:4096] and cd.read(len(blob) - 8192, 8192) == blob[-8192:]
        conf = kiosk.read_config(core._store(vm["id"], "unattend").read(0, 1 << 20))
        assert conf["bookmarks"] == SITES and conf["person"] == "Alice A" and conf["restrict"] is True and conf["title"] == "Web apps only"
        assert core.index.kv_get(f"unattend:{vm['id']}") and core.index.kv_get(f"kiosk:{vm['id']}") == kiosk.digest(conf)
    finally:
        core._forget_key(vm["id"])


def test_a_failed_build_leaves_nothing_behind(world, monkeypatch):
    core, portal, clock = world
    make_iso(core.cfg.images_dir / kiosk.IMAGE, mb=2)
    uid = core.invite_person("alice", "kiosk", FIRST, "Alice A", False, ADM, sites=SITES)["user"]["id"]
    core.accounts.activate(uid, FIRST, OWN)
    before = {v["id"] for v in core.index.vms()}
    dirs = {p for p in core.cfg.vault_dir.rglob("*") if p.is_dir()}
    monkeypatch.setattr(core, "_write_disc", lambda *a, **k: (_ for _ in ()).throw(VMOSError("disk full")))
    core.provision(uid)
    j = wait_done(core, uid)
    assert j["status"] == "error" and "disk full" in j["error"]
    assert {v["id"] for v in core.index.vms()} == before and [u for u in core.accounts.list() if u["id"] == uid][0]["machines"] == []
    assert {p for p in core.cfg.vault_dir.rglob("*") if p.is_dir()} == dirs      # not even an empty folder


def test_changed_sites_reach_the_machine_before_it_wakes_and_a_frozen_one_starts_fresh(world):
    core, portal, clock = world
    make_iso(core.cfg.images_dir / kiosk.IMAGE, mb=2)
    s, uid, vid = sign_up(core, portal)
    portal.enter(s, vid)
    assert core.runtime.active == vid
    portal.lock(s)                                                              # frozen: its memory is saved
    assert (core._vmdir(vid) / "ram.state.enc").exists()
    started = []                                                                # what the hypervisor was asked to resume from
    real_start = core.runtime.start
    core.runtime.start = lambda vm, sock, ram_state=None, *a, **k: (started.append(ram_state), real_start(vm, sock, ram_state, *a, **k))[1]
    core.set_sites(uid, [SITES[1], {"name": "Wiki", "url": "https://wiki.example.com"}], ADM)
    s = portal.unlock(s.token, OWN)
    portal.enter(s, vid)
    assert core.runtime.active == vid
    assert started == [None]                                                    # a machine frozen with the old list is not resumed: it starts fresh
    assert not (core._vmdir(vid) / "ram.state.enc").exists() and not (core._vmdir(vid) / "ram.state.failed").exists()
    core.runtime.start = real_start
    pv = core.accounts.authenticate("alice", OWN)
    core.unlock_vm(vid, uid, pv[1])
    assert [b["name"] for b in kiosk.read_config(core._store(vid, "unattend").read(0, 1 << 20))["bookmarks"]] == ["HR", "Wiki"]
    assert core.kiosk_sync(vid, uid) is False                                    # nothing more to do while it is awake / unchanged



def test_an_unchanged_list_lets_a_frozen_machine_resume(world):
    core, portal, clock = world
    make_iso(core.cfg.images_dir / kiosk.IMAGE, mb=2)
    s, uid, vid = sign_up(core, portal)
    portal.enter(s, vid)
    portal.lock(s)
    started = []
    real_start = core.runtime.start
    core.runtime.start = lambda vm, sock, ram_state=None, *a, **k: (started.append(ram_state), real_start(vm, sock, ram_state, *a, **k))[1]
    s = portal.unlock(s.token, OWN)
    portal.enter(s, vid)
    assert len(started) == 1 and started[0] is not None and started[0].name == "ram.state.enc"       # nothing changed: it picks up where it left off


# ---- extra allowed hosts (sign-in and redirect addresses) -------------------------------------------------------------------

def test_allowed_hosts_are_cleaned_and_bad_ones_refused():
    assert kiosk.clean_hosts(["Login.MicrosoftOnline.com", "https://m365.cloud.microsoft/x?y=1", "*.office.com", "intranet", "10.1.2.3:8443", "login.microsoftonline.com", " "]) == \
        ["login.microsoftonline.com", "m365.cloud.microsoft", "office.com", "intranet", "10.1.2.3"]
    assert kiosk.clean_hosts("a.example.com\nb.example.com") == ["a.example.com", "b.example.com"]
    assert kiosk.clean_hosts(None) == []
    for bad in (["a b"], ["bad_host.com"], ["http://"], ["-x.com"], ["x" * 300], [{"a": 1}]):
        with pytest.raises(PolicyError):
            kiosk.clean_hosts(bad)
    with pytest.raises(PolicyError):
        kiosk.clean_hosts([f"h{i}.example.com" for i in range(kiosk.MAX_ALLOW + 1)])
    assert "allow" not in kiosk.config("A", "T", [], True)                       # empty list: same configuration (and digest) as before this existed
    assert kiosk.config("A", "T", [], True, ["x.example.com"])["allow"] == ["x.example.com"]


def test_a_role_carries_allowed_hosts_and_a_change_reaches_every_machine_in_it(world):
    core, portal, clock = world
    make_iso(core.cfg.images_dir / kiosk.IMAGE, mb=2)
    s, uid, vid = sign_up(core, portal)
    assert core.kiosk_config(uid).get("allow") is None
    role = core.save_role("kiosk", {"allow": ["login.example.com", "https://sso.example.com/start"]}, ADM, False)
    assert role["allow"] == ["login.example.com", "sso.example.com"] and role["restrict"] is True
    assert core.accounts.role("kiosk")["allow"] == ["login.example.com", "sso.example.com"]
    with pytest.raises(PolicyError):
        core.save_role("kiosk", {"allow": ["not a host"]}, ADM, False)
    assert core.accounts.role("kiosk")["allow"] == ["login.example.com", "sso.example.com"]      # a refused change changes nothing
    assert core.kiosk_config(uid)["allow"] == ["login.example.com", "sso.example.com"]
    portal.lock(s)
    s = portal.unlock(s.token, OWN)
    portal.enter(s, vid)                                                        # the next wake picks the new rule up (a fresh start)
    pv = core.accounts.authenticate("alice", OWN)
    core.unlock_vm(vid, uid, pv[1])
    assert kiosk.read_config(core._store(vid, "unattend").read(0, 1 << 20))["allow"] == ["login.example.com", "sso.example.com"]

# ---- shut down ---------------------------------------------------------------------------------------------------------------

def test_shut_down_switches_the_machine_off_and_lets_go_of_its_key(world):
    core, portal, clock = world
    make_iso(core.cfg.images_dir / kiosk.IMAGE, mb=2)
    s, uid, vid = sign_up(core, portal)
    with pytest.raises(VMOSError, match="isn't running"):
        portal.shutdown(s)
    portal.enter(s, vid)
    assert core.runtime.active == vid and vid in core.vmkeys
    st = portal.shutdown(s)
    assert core.runtime.active is None and vid not in core.vmkeys and portal.running is None
    assert core.index.vm(vid)["state"] == "dormant" and st["awake"] is None
    assert not (core._vmdir(vid) / "ram.state.enc").exists()                    # off means off: nothing frozen
    portal.enter(s, vid)                                                        # and it starts again from the disc
    assert core.runtime.active == vid


def test_a_machine_that_ignores_the_power_button_can_be_forced_off(world):
    core, portal, clock = world
    make_iso(core.cfg.images_dir / kiosk.IMAGE, mb=2)
    s, uid, vid = sign_up(core, portal)
    portal.enter(s, vid)
    core.runtime.stubborn = True
    core_shutdown = core.shutdown_active
    core.shutdown_active = lambda vid=None, timeout=45: core_shutdown(vid, timeout=0.5)         # do not wait the full 40 seconds in a test
    with pytest.raises(VMOSError, match="Force off"):
        portal.shutdown(s)
    assert core.runtime.active == vid                                           # still running, key still held
    portal.shutdown(s, force=True)
    assert core.runtime.active is None and vid not in core.vmkeys


def test_a_machine_that_switches_itself_off_does_not_leave_its_key_in_memory(world):
    core, portal, clock = world
    make_iso(core.cfg.images_dir / kiosk.IMAGE, mb=2)
    s, uid, vid = sign_up(core, portal)
    portal.enter(s, vid)
    core.runtime.down = True                                                    # the guest powers itself off (its own Shut down)
    core.reap()
    portal.state(s)
    portal.sweep()
    assert core.runtime.active is None and vid not in core.vmkeys
