"""Roles, templates, invitations and building a person's machine from a template."""
import os
import time

import pytest

from conftest import ADM, VOL
from test_portal import Clock, FakeRuntime
from vmos.accounts import LoginError
from vmos.blockstore import SECTOR
from vmos.core import VMOS, VMLocked, VMOSError
from vmos.crypto import PolicyError
from vmos.portal import Portal, PortalAuth, PortalLocked, PortalMustChange

FIRST, OWN, OWN2 = "First-Pass-2026!xy", "Alice-Own-2026!xyz", "Bobby-Own-2026!xyz"
MB = 1 << 20


@pytest.fixture
def world(cfg):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    core.init(VOL, ADM)
    clock = Clock()
    portal = Portal(core, clock=clock)
    # a finished, switched-off machine with something on its disk: the start of a disk, and a block far into it
    g = core.create_vm("Golden Mint", 0.02, 512, 2)
    st = core._store(g["id"])
    st.write(0, b"BOOT" * 1024)
    st.write(8 * MB, b"APPS" * 1024)
    st.flush()
    yield core, portal, clock, g["id"]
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


def test_built_in_roles_exist_and_custom_roles_are_checked(world):
    core, portal, clock, g = world
    names = {r["name"]: r for r in core.roles()}
    assert {"admin", "auditor", "user"} <= set(names) and names["admin"]["kind"] == "admin" and names["admin"]["builtin"]
    r = core.save_role("linux-user", {"label": "Linux user", "mem": 4096, "cpus": 2, "software": ["firefox", " git ", "firefox"],
                                      "folders": [{"name": "Team documents", "access": "write"}, {"name": "bad", "access": "root"}]}, ADM, True)
    assert r["software"] == ["firefox", "git"] and r["folders"] == [{"name": "Team documents", "access": "write"}] and r["kind"] == "user"
    for bad in ({"kind": "root"}, {"mem": 10}, {"cpus": 500}, {"idle_s": 5}, {"idle_s": 900, "max_s": 700}, {"template": "nope"}):
        with pytest.raises(PolicyError):
            core.save_role("linux-user", bad, ADM, False)
    with pytest.raises(PolicyError):
        core.save_role("Bad Name", {}, ADM, True)
    with pytest.raises(PolicyError):
        core.save_role("linux-user", {}, ADM, True)                    # already there
    with pytest.raises(PolicyError):
        core.save_role("admin", {"kind": "user"}, ADM, False)           # a built-in role keeps its kind
    with pytest.raises(Exception):
        core.save_role("x-role", {}, "not the admin password", True)
    with pytest.raises(PolicyError):
        core.delete_role("admin", ADM)
    core.delete_role("linux-user", ADM)
    assert "linux-user" not in {r["name"] for r in core.roles()}


def test_only_a_clean_switched_off_machine_can_become_a_template(world):
    core, portal, clock, g = world
    iso = core.create_vm("Installing", 0.01, 256, 1)
    core.index.x("UPDATE vms SET has_cdrom=1 WHERE id=?", iso["id"])
    with pytest.raises(VMOSError, match="installation"):
        core.make_template(iso["id"], "x", "", ADM)
    u = core.accounts.create("zed", "Zed-Pass-2026!xyz", "user")
    private = core.create_vm("Zed's", 0.01, 256, 1, owner=u["id"])
    with pytest.raises(VMOSError, match="private"):
        core.make_template(private["id"], "x", "", ADM)
    core.open_vm(g)
    with pytest.raises(VMOSError, match="switched off"):
        core.make_template(g, "Mint", "", ADM)
    core.stop_active()
    with pytest.raises(Exception):
        core.make_template(g, "Mint", "", "wrong admin password")
    made = core.make_template(g, "Mint 22", "", ADM)
    assert made["label"] == "Mint 22" and made["vm_id"] != g and made["source"] == g          # a new, separate copy: the machine itself is left alone
    t = made["vm_id"]
    with pytest.raises(VMOSError, match="already a template called"):
        core.make_template(g, "mint 22", "", ADM)
    with pytest.raises(VMOSError, match="already a template"):
        core.make_template(t, "Copy of the copy", "", ADM)
    core.save_role("mint", {"template": t}, ADM, True)
    with pytest.raises(VMOSError, match="mint"):
        core.drop_template(t, ADM)                                        # a role still uses it
    with pytest.raises(VMOSError, match="mint"):
        core.delete_vm(t, ADM)
    assert core.templates()[0]["roles"] == ["mint"]


def test_an_invited_person_must_choose_their_own_password_before_anything(world):
    core, portal, clock, g = world
    t = core.make_template(g, "Mint", "", ADM)["vm_id"]
    core.save_role("mint", {"template": t, "mem": 1024}, ADM, True)
    r = core.invite_person("alice", "mint", FIRST, "Alice A", False, ADM)
    uid = r["user"]["id"]
    assert r["user"]["state"] == "invited" and r["recovery_code"] is None
    assert core.accounts.ix.q("SELECT pub FROM users WHERE id=?", uid)[0]["pub"] == ""           # no key pair exists yet
    with pytest.raises(LoginError):
        portal.login("alice", "Wrong-Pass-2026!xyz")
    s = portal.login("alice", FIRST)
    assert s.pending and s.priv is None and portal.state(s)["must_change"]
    for call in (lambda: portal.session(s.token), lambda: portal.enter(s, "x")):
        with pytest.raises((PortalMustChange, PortalLocked)):
            call()
    with pytest.raises(PolicyError):
        portal.first_password(s.token, FIRST, "short")
    with pytest.raises(PolicyError):
        portal.first_password(s.token, FIRST, FIRST)                      # it has to be their own
    with pytest.raises(LoginError):
        portal.first_password(s.token, "Not-The-First-2026!x", OWN)
    assert core.accounts.get(uid)["state"] == "invited" and core.provisions.get(uid) is None
    portal.first_password(s.token, FIRST, OWN)
    assert not s.pending and s.priv is not None
    assert core.accounts.ix.q("SELECT pub FROM users WHERE id=?", uid)[0]["pub"]
    with pytest.raises(LoginError):
        portal.login("alice", FIRST)                                      # the first password is dead for good
    assert portal.login("alice", OWN).priv is not None


def test_what_the_administrator_typed_cannot_open_the_machine(world):
    """The machine is made after the person's own password exists, so the first password is never a key to it."""
    core, portal, clock, g = world
    t = core.make_template(g, "Mint", "", ADM)["vm_id"]
    core.save_role("mint", {"template": t}, ADM, True)
    r = core.invite_person("alice", "mint", FIRST, "", False, ADM)
    uid = r["user"]["id"]
    s = portal.login("alice", FIRST)
    portal.first_password(s.token, FIRST, OWN)
    assert wait_done(core, uid)["status"] == "done"
    vid = core.provisions[uid]["vm"]
    row = core.accounts.ix.q("SELECT wrapped_priv, salt, kt, km, kp FROM users WHERE id=?", uid)[0]
    from vmos.crypto import derive, unwrap
    with pytest.raises(Exception):                                       # the first password does not unwrap the person's private key
        unwrap(derive(FIRST, bytes.fromhex(row["salt"]), row["kt"], row["km"], row["kp"]), bytes.fromhex(row["wrapped_priv"]), b"user:" + uid.encode())
    assert core.accounts.holders(vid) == [uid]


def test_the_machine_is_a_re_encrypted_copy_that_only_its_owner_can_read(world):
    core, portal, clock, g = world
    t = core.make_template(g, "Mint", "", ADM)["vm_id"]
    core.save_role("mint", {"template": t, "mem": 1024, "cpus": 1}, ADM, True)
    people = {}
    for n, own in (("alice", OWN), ("bob", OWN2)):
        uid = core.invite_person(n, "mint", FIRST, "", False, ADM)["user"]["id"]
        s = portal.login(n, FIRST)
        portal.first_password(s.token, FIRST, own)
        assert wait_done(core, uid)["status"] == "done"
        people[n] = (uid, core.provisions[uid]["vm"], s)
    (au, av, asess), (bu, bv, bsess) = people["alice"], people["bob"]
    assert av != bv != g
    vm = core.index.vm(av)
    assert vm["mem"] == 1024 and vm["cpus"] == 1 and vm["name"] == "alice's Mint" and not vm["has_cdrom"]
    assert core.accounts.keyed(av) and core.accounts.holders(av) == [au] and core.accounts.holders(bv) == [bu]
    with pytest.raises(VMLocked):
        core._store(av)                                                   # the operator cannot read a person's machine
    with pytest.raises(VMLocked):
        core.open_vm(av)
    core.unlock_vm(av, au, bytes(asess.priv))
    st = core._store(av)
    assert st.read(0, 4096) == b"BOOT" * 1024 and st.read(8 * MB, 4096) == b"APPS" * 1024 and st.read(4 * MB, 4096) == bytes(4096)
    core._forget_key(av)
    with pytest.raises(VMLocked):
        core.unlock_vm(av, bu, bytes(bsess.priv))                          # bob's key does not open alice's machine
    raw = lambda vid: (core._vmdir(vid) / "disk0" / "disk.xts").read_bytes()[:SECTOR]
    assert raw(av) != raw(g) != raw(bv) and raw(av) != raw(bv)             # three machines, three different ciphertexts of the same plaintext
    ls = [t for t in core.audit.read(200) if t["event"] == "vm.cloned"]
    assert len(ls) == 2 and all(e["template"] == t for e in ls)
    # the person sees it in the portal and can wake it
    st = portal.state(asess)
    assert [m["id"] for m in st["machines"]] == [av] and st["provision"] is None
    portal.enter(asess, av)
    assert core.runtime.active == av


def test_a_recovery_code_made_at_invitation_opens_the_machine_that_is_built_later(world):
    core, portal, clock, g = world
    t = core.make_template(g, "Mint", "", ADM)["vm_id"]
    core.save_role("mint", {"template": t}, ADM, True)
    r = core.invite_person("alice", "mint", FIRST, "", True, ADM)
    code, uid = r["recovery_code"], r["user"]["id"]
    assert code and code.count("-") >= 5
    assert core.accounts.ix.q("SELECT recpub FROM users WHERE id=?", uid)[0]["recpub"] and code not in str(core.accounts.ix.q("SELECT * FROM users"))
    s = portal.login("alice", FIRST)
    portal.first_password(s.token, FIRST, OWN)
    wait_done(core, uid)
    vid = core.provisions[uid]["vm"]
    assert core.accounts.has_recovery(vid)
    other = core.create_user("carol", "Carol-Pass-2026!xyz", "user", ADM)
    with pytest.raises(VMOSError, match="recovery"):
        core.recover_vm(vid, "AAAAAAAA-BBBBBBBB-CCCCCCCC-DDDDDDDD-EEEEEEEE-FFFFFFF", other["id"], ADM)
    core.recover_vm(vid, code, other["id"], ADM)
    assert sorted(core.accounts.holders(vid)) == sorted([uid, other["id"]])
    cs = portal.login("carol", "Carol-Pass-2026!xyz")
    portal.enter(cs, vid)                                                  # break-glass worked, and it is in the log
    assert core.runtime.active == vid and any(e["event"] == "vm.recovered" for e in core.audit.read(300))


def test_a_role_without_a_template_builds_nothing_and_says_so(world):
    core, portal, clock, g = world
    uid = core.invite_person("alice", "user", FIRST, "", False, ADM)["user"]["id"]
    with pytest.raises(VMOSError, match="not chosen"):
        core.provision(uid)                                                # not active yet
    s = portal.login("alice", FIRST)
    portal.first_password(s.token, FIRST, OWN)
    assert core.provisions.get(uid) is None and portal.state(s)["machines"] == []
    with pytest.raises(VMOSError, match="no template"):
        core.provision(uid)


def test_a_failed_copy_leaves_nothing_behind(world, monkeypatch):
    core, portal, clock, g = world
    t = core.make_template(g, "Mint", "", ADM)["vm_id"]
    core.save_role("mint", {"template": t}, ADM, True)
    uid = core.invite_person("alice", "mint", FIRST, "", False, ADM)["user"]["id"]
    s = portal.login("alice", FIRST)
    before = set(os.listdir(core.cfg.vault_dir / "vms"))
    def boom(src, dst, progress=None):
        dst.write(0, b"x" * 4096)
        raise OSError("disk went away")
    monkeypatch.setattr(core, "_copy_sparse", boom)
    portal.first_password(s.token, FIRST, OWN)
    j = wait_done(core, uid)
    assert j["status"] == "error" and "could not be prepared" in j["error"]
    assert set(os.listdir(core.cfg.vault_dir / "vms")) == before and core.accounts.list()[0]["machines"] == []
    assert not core._cloning and core.vmkeys == {}
    monkeypatch.undo()
    core.provision(uid)                                                    # and it can simply be tried again
    assert wait_done(core, uid)["status"] == "done"


def test_a_template_being_copied_cannot_be_started_or_deleted(world):
    core, portal, clock, g = world
    t = core.make_template(g, "Mint", "", ADM)["vm_id"]
    core._cloning.add(t)
    with pytest.raises(VMOSError, match="copied"):
        core.open_vm(t)
    with pytest.raises(VMOSError, match="copied"):
        core.delete_vm(t, ADM)


def test_invitations_expire_and_can_be_renewed_only_before_first_sign_in(world):
    core, portal, clock, g = world
    uid = core.invite_person("alice", "user", FIRST, "", False, ADM)["user"]["id"]
    core.index.x("UPDATE users SET expires=? WHERE id=?", time.time() - 5, uid)
    with pytest.raises(LoginError, match="expired"):
        portal.login("alice", FIRST)
    r = core.reinvite(uid, "", ADM)
    assert r["initial_password"] and r["initial_password"] != FIRST
    with pytest.raises(LoginError):
        portal.login("alice", FIRST)                                      # the old first password no longer works
    s = portal.login("alice", r["initial_password"])
    portal.first_password(s.token, r["initial_password"], OWN)
    with pytest.raises(PolicyError, match="already"):
        core.reinvite(uid, "", ADM)                                       # a chosen password cannot be reset: it protects the keys
    with pytest.raises(PolicyError):
        core.invite_person("alice", "user", FIRST, "", False, ADM)        # names are unique
    with pytest.raises(PolicyError):
        core.invite_person("dave", "nonexistent", FIRST, "", False, ADM)
    with pytest.raises(PolicyError):
        core.invite_person("dave", "user", "weak", "", False, ADM)


def test_a_role_sets_how_long_before_its_people_are_locked_out(world):
    core, portal, clock, g = world
    core.save_role("careful", {"idle_s": 120, "max_s": 3600}, ADM, True)
    core.create_user("cat", "Cat-Pass-2026!xyz", "careful", ADM)
    core.create_user("dog", "Dog-Pass-2026!xyz", "user", ADM)
    cat, dog = portal.login("cat", "Cat-Pass-2026!xyz"), portal.login("dog", "Dog-Pass-2026!xyz")
    clock.t += 130
    portal.sweep()
    assert cat.locked and not dog.locked                                  # the careful role locks after 2 minutes, everyone else after 10
    clock.t += 600
    portal.sweep()
    assert dog.locked
    clock.t += 3000
    portal.sweep()
    assert cat.token not in portal.sessions                               # and its longest session is an hour


def test_role_kind_reaches_the_session_and_changing_role_takes_effect_at_once(world):
    core, portal, clock, g = world
    u = core.create_user("erin", "Erin-Pass-2026!xyz", "auditor", ADM)
    s = portal.login("erin", "Erin-Pass-2026!xyz")
    assert s.kind == "auditor" and portal.state(s)["user"]["kind"] == "auditor"
    core.set_user(u["id"], ADM, None, "admin")
    portal.session(s.token, live=False)
    assert s.kind == "admin"
    core.set_user(u["id"], ADM, None, "user")
    portal.session(s.token, live=False)
    assert s.kind == "user"
    with pytest.raises(PolicyError):
        core.set_user(u["id"], ADM, None, "no-such-role")


def test_audit_view_names_people_and_checks_the_chain(world):
    core, portal, clock, g = world
    uid = core.invite_person("alice", "user", FIRST, "", False, ADM)["user"]["id"]
    s = portal.login("alice", FIRST)
    v = core.audit_view()
    assert v["chain_ok"] and any(e.get("actor_name") == "alice" for e in v["events"] if e["event"] == "portal.login")
    assert not any(FIRST in str(e) for e in v["events"])                 # a password never reaches the log
