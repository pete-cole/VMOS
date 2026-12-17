"""Domain-bound machines and domain users in the portal: binding (by name and by hand), who may be given a domain machine, and signing in with a domain account."""
import shutil

import pytest

from conftest import ADM, VOL
from vmos.accounts import LoginError
from vmos.core import VMOS, VMOSError
from vmos.crypto import StreamEnc
from vmos.directory import DirError
from vmos.portal import Portal, PortalAuth

ALICE = "Alice-Pass-2026!x"
DOM_PW = "Domain-Pass-2026!x"


class FakeRuntime:
    def __init__(self, cfg): self.cfg, self.vm = cfg, None
    @property
    def active(self): return self.vm
    def start(self, vm, sock, ram_state=None, key=None, vnc_display=0):
        (self.cfg.ram_dir / vm["id"] / "outbox").mkdir(parents=True, exist_ok=True)
        self.vm = vm["id"]
        return {"vnc": "127.0.0.1:5900", "vnc_password": "x", "resumed": bool(ram_state)}
    def freeze(self, out, key):
        out.write_bytes(b"VMOSRAM1" + StreamEnc(key).seal(b"ram")); self.stop()
    def stop(self):
        shutil.rmtree(self.cfg.ram_dir / self.vm, ignore_errors=True); self.vm = None


class Clock:
    def __init__(self): self.t = 1_000_000.0
    def __call__(self): return self.t


class FakeDir:
    """The parts of the directory that the domain code asks: its names, the joined computers, its users and the sign-in check."""
    def __init__(self):
        self.guest = {"computers": [{"name": "DC1", "controller": True}, {"name": "PC1", "controller": False}, {"name": "PC2", "controller": False}]}
        self.people = {"alice": DOM_PW, "bob": DOM_PW, "carol": DOM_PW}
        self.off = {"carol"}
        self.down = False
        self.asked = []

    def conf(self): return {"netbios": "CORP", "domain": "corp.local"}
    def joined(self): return [c for c in self.guest["computers"] if not c.get("controller")]
    def users(self): return [{"name": n.capitalize() if n != "alice" else "alice", "disabled": n in self.off} for n in self.people] + [{"name": "Administrator", "disabled": False}]
    def verify_user(self, name, password):
        self.asked.append(name)
        if self.down:
            raise DirError("The directory server is not running right now.")
        if name.lower() in self.people and self.people[name.lower()] == password and name.lower() not in self.off:
            return {"ok": True, "name": name.capitalize() if name != "alice" else "alice", "display": name.title()}
        return {"ok": False, "reason": "wrong"}


@pytest.fixture
def world(cfg):
    core = VMOS(cfg, runtime=FakeRuntime(cfg))
    core.init(VOL, ADM)
    real_dir, core.directory = core.directory, FakeDir()
    clock = Clock()
    portal = Portal(core, clock=clock)
    core.portal = portal
    pcs = {n: core.create_vm(n, 0.01, 256, 1) for n in ("PC1", "PC2", "Spare")}
    yield core, portal, clock, pcs
    portal.stop()
    core.directory = real_dir
    if core.vault.unlocked:
        core.lock()


def test_a_machine_named_like_a_joined_computer_is_bound_by_itself(world):
    core, _, _, pcs = world
    core.domacc.sync(core.directory.guest["computers"])
    by = {m["name"]: m for m in core.domacc.machines()}
    assert by["PC1"]["bound"] == "PC1" and by["PC2"]["bound"] == "PC2" and by["PC1"]["auto"]
    assert by["Spare"]["bound"] is None and by["Spare"]["suggest"] is None
    assert core.domacc.is_bound(pcs["PC1"]["id"]) and not core.domacc.is_bound(pcs["Spare"]["id"])


def test_a_private_machine_is_never_bound_and_one_computer_cannot_have_two_machines(world):
    core, _, _, pcs = world
    core.directory.guest["computers"].append({"name": "PC3", "controller": False})
    u = core.create_user("dave", ALICE, "user", ADM)
    mine = core.create_vm("PC3", 0.01, 256, 1, owner=u["id"])                        # named like a joined computer, but it is a person's private machine
    core.domacc.sync(core.directory.guest["computers"])
    assert not core.domacc.is_bound(mine["id"]) and core.domacc.is_bound(pcs["PC2"]["id"])
    with pytest.raises(VMOSError, match="private"):
        core.domacc.bind(mine["id"], "PC3", ADM)
    assert core.domacc.bind(pcs["Spare"]["id"], "PC3", ADM)["bound"] == "PC3"        # by hand, to a computer that has another name
    with pytest.raises(VMOSError, match="already"):
        core.domacc.bind(pcs["PC1"]["id"], "pc3", ADM)


def test_binding_by_hand_needs_a_joined_computer_and_the_admin_password(world):
    core, _, _, pcs = world
    with pytest.raises(VMOSError, match="joined"):
        core.domacc.bind(pcs["Spare"]["id"], "Nowhere", ADM)
    with pytest.raises(Exception):
        core.domacc.bind(pcs["Spare"]["id"], "PC1", "wrong-admin-password")
    assert core.domacc.bind(pcs["Spare"]["id"], "pc1", ADM)["bound"] == "PC1"
    core.domacc.unbind(pcs["Spare"]["id"], ADM)
    assert not core.domacc.is_bound(pcs["Spare"]["id"])
    assert not any(m["bound"] for m in core.domacc.machines() if m["name"] == "Spare")
    acts = [e.get("action") for e in core.audit.read(80) if e["event"] == "admin.ok"]
    assert "domain.bind" in acts and "domain.unbind" in acts                          # each change is in the audit log


def test_the_computer_leaving_the_domain_unbinds_the_machine_and_its_users(world):
    core, portal, _, pcs = world
    core.domacc.sync(core.directory.guest["computers"])
    core.domacc.assign("alice", pcs["PC1"]["id"], ADM)
    core.directory.guest["computers"] = [c for c in core.directory.guest["computers"] if c["name"] != "PC1"]
    core.domacc.sync(core.directory.guest["computers"])
    assert not core.domacc.is_bound(pcs["PC1"]["id"]) and core.domacc.assigned_vm("alice") is None


def test_only_domain_users_can_be_given_a_domain_machine(world):
    core, _, _, pcs = world
    core.domacc.sync(core.directory.guest["computers"])
    pc1, spare = pcs["PC1"]["id"], pcs["Spare"]["id"]
    local = core.create_user("erin", ALICE, "user", ADM)
    with pytest.raises(VMOSError, match="computer of the domain"):
        core.assign_vm(pc1, local["id"], False, ADM)                                   # a local account cannot take it
    with pytest.raises(VMOSError, match="not a computer of the domain"):
        core.domacc.assign("alice", spare, ADM)                                        # and a machine that is not bound has no domain users
    with pytest.raises(VMOSError, match="no domain user"):
        core.domacc.assign("nobody", pc1, ADM)
    with pytest.raises(VMOSError, match="switched off"):
        core.domacc.assign("carol", pc1, ADM)
    with pytest.raises(VMOSError, match="runs the domain|run the domain"):
        core.domacc.assign("Administrator", pc1, ADM)
    assert core.domacc.assign("bob", pc1, ADM)["vm"] == pc1
    core.domacc.assign("bob", pcs["PC2"]["id"], ADM)                                   # one machine each: the second replaces the first
    assert core.domacc.assigned_vm("BOB") == pcs["PC2"]["id"]
    assert [a["user"] for a in core.domacc.assignments()] == ["Bob"]
    core.domacc.unassign("bob", ADM)
    assert core.domacc.assigned_vm("bob") is None


def test_a_domain_user_signs_in_to_the_portal_and_is_given_their_computer(world):
    core, portal, clock, pcs = world
    core.domacc.sync(core.directory.guest["computers"])
    pc1 = pcs["PC1"]["id"]
    core.domacc.assign("bob", pc1, ADM)
    with pytest.raises(LoginError):
        portal.login("CORP\\bob", "wrong-password-123")
    s = portal.login("CORP\\bob", DOM_PW)                                              # the short domain name, a backslash and the account name
    st = portal.state(s)
    assert s.domain and st["domain"]["sign_in"] == "CORP\\Bob" and st["user"]["role_label"] == "Domain user"
    assert [m["id"] for m in st["machines"]] == [pc1] and st["machines"][0]["state"] == "off"
    st = portal.enter(s, pc1)
    assert st["awake"] == pc1 and core.vmkeys == {}                                    # no person's key: a domain computer is opened the way the console opens any machine
    with pytest.raises(Exception):
        portal.enter(s, pcs["PC2"]["id"])                                              # only the one they were given
    portal.lock(s)
    assert core.runtime.active is None
    with pytest.raises(LoginError):
        portal.unlock(s.token, "not-the-password")
    portal.unlock(s.token, DOM_PW)
    assert not s.locked
    portal.logout(s.token)
    with pytest.raises(PortalAuth):
        portal.session(s.token)


def test_a_plain_name_is_the_domains_unless_a_local_account_has_it(world):
    core, portal, _, pcs = world
    core.domacc.sync(core.directory.guest["computers"])
    core.domacc.assign("alice", pcs["PC1"]["id"], ADM)
    s = portal.login("alice", DOM_PW)                                                  # no local alice: this is the domain's
    assert s.domain
    portal.logout(s.token)
    core.create_user("alice", ALICE, "user", ADM)                                      # now there is one, and a plain name goes to it
    local = portal.login("alice", ALICE)
    assert not local.domain
    portal.logout(local.token)
    dom = portal.login("corp\\alice", DOM_PW)                                          # the domain's own spelling is always the domain's
    assert dom.domain
    with pytest.raises(LoginError):
        portal.login("OTHER\\alice", DOM_PW)                                           # a different domain's name is not ours


def test_a_good_domain_password_without_a_computer_is_told_why(world):
    core, portal, _, pcs = world
    with pytest.raises(LoginError, match="no computer has been given"):
        portal.login("CORP\\bob", DOM_PW)
    with pytest.raises(LoginError, match="Wrong user name or password"):
        portal.login("CORP\\bob", "nope-nope-nope-1")                                  # a wrong password says nothing about the account


def test_an_unreachable_directory_says_so_and_a_flood_is_held_back(world):
    core, portal, _, pcs = world
    core.directory.down = True
    with pytest.raises(LoginError, match="not running"):
        portal.login("CORP\\bob", DOM_PW)
    core.directory.down = False
    for _ in range(5):
        with pytest.raises(LoginError):
            portal.login("CORP\\bob", "bad-bad-bad-bad1")
    n = len(core.directory.asked)
    with pytest.raises(Exception, match="Too many"):
        portal.login("CORP\\bob", DOM_PW)                                              # five wrong in a row: the account is held back, and the directory is not even asked
    assert len(core.directory.asked) == n


def test_losing_the_account_or_the_assignment_signs_the_person_out_and_freezes_the_machine(world):
    core, portal, _, pcs = world
    core.domacc.sync(core.directory.guest["computers"])
    pc1 = pcs["PC1"]["id"]
    core.domacc.assign("bob", pc1, ADM)
    s = portal.login("CORP\\bob", DOM_PW)
    portal.enter(s, pc1)
    assert core.runtime.active == pc1
    core.domacc.user_gone("bob")                                                       # deleted or switched off in the directory
    assert core.runtime.active is None and core.domacc.assigned_vm("bob") is None
    with pytest.raises(PortalAuth):
        portal.session(s.token)
    core.domacc.assign("bob", pc1, ADM)
    s = portal.login("CORP\\bob", DOM_PW)
    core.domacc.unassign("bob", ADM)
    with pytest.raises(PortalAuth):
        portal.session(s.token)


def test_deleting_the_machine_forgets_its_binding(world):
    core, _, _, pcs = world
    core.domacc.sync(core.directory.guest["computers"])
    core.domacc.assign("bob", pcs["PC1"]["id"], ADM)
    core.delete_vm(pcs["PC1"]["id"], ADM)
    assert core.domacc.assigned_vm("bob") is None and not core.domacc.is_bound(pcs["PC1"]["id"])
