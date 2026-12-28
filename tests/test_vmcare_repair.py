"""VM Care auto-repair: the safe sequence (restore point first, apply, verify) for the restart and rollback actions. Driven by a fake core."""
from vmos.vmcare.repair import run_fix, action_for


class FakeCore:
    def __init__(self, running=False, snaps=None, open_ok=True):
        self._running = running
        self._snaps = list(snaps or [])        # newest-first: [{"id": ...}, ...]
        self.open_ok = open_ok
        self.snapshot_fails = False
        self.calls = []

    def is_running(self, vid):
        return self._running

    def snapshot(self, vid, kind="manual", actor=None):
        if self.snapshot_fails:
            raise RuntimeError("the restore-point list is full")
        s = {"id": f"sp{len(self._snaps)}", "kind": kind}
        self._snaps = [s] + self._snaps
        self.calls.append(("snapshot", kind))
        return s

    def snapshots(self, vid):
        return list(self._snaps)

    def restore(self, vid, sid):
        self.calls.append(("restore", sid))
        self._running = False

    def open_vm(self, vid, actor=None):
        self.calls.append(("open_vm",))
        self._running = self.open_ok

    def stop_active(self, vid):
        self.calls.append(("stop_active",))
        self._running = False


def kinds(c):
    return [x[0] for x in c.calls]


# ---- mapping ----
def test_conditions_map_to_the_implemented_actions_only():
    assert action_for("crashed") == "restart"
    assert action_for("crash_loop") == "rollback"
    assert action_for("wont_boot") == "rollback"
    assert action_for("low_memory") == ""           # raise-memory not implemented yet -> recommend-only
    assert action_for("security_behaviour") == ""   # SmartSecurity handles it
    assert action_for("nonsense") == ""


# ---- restart ----
def test_restart_takes_a_point_then_boots_a_stopped_machine():
    c = FakeCore(running=False)
    r = run_fix(c, "vm1", "restart")
    assert r["ok"] and r["action"] == "restart"
    assert kinds(c) == ["snapshot", "open_vm"]       # restore point first, then boot
    assert c.is_running("vm1")


def test_restart_does_nothing_if_already_running():
    c = FakeCore(running=True)
    r = run_fix(c, "vm1", "restart")
    assert r["ok"] is False and c.calls == []        # no point, no boot


def test_restart_reports_failure_if_it_does_not_come_up():
    c = FakeCore(running=False, open_ok=False)
    r = run_fix(c, "vm1", "restart")
    assert r["ok"] is False and kinds(c) == ["snapshot", "open_vm"]


def test_restart_aborts_if_the_restore_point_cannot_be_taken():
    c = FakeCore(running=False)
    c.snapshot_fails = True
    r = run_fix(c, "vm1", "restart")
    assert r["ok"] is False and "nothing was changed" in r["detail"]
    assert "open_vm" not in kinds(c)                 # never touched the machine


# ---- rollback ----
def test_rollback_saves_the_current_state_then_restores_the_point_before_the_head():
    c = FakeCore(running=False, snaps=[{"id": "A"}, {"id": "B"}, {"id": "C"}])
    r = run_fix(c, "vm1", "rollback")
    assert r["ok"] and c.calls == [("snapshot", "auto"), ("restore", "B")]    # B is pts[1], the point before the live head A


def test_rollback_stops_a_running_machine_first():
    c = FakeCore(running=True, snaps=[{"id": "A"}, {"id": "B"}])
    r = run_fix(c, "vm1", "rollback")
    assert r["ok"] and c.calls == [("snapshot", "auto"), ("stop_active",), ("restore", "B")]


def test_rollback_needs_a_point_before_the_head():
    c = FakeCore(running=False, snaps=[{"id": "A"}])       # only the live head
    r = run_fix(c, "vm1", "rollback")
    assert r["ok"] is False and "no earlier restore point" in r["detail"].lower()
    assert "restore" not in kinds(c)


def test_rollback_aborts_if_the_safety_point_cannot_be_taken():
    c = FakeCore(running=False, snaps=[{"id": "A"}, {"id": "B"}])
    c.snapshot_fails = True
    r = run_fix(c, "vm1", "rollback")
    assert r["ok"] is False and "restore" not in kinds(c)


# ---- guards ----
def test_an_unimplemented_action_changes_nothing():
    c = FakeCore(running=False)
    r = run_fix(c, "vm1", "raise-memory")
    assert r["ok"] is False and c.calls == []
