"""The VM Care service: on/off switch, the collection tick, and the overview the page reads. Driven by a fake core."""
import pytest

from vmos.vmcare.service import VmCare


class FakeVuln:
    def __init__(self, rows):
        self.rows = rows
    def machines(self):
        return self.rows


class FakeSmart:
    def __init__(self, quarantined=()):
        self.q = set(quarantined)
    def is_quarantined(self, vid):
        return vid in self.q


class FakeIndex:
    def __init__(self):
        self.kv = {}
    def kv_get(self, k, default=None):
        return self.kv.get(k, default)
    def kv_set(self, k, v):
        self.kv[k] = v


class FakeCore:
    def __init__(self, rows, quarantined=(), running=()):
        self.index = FakeIndex()
        self.vuln = FakeVuln(rows)
        self.smart = FakeSmart(quarantined)
        self.running = set(running)
        self.admin_calls = []
        self.snaps = {}            # vid -> newest-first list
        self.repair_calls = []
    def is_running(self, vid):
        return vid in self.running
    def admin(self, pw, action, *a, **k):
        if pw != "GOOD":
            raise ValueError("bad admin password")
        self.admin_calls.append(action)
    def snapshot(self, vid, kind="manual", actor=None):
        s = {"id": f"{vid}-sp{len(self.snaps.get(vid, []))}"}
        self.snaps.setdefault(vid, []).insert(0, s)
        self.repair_calls.append(("snapshot", vid))
        return s
    def snapshots(self, vid):
        return list(self.snaps.get(vid, []))
    def restore(self, vid, sid):
        self.repair_calls.append(("restore", vid, sid))
        self.running.discard(vid)
    def open_vm(self, vid, actor=None):
        self.repair_calls.append(("open_vm", vid))
        self.running.add(vid)


def row(vid, name="m", family="", state="stopped", critical=0, exploited=0, **extra):
    return {"vid": vid, "name": name, "family": family, "state": state,
            "sev": {"critical": critical, "high": 0, "medium": 0, "low": 0, "unknown": 0}, "exploited": exploited, **extra}


def test_off_by_default_and_the_tick_does_nothing():
    care = VmCare(FakeCore([row("vm1", exploited=3)]))
    assert care.enabled() is False
    care.tick(now=1000)
    assert care.overview() == {"on": False, "ran": 0.0, "machines": [], "counts": {"critical": 0, "high": 0, "medium": 0, "info": 0}}


def test_enabling_needs_the_admin_password():
    care = VmCare(FakeCore([]))
    with pytest.raises(ValueError):
        care.set_enabled(True, "WRONG")
    assert care.enabled() is False
    assert care.set_enabled(True, "GOOD") is True
    assert care.c.admin_calls == ["vmcare.enable"]


def test_a_tick_turns_signals_into_alerts():
    core = FakeCore([row("vm1", name="Win11", family="windows", exploited=2),
                     row("vm2", name="Ubuntu", family="linux", critical=4)],
                    quarantined=["vm2"], running=["vm1", "vm2"])
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.tick(now=1000)
    ov = care.overview()
    assert ov["on"] is True and ov["ran"] == 1000
    by = {m["vid"]: m for m in ov["machines"]}
    assert set(by) == {"vm1", "vm2"}
    assert {a["id"] for a in by["vm1"]["alerts"]} == {"missing_critical_patches"} and by["vm1"]["worst"] == "critical"   # exploited
    assert {a["id"] for a in by["vm2"]["alerts"]} == {"missing_critical_patches", "security_behaviour"} and by["vm2"]["worst"] == "critical"  # quarantined + critical patches
    assert ov["machines"][0]["worst"] == "critical"                      # worst-first ordering
    assert ov["counts"]["critical"] >= 2


def test_host_outside_template_and_private_rows_are_skipped():
    core = FakeCore([row("real", exploited=1),
                     row("host", exploited=9, host=True),
                     row("out", exploited=9, outside=True),
                     row("tpl", exploited=9, template=True),
                     row("priv", exploited=9, private=True)])
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.tick(now=1000)
    assert {m["vid"] for m in care.overview()["machines"]} == {"real"}


def test_switching_off_clears_the_alerts():
    core = FakeCore([row("vm1", exploited=1)])
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.tick(now=1000)
    assert care.overview()["machines"]
    care.set_enabled(False, "GOOD")
    assert care.overview()["machines"] == [] and care.enabled() is False


def test_collection_is_throttled_then_refreshes():
    core = FakeCore([row("vm1", exploited=1)])
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.tick(now=1000)
    assert len(care.overview()["machines"]) == 1
    core.vuln.rows = []                                                   # the machine's weakness was patched
    care.tick(now=1030)                                                  # within the 60s window: not re-collected yet
    assert len(care.overview()["machines"]) == 1
    care.tick(now=1100)                                                  # window passed: refreshed
    assert care.overview()["machines"] == []


def test_the_tick_never_raises_even_if_a_source_throws():
    core = FakeCore([row("vm1", exploited=1)])
    core.vuln.machines = lambda: (_ for _ in ()).throw(RuntimeError("scan unavailable"))
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.tick(now=1000)                                                  # must not raise
    assert care.overview()["machines"] == []


def test_a_reported_crash_raises_a_restart_fix():
    core = FakeCore([row("vm1", name="Win11")])            # the machine is stopped (not in running)
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.note_crash("vm1", 134)                            # core.reap reports an abnormal exit
    care.tick(now=1000)
    m = {x["vid"]: x for x in care.overview()["machines"]}["vm1"]
    crash = [a for a in m["alerts"] if a["id"] == "crashed"]
    assert crash and crash[0]["action"] == "restart"       # the Fix now button will run a restart


def test_fix_now_runs_the_action_and_records_the_outcome():
    core = FakeCore([row("vm1")])
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.note_crash("vm1", 1)
    out = care.fix("vm1", "crashed", "GOOD")
    assert out["result"]["ok"] and out["result"]["action"] == "restart"
    assert ("open_vm", "vm1") in core.repair_calls and core.repair_calls[0][0] == "snapshot"   # restore point first
    assert care.overview()["machines"] and care.overview()["machines"][0].get("last_fix")


def test_fix_now_needs_the_admin_password():
    core = FakeCore([row("vm1")])
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.note_crash("vm1", 1)
    with pytest.raises(ValueError):
        care.fix("vm1", "crashed", "WRONG")
    assert core.repair_calls == []                         # nothing attempted without the password


def test_fix_now_refuses_a_condition_with_no_action():
    core = FakeCore([row("vm1", critical=3)])
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    out = care.fix("vm1", "missing_critical_patches", "GOOD")
    assert out["result"]["ok"] is False and core.repair_calls == []
