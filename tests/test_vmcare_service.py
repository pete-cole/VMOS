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
        self.kv[k] = str(v)
    def kv_del(self, k):
        self.kv.pop(k, None)
    def kv_list(self, prefix):
        return {k: v for k, v in self.kv.items() if k.startswith(prefix)}


class FakeCore:
    def __init__(self, rows, quarantined=(), running=()):
        self.index = FakeIndex()
        self.vuln = FakeVuln(rows)
        self.smart = FakeSmart(quarantined)
        self.running = set(running)
        self.admin_calls = []
        self.snaps = {}            # vid -> newest-first list
        self.repair_calls = []
        self.cap = {"pressure": 0.0, "mem_free": 10 << 30}   # host-side memory numbers (not pressured by default)
    def capacity(self):
        return self.cap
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
    ov = care.overview()
    assert ov["on"] is False and ov["auto"] is False and ov["ran"] == 0.0 and ov["machines"] == [] and ov["feed"] == [] and ov["days"] == []
    assert ov["counts"] == {"critical": 0, "high": 0, "medium": 0, "info": 0}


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


# ---- slice 2b: the auto-repair sub-switch ----
def test_auto_is_off_by_default_and_needs_the_admin_password():
    care = VmCare(FakeCore([]))
    assert care.auto_enabled() is False
    with pytest.raises(ValueError):
        care.set_auto(True, "WRONG")
    assert care.auto_enabled() is False
    assert care.set_auto(True, "GOOD") is True
    assert "vmcare.auto-on" in care.c.admin_calls
    assert care.overview()["auto"] is True


def test_auto_restarts_a_crashed_machine_on_its_own():
    core = FakeCore([row("vm1", name="Win11")])              # stopped (not running)
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.set_auto(True, "GOOD")
    care.note_crash("vm1", 134)
    care.tick(now=1000)
    assert ("open_vm", "vm1") in core.repair_calls and core.repair_calls[0] == ("snapshot", "vm1")   # restore point first
    lf = {m["vid"]: m for m in care.overview()["machines"]}["vm1"]["last_fix"]
    assert lf["auto"] is True and lf["ok"] is True and lf["action"] == "restart"


def test_auto_off_leaves_a_crashed_machine_alone():
    core = FakeCore([row("vm1")])
    care = VmCare(core)
    care.set_enabled(True, "GOOD")                            # monitoring on, auto off
    care.note_crash("vm1", 1)
    care.tick(now=1000)
    assert core.repair_calls == []                            # nothing restarted automatically
    assert "crashed" in {a["id"] for a in care.overview()["machines"][0]["alerts"]}   # it is still alerted and offers the manual button


def test_auto_never_rolls_back_a_crash_looping_machine():
    core = FakeCore([row("vm1")])
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.set_auto(True, "GOOD")
    for _ in range(3):                                        # three crashes in the window -> crash_loop (rollback, not an auto action)
        care.note_crash("vm1", 1)
    care.tick(now=1000)
    assert core.repair_calls == []                            # no open_vm, no restore: rollback is never automatic
    assert "crash_loop" in {a["id"] for a in care.overview()["machines"][0]["alerts"]}


def test_auto_restart_respects_a_cooldown():
    core = FakeCore([row("vm1")])
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.set_auto(True, "GOOD")
    care.note_crash("vm1", 1)
    care.tick(now=1000)
    assert core.repair_calls.count(("open_vm", "vm1")) == 1
    core.running.discard("vm1")                               # it crashed again very soon after
    care.note_crash("vm1", 1)
    care.tick(now=1120)                                      # still inside the cooldown: not restarted again
    assert core.repair_calls.count(("open_vm", "vm1")) == 1
    held = care.overview()["machines"][0]["last_fix"]
    assert held["auto"] is True


def test_the_brake_holds_off_when_several_machines_are_down_at_once():
    core = FakeCore([row("vm1"), row("vm2")])                 # both crashed at the same time
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.set_auto(True, "GOOD")
    care.note_crash("vm1", 1)
    care.note_crash("vm2", 1)
    care.tick(now=1000)
    assert core.repair_calls == []                            # a host-wide outage: nothing auto-restarted
    for m in care.overview()["machines"]:
        assert m["last_fix"]["held"] is True and m["last_fix"]["auto"] is True


# ---- the activity feed is fed from the tick ----
def test_the_tick_writes_a_heartbeat_and_logs_a_new_condition_once():
    core = FakeCore([row("vm1", name="Win11", exploited=1)])
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.tick(now=1000)
    care.tick(now=1100)                                       # same condition still there on the next collection
    feed = care.overview()["feed"]
    issues = [e for e in feed if e["kind"] == "issue"]
    assert len(issues) == 1 and "Win11" in issues[0]["text"]  # logged when it appeared, not every tick
    assert any(e["kind"] == "scan" for e in feed)             # and a heartbeat line is present


def test_a_cleared_condition_is_logged():
    core = FakeCore([row("vm1", name="Win11", exploited=1)])
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.tick(now=1000)
    core.vuln.rows = [row("vm1", name="Win11")]              # the weakness was patched
    care.tick(now=1100)
    assert any(e["kind"] == "cleared" for e in care.overview()["feed"])


def test_a_reading_change_is_logged_as_a_trail_line_and_readings_are_surfaced():
    core = FakeCore([row("vm1", name="Win11", exploited=1)])
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.tick(now=1000)                                       # baseline reading recorded, no change line yet
    assert not [e for e in care.overview()["feed"] if e["kind"] == "change"]
    checked = {c["vid"]: c for c in care.overview()["checked"]}
    assert checked["vm1"]["exploited"] == 1 and checked["vm1"]["name"] == "Win11"   # "what was checked" surfaces the reading
    core.vuln.rows = [row("vm1", name="Win11", exploited=3)]  # the exploited count moved
    care.tick(now=1100)
    changes = [e for e in care.overview()["feed"] if e["kind"] == "change"]
    assert changes and "1 \u2192 3" in changes[-1]["text"]


def test_an_auto_restart_is_written_to_the_feed():
    core = FakeCore([row("vm1", name="Kiosk")])
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.set_auto(True, "GOOD")
    care.note_crash("vm1", 1)
    care.tick(now=1000)
    assert any(e["kind"] == "repair" and "Kiosk" in e["text"] for e in care.overview()["feed"])


# ---- the one genuinely agentless collector: host memory pressure (from the capacity engine) ----
def test_host_memory_pressure_is_flagged_for_a_running_machine():
    core = FakeCore([row("vm1", name="Big")], running=["vm1"])
    core.cap = {"pressure": 40.0, "mem_free": -1}             # the server is short of memory
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.tick(now=1000)
    m = {x["vid"]: x for x in care.overview()["machines"]}.get("vm1")
    assert m and "host_memory_pressure" in {a["id"] for a in m["alerts"]}
    assert {c["vid"]: c for c in care.overview()["checked"]}["vm1"]["host_mem"] is True


def test_host_memory_pressure_is_not_flagged_for_a_stopped_machine():
    core = FakeCore([row("vm1")])                             # stopped, so it is not demanding memory
    core.cap = {"pressure": 99.0, "mem_free": -5}
    care = VmCare(core)
    care.set_enabled(True, "GOOD")
    care.tick(now=1000)
    ms = {x["vid"]: x for x in care.overview()["machines"]}
    assert "vm1" not in ms or "host_memory_pressure" not in {a["id"] for a in ms["vm1"]["alerts"]}
