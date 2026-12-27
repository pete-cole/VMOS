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
    def is_running(self, vid):
        return vid in self.running
    def admin(self, pw, action, *a, **k):
        if pw != "GOOD":
            raise ValueError("bad admin password")
        self.admin_calls.append(action)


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
