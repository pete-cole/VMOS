"""The VM Care detection engine: agentless observations -> alerts. Pure, so tested on made-up observations."""
from vmos.vmcare import engine, catalog
from vmos.vmcare.engine import evaluate, worst_severity


def ids(alerts):
    return {a.id for a in alerts}


def one(alerts, cid):
    m = [a for a in alerts if a.id == cid]
    assert len(m) == 1, f"expected exactly one {cid}, got {ids(alerts)}"
    return m[0]


def test_nothing_is_reported_for_a_healthy_machine():
    assert evaluate({"os": "linux", "state": "running", "recent_crashes": 0,
                     "mem_used": 1 * 2**30, "mem_alloc": 4 * 2**30, "host_can_give": True,
                     "disk_free_pct": 60, "patches": {"exploited": 0, "critical": 0},
                     "security": {"flagged": False, "quarantined": False}}) == []


def test_missing_signals_never_raise_a_false_alert():
    # an almost-empty obs: nothing is known, so nothing is claimed
    assert evaluate({"os": "windows"}) == []
    assert evaluate({}) == []


def test_a_single_crash_and_a_crash_loop_do_not_both_fire():
    a = evaluate({"os": "linux", "state": "crashed", "recent_crashes": 1})
    assert ids(a) == {"crashed"} and one(a, "crashed").severity == "high"
    b = evaluate({"os": "linux", "state": "crashed", "recent_crashes": 4})
    assert ids(b) == {"crash_loop"} and one(b, "crash_loop").severity == "critical"   # the loop supersedes the single crash


def test_wont_boot_fires_on_that_state():
    assert "wont_boot" in ids(evaluate({"state": "wontboot"}))


def test_out_of_memory_fires_only_when_nearly_all_is_used():
    assert ids(evaluate({"mem_used": 3.9 * 2**30, "mem_alloc": 4 * 2**30})) == {"low_memory"}
    assert evaluate({"mem_used": 2 * 2**30, "mem_alloc": 4 * 2**30}) == []
    assert "host_memory_pressure" in ids(evaluate({"host_can_give": False}))


def test_disk_nearly_full_escalates_when_very_low():
    assert one(evaluate({"disk_free_pct": 6}), "disk_nearly_full").severity == "high"
    assert one(evaluate({"disk_free_pct": 2}), "disk_nearly_full").severity == "critical"
    assert evaluate({"disk_free_pct": 40}) == []


def test_exploited_patches_outrank_merely_critical_ones():
    assert one(evaluate({"patches": {"exploited": 2, "critical": 5}}), "missing_critical_patches").severity == "critical"
    assert one(evaluate({"patches": {"exploited": 0, "critical": 5}}), "missing_critical_patches").severity == "high"
    assert evaluate({"patches": {"exploited": 0, "critical": 0}}) == []


def test_security_quarantine_outranks_a_flag():
    assert one(evaluate({"security": {"quarantined": True}}), "security_behaviour").severity == "critical"
    assert one(evaluate({"security": {"flagged": True}}), "security_behaviour").severity == "high"


def test_windows_only_conditions_never_fire_on_linux_or_unknown():
    w = {"os": "windows", "clock_skew_sec": 900, "stopped_services": ["W32Time", "Netlogon"]}
    assert ids(evaluate(w)) == {"clock_drift", "services_stopped"}
    assert evaluate({**w, "os": "linux"}) == []        # not applicable to Linux
    assert evaluate({**w, "os": ""}) == []             # never guessed when the OS is unknown


def test_small_clock_skew_is_tolerated():
    assert evaluate({"os": "windows", "clock_skew_sec": 120}) == []     # under Kerberos' 5-minute tolerance
    assert "clock_drift" in ids(evaluate({"os": "windows", "clock_skew_sec": -600}))


def test_alerts_come_back_worst_first_and_worst_severity_agrees():
    a = evaluate({"os": "windows", "state": "crashed", "recent_crashes": 5, "disk_free_pct": 50,
                  "mem_used": 3.95 * 2**30, "mem_alloc": 4 * 2**30, "security": {"flagged": True}})
    assert a[0].severity == "critical"                                  # the crash loop leads
    assert worst_severity(a) == "critical"
    sev = [engine.RANK[x.severity] for x in a]
    assert sev == sorted(sev, reverse=True)


def test_every_catalog_condition_is_well_formed_and_reachable():
    seen = set()
    for obs in ({"os": "linux", "state": "crashed", "recent_crashes": 1},
                {"state": "crashed", "recent_crashes": 9},
                {"state": "wontboot"},
                {"mem_used": 4 * 2**30, "mem_alloc": 4 * 2**30},
                {"host_can_give": False},
                {"disk_free_pct": 1},
                {"patches": {"exploited": 1}},
                {"security": {"quarantined": True}},
                {"os": "windows", "clock_skew_sec": 900},
                {"os": "windows", "stopped_services": ["W32Time"]}):
        seen |= ids(evaluate(obs))
    assert seen == set(catalog.CONDITIONS), f"unreachable: {set(catalog.CONDITIONS) - seen}"
    for c in catalog.CONDITIONS.values():
        assert c.severity in engine.RANK and c.osk in ("both", "linux", "windows")
        assert c.title and c.why and c.fix                              # every condition has a recommendation
        assert isinstance(c.outside, bool)
