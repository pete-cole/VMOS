"""A machine's disk that nothing has been written to since it was last read gives the same list again, so the check does not read it again. Anything that could make the old list wrong
(a write, a failed reading, newer reading code, the Read again button) makes it read. The reading itself is the real one; only the disk reader is replaced, so it can be counted."""
import vulnkit as K
from vmos.vuln import offline, service as svc_mod
from vmos.vuln.offline import Unreadable


def setup(lab, monkeypatch):
    s = lab.svc
    s._read_disk = lab._real_read                                              # the real path (the lab replaces it for its pretend machines)
    calls = []

    def read_machine(store):
        calls.append(1)
        if getattr(read_machine, "fail", None):
            raise Unreadable(read_machine.fail)
        return K.linux_report()
    read_machine.fail = None
    monkeypatch.setattr(offline, "read_machine", read_machine)
    vid = lab.core.create_vm("Alpha", 0.01, 512, 1)["id"]
    return s, vid, calls, read_machine


def run(lab, scope="awake"):
    j = lab.run(lambda: lab.svc.check(scope))
    assert j["state"] == "done", j
    return j


def step(j, name="Alpha"):
    return next(x for x in j["steps"] if x["name"] == f"Reading “{name}”")


def test_a_disk_nothing_was_written_to_is_not_read_again(lab, monkeypatch):
    s, vid, calls, _ = setup(lab, monkeypatch)
    j = run(lab)
    assert len(calls) == 1 and step(j)["text"] == "Done (read from its disk)" and s._mdoc(vid)["disk_fp"]
    first_at = s._mdoc(vid)["report"]["at"]
    lab.clock.advance(3600)
    j = run(lab)
    assert len(calls) == 1                                                       # not read again
    assert "not read again" in step(j)["text"] and step(j)["state"] == "done"
    d = s._mdoc(vid)
    assert d["report"]["at"] > first_at and d["scanned"] == d["report"]["at"]    # but it counts as looked at just now: it is not "stale"
    assert sorted(i["n"] for i in d["report"]["items"]) == sorted(i["n"] for i in K.linux_report()["items"])         # the same list, kept
    assert next(m for m in s.machines() if m["vid"] == vid)["cover"] == "ok"
    assert [g["cve"] for g in s.groups()] == ["CVE-2024-0001", "CVE-2024-0002"]  # still matched against what is known, with no reading


def test_a_write_to_the_disk_makes_it_read_again(lab, monkeypatch):
    s, vid, calls, _ = setup(lab, monkeypatch)
    run(lab)
    st = lab.core._store(vid)
    st.write(4096 * 5, b"a package was installed")
    st.flush()
    run(lab)
    assert len(calls) == 2
    run(lab)
    assert len(calls) == 2                                                       # and when nothing more is written it stays quiet again


def test_opening_and_closing_the_disk_is_not_a_change(lab, monkeypatch):
    s, vid, calls, _ = setup(lab, monkeypatch)
    run(lab)
    lab.core._store(vid).flush()
    lab.core.snapshot(vid)                                                       # a restore point is made from the disk, but writes nothing to it
    run(lab)
    assert len(calls) == 1


def test_the_read_again_button_always_reads(lab, monkeypatch):
    s, vid, calls, _ = setup(lab, monkeypatch)
    run(lab)
    j = lab.run(lambda: s.scan(vid))
    assert j["state"] == "done" and len(calls) == 2


def test_a_failed_reading_is_tried_again_even_though_the_disk_is_the_same(lab, monkeypatch):
    s, vid, calls, rm = setup(lab, monkeypatch)
    run(lab)
    st = lab.core._store(vid)
    st.write(0, b"x"); st.flush()
    rm.fail = "The disk reader could not open it just now."
    run(lab)
    assert len(calls) == 2 and (s._get("attempts", {})[vid] or {}).get("ok") is False
    rm.fail = None
    run(lab)
    assert len(calls) == 3                                                       # the old list is from before the write, and the last reading failed: it reads
    run(lab)
    assert len(calls) == 3


def test_newer_reading_code_reads_everything_again_once(lab, monkeypatch):
    s, vid, calls, _ = setup(lab, monkeypatch)
    run(lab)
    monkeypatch.setattr(svc_mod, "_READER_ID", "a-different-reader")
    run(lab)
    assert len(calls) == 2
    run(lab)
    assert len(calls) == 2


def test_the_daily_check_reads_only_what_is_old_and_changed(lab, monkeypatch):
    s, vid, calls, _ = setup(lab, monkeypatch)
    run(lab, "auto")
    assert len(calls) == 1
    lab.clock.advance(30 * 3600)                                                 # old enough to be read again, but nothing has changed
    j = run(lab, "auto")
    assert len(calls) == 1 and "not read again" in step(j)["text"]


def test_a_report_without_a_disk_is_never_taken_for_one(lab, monkeypatch):
    s, vid, calls, _ = setup(lab, monkeypatch)
    run(lab)
    assert s._mdoc(vid)["disk_fp"]
    s._store_report({"vid": vid, "name": "Alpha"}, s._mdoc(vid)["report"])        # a list that came some other way (no disk file was read)
    assert "disk_fp" not in s._mdoc(vid)
    run(lab)
    assert len(calls) == 2
