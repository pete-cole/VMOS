"""VM Care's activity journal: per-day storage, heartbeat collapse, retention (collapse quiet past days), export and delete."""
from vmos.vmcare.journal import Journal, _day_of


class Idx:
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


class Core:
    def __init__(self):
        self.index = Idx()


# a couple of fixed instants on two different local days
DAY1 = 1_700_000_000           # some day
DAY2 = DAY1 + 86400            # the next day


def test_add_and_feed_keeps_order_and_day():
    j = Journal(Core())
    j.add("scan", "Checked 2 machines - all clear.", "ok", t=DAY1)
    j.add("issue", "Win11: crashed", "high", "vm1", "Win11", t=DAY1 + 10)
    feed = j.feed()
    assert [e["kind"] for e in feed] == ["scan", "issue"]
    assert feed[0]["day"] == _day_of(DAY1) and feed[1]["text"] == "Win11: crashed"


def test_repeated_heartbeats_collapse_into_one_rolling_line():
    j = Journal(Core())
    for i in range(5):
        j.add("scan", "Checked 1 machine - all clear.", "ok", t=DAY1 + i * 60)
    feed = j.feed()
    assert len(feed) == 1 and feed[0]["n"] == 5 and feed[0]["t"] == DAY1 + 4 * 60   # last time wins, count tracks repeats


def test_a_quiet_past_day_collapses_to_one_green_line_on_rollover():
    j = Journal(Core())
    for i in range(10):
        j.add("scan", "all clear", "ok", t=DAY1 + i * 60)      # a quiet earlier day
    j.add("scan", "all clear", "ok", t=DAY2)                   # something today so DAY1 is in the past
    j.rollover(now=DAY2 + 100)
    d1 = j._get(_day_of(DAY1))
    assert len(d1) == 1 and d1[0]["kind"] == "clean" and d1[0]["sev"] == "ok"


def test_an_eventful_past_day_is_kept_in_full():
    j = Journal(Core())
    j.add("scan", "all clear", "ok", t=DAY1)
    j.add("issue", "Win11: crashed", "high", t=DAY1 + 10)      # the day had a real event
    j.add("scan", "all clear", "ok", t=DAY2)
    j.rollover(now=DAY2 + 100)
    d1 = j._get(_day_of(DAY1))
    assert any(e["kind"] == "issue" for e in d1)               # not collapsed
    days = {d["day"]: d for d in j.days()}
    assert days[_day_of(DAY1)]["eventful"] is True and days[_day_of(DAY2)]["eventful"] is False


def test_export_covers_a_range_as_readable_text():
    j = Journal(Core())
    j.add("issue", "Win11: crashed", "high", t=DAY1 + 10)
    j.add("repair", "Win11: auto-restart - Started the machine again.", "ok", t=DAY1 + 20)
    text = j.export(_day_of(DAY1), _day_of(DAY2))
    assert "VM Care activity log" in text and "ISSUE" in text and "Win11: crashed" in text and _day_of(DAY1) in text


def test_delete_removes_one_day_only():
    j = Journal(Core())
    j.add("issue", "x", "high", t=DAY1)
    j.add("issue", "y", "high", t=DAY2)
    j.delete_day(_day_of(DAY1))
    left = {d["day"] for d in j.days()}
    assert _day_of(DAY1) not in left and _day_of(DAY2) in left
