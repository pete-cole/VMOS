"""The behaviour engine alone (vmos/smartsec/profile.py): what counts as one "place", what kind of program something is, and the judgements. A program asking for or sending more than it
needs, data going to a place it never went, a slow leak, a new program that sends a lot, and the things that must NOT be flagged: calls, backups to the usual place, what the whole business does.
Also that the pictures cannot be walked up quietly, stay small, and never fail on odd input.

test_smartsec_sim.py runs the same engine through the real service for weeks of pretend work."""
import copy
import json
import random

import pytest

from vmos.smartsec import profile as P

KB, MB, GB = P.KB, P.MB, P.GB
T0 = 1_800_000_000.0 - (1_800_000_000.0 % 86400)            # a midnight
DAY = 86400


def live(p, win, days, level="app", cls="unknown", per_day=4, start=T0, hours=(9, 17)):
    """`days` of ordinary life: the same look `per_day` times a day, spread over the working hours. Returns the time after it. Asserts that ordinary life is never flagged."""
    t = start
    for d in range(days):
        for k in range(per_day):
            t = start + d * DAY + (hours[0] + (hours[1] - hours[0]) * k / per_day) * 3600
            assert P.judge(p, win, t, level, "app.exe", cls) == [], (d, k)
            P.learn(p, win, t, level, cls)
    return start + days * DAY + 10 * 3600


def rules(fs):
    return {f["rule"]: f for f in fs}


# ---- places and programs ----------------------------------------------------------------------------------------------------------------------------------------
def test_one_place_for_many_addresses_and_a_rented_name_is_its_own_place():
    assert P.group_of("52.96.1.1", "outlook.office365.com") == "n:office365.com" == P.group_of("40.99.7.7", "eur.outlook.office365.com")
    assert P.group_of("3.5.1.1", "acme-backups.s3.amazonaws.com") == "n:acme-backups.s3.amazonaws.com" != P.group_of("3.5.1.2", "thief-drop.s3.amazonaws.com")       # one bucket is not the next one
    assert P.group_of("13.107.1.1", "acme.sharepoint.com") != P.group_of("13.107.1.1", "someoneelse.sharepoint.com")
    assert P.group_of("203.0.113.77") == "net:203.0.113" and P.group_of("203.0.113.200") == "net:203.0.113"                # no name known: the block of addresses
    assert P.group_of("10.20.0.5", "fileserver.corp.local") == "lan:10.20.0.5" and P.group_of("192.168.1.9") == "lan:192.168.1.9"
    assert P.group_of("198.51.100.1", "files.example.co.uk") == "n:example.co.uk" and P.registrable("a.b.example.com") == "example.com"
    assert P.group_of("2001:db8:1:2::5").startswith("net:2001:0db8:0001") or P.group_of("2001:db8:1:2::5").startswith("lan:")
    assert P.show("n:example.com") == "example.com" and P.show("net:203.0.113") == "203.0.113.x" and P.show("lan:10.0.0.5") == "10.0.0.5"
    assert P.is_vendor("n:microsoft.com") and not P.is_vendor("n:notmicrosoft.com") and not P.is_vendor("net:20.1.1")


def test_a_program_is_only_believed_to_be_what_its_name_says_when_it_is_the_genuine_one():
    assert P.app_key("calc.exe", "C:\\Windows\\System32\\calc.exe", True) == ("calc.exe", "utility", True)
    assert P.app_key("CHROME.EXE", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", True) == ("chrome.exe", "open", True)
    k, cls, genuine = P.app_key("chrome.exe", "C:\\Users\\sam\\Downloads\\chrome.exe", False)
    assert (k, cls, genuine) == ("chrome.exe@userland", "unknown", False)                       # not a browser: an unknown program, with a picture of its own
    assert P.app_key("acct.exe", "C:\\Program Files\\Acct\\acct.exe", True)[1] == "unknown"
    assert P.app_key("python3", "/usr/bin/python3.12", True)[1] == "script" and P.app_key("xmrig", "/tmp/xmrig", False) == ("xmrig@userland", "unknown", False)
    assert P.fmt(0) == "0 bytes" and P.fmt(4096) == "4 KB" and P.fmt(3 * MB) == "3.0 MB" and P.fmt(48 * MB) == "48 MB" and P.fmt(5 * GB) == "5.0 GB"


# ---- the example the engine was built for ---------------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def calc():
    p = P.new_profile(T0)
    t = live(p, {"n:microsoft.com": [4 * KB, 40 * KB, 1]}, 21, cls="utility")                   # three weeks of exchange rates
    assert P.mature(p) and P.usual(p) == ["microsoft.com"] and p["eo"] <= 4 * KB and p["ei"] <= 40 * KB
    return p, t


def test_calculator_asking_for_more_than_it_needs(calc):
    p, t = calc
    j = lambda win: rules(P.judge(p, win, t, "app", "calc.exe", "utility", True))               # noqa: E731
    f = j({"n:microsoft.com": [20 * KB, 48 * MB, 3]})["pol:more-than-needed"]
    assert f["points"] == 50 and not f["strong"] and "Calculator" in f["text"] and "48 MB" in f["text"] and "40 KB" in f["text"]      # even from Microsoft: a serious warning
    assert j({"n:microsoft.com": [4 * KB, 3 * MB, 1]}) == {}                                    # seventy times its usual, and still nothing: an update of the rates table
    s = j({"n:microsoft.com": [4 * KB, 8 * MB, 1]})["pol:surge"]
    assert s["points"] == 45 and "never asked for more than 40 KB" in s["text"]


def test_calculator_sending_data_or_dealing_with_a_place_that_is_not_its_makers(calc):
    p, t = calc
    j = lambda win: rules(P.judge(p, win, t, "app", "calc.exe", "utility", True))               # noqa: E731
    f = j({P.group_of("203.0.113.9", "rates-cdn.top"): [3 * MB, 10 * KB, 2]})["pol:out-of-place"]
    assert f["points"] == 72 and f["strong"] and "rates-cdn.top" in f["text"] and "only ever deals with its maker" in f["text"]
    small = j({P.group_of("203.0.113.9", "rates-cdn.top"): [300 * KB, 10 * KB, 2]})["pol:out-of-place"]
    assert small["points"] == 50 and not small["strong"]                                        # a little: a warning (and with any other sign, a cut-off)
    assert j({P.group_of("203.0.113.9", "rates-cdn.top"): [20 * KB, 30 * KB, 1]}) == {}         # a few kilobytes: the connection itself is the other rule's business (never-net)
    u = j({P.group_of("198.51.100.77"): [2 * MB, 1 * KB, 1]})["pol:more-than-needed"]
    assert u["points"] == 66 and u["strong"]                                                    # two megabytes OUT of Calculator, to an address nobody can name
    assert j({P.group_of("52.1.1.1", "store.rg-adguard.net"): [50 * KB, 90 * KB, 1]})["pol:out-of-place"]["points"] == 50


def test_judging_changes_nothing_and_a_flagged_look_teaches_nothing(calc):
    p, t = calc
    before = json.dumps(p, sort_keys=True)
    win = {"n:rates-cdn.top": [3 * MB, 10 * KB, 2], "n:microsoft.com": [4 * KB, 40 * KB, 1]}
    fs = P.judge(p, win, t, "app", "calc.exe", "utility", True)
    assert json.dumps(p, sort_keys=True) == before
    P.learn(p, win, t, "app", "utility", flagged={f["place"] for f in fs})
    bad = p["g"]["n:rates-cdn.top"]
    assert bad["d"] == 0 and bad["o"] == 0 and bad["to"] == 3 * MB and p["eo"] <= 4 * KB        # counted, but it is not a place the program "deals with", and its limits did not move
    assert P.judge(p, win, t + 300, "app", "calc.exe", "utility", True)                         # so the next look flags it again


def test_explorer_with_a_cloud_drive_add_on_warns_and_is_not_news_once_the_whole_business_has_it():
    p = P.new_profile(T0)
    t = live(p, {"n:office.com": [60 * KB, 900 * KB, 3]}, 10, cls="system")
    win = {"n:dropbox.com": [200 * KB, 400 * KB, 4]}
    f = rules(P.judge(p, win, t, "app", "explorer.exe", "system", True))["pol:out-of-place"]
    assert f["points"] == 50 and not f["strong"] and "plugged into it" in f["text"]
    assert P.judge(p, win, t, "app", "explorer.exe", "system", True, fleet=frozenset({"n:dropbox.com"})) == []
    assert rules(P.judge(p, {"n:evil.top": [6 * MB, 100 * KB, 2]}, t, "app", "explorer.exe", "system", True))["pol:out-of-place"]["strong"]


# ---- a lot of data to a new place ---------------------------------------------------------------------------------------------------------------------------------
def test_a_lot_going_to_a_place_a_machine_never_sent_to_is_a_warning_and_the_usual_backup_is_not():
    p = P.new_profile(T0)
    night = {"n:acme-backups.s3.amazonaws.com": [5 * GB, 30 * MB, 4], "n:google.com": [3 * MB, 60 * MB, 30]}
    t = T0
    for d in range(30):                                                                         # a month of nightly backups to the same bucket
        t = T0 + d * DAY + 2 * 3600
        P.learn(p, night, t, "machine")
    t += DAY
    assert P.judge(p, night, t, "machine") == []
    f = rules(P.judge(p, {"n:thief-drop.s3.amazonaws.com": [3 * GB, 20 * MB, 2]}, t, "machine"))["pol:new-place"]
    assert f["points"] == 53 and not f["strong"] and "3.0 GB" in f["text"] and "thief-drop" in f["text"] and "Fine if the person meant" in f["text"]      # another bucket at the same landlord is a new place
    assert rules(P.judge(p, {"n:thief-drop.s3.amazonaws.com": [600 * MB, 20 * MB, 2]}, t, "machine"))["pol:new-place"]["points"] == 45                  # (ten times "a lot" weighs a little more)
    small = P.judge(p, {"n:newsite.example": [20 * MB, 300 * MB, 9]}, t, "machine")
    assert small == []                                                                          # a new place alone is normal life, and so is a big download


def test_a_business_that_sends_big_files_to_new_places_is_told_so_once():
    p = P.new_profile(T0)
    t = live(p, {"n:google.com": [2 * MB, 40 * MB, 20]}, 5, level="machine")
    first = P.judge(p, {"n:client1.example": [900 * MB, 5 * MB, 3]}, t, "machine")              # a design studio: a gigabyte to a client
    assert first[0]["rule"] == "pol:new-place" and first[0]["amt"] == 900 * MB and first[0]["app"] == ""
    P.learn(p, {"n:client1.example": [900 * MB, 5 * MB, 3]}, t, "machine", flagged={"n:client1.example"})
    assert p["en"] == 0                                                                         # one flagged upload teaches nothing by itself
    P.teach_amount(p, first[0]["amt"])                                                          # "This is normal for us"
    assert P.judge(p, {"n:client2.example": [800 * MB, 5 * MB, 3]}, t + DAY, "machine") == []  # a different client next week: not news
    assert P.judge(p, {"n:client3.example": [1700 * MB, 5 * MB, 3]}, t + DAY, "machine") == []
    assert P.judge(p, {"n:client4.example": [40 * GB, 5 * MB, 3]}, t + DAY, "machine")          # ...but not forty times that


def test_what_is_a_lot_is_learned_only_from_what_was_not_a_lot():
    p = P.new_profile(T0)
    t = live(p, {"n:google.com": [2 * MB, 40 * MB, 20]}, 5, level="machine")
    for k, mb in enumerate((120, 140, 100)):                                                    # ordinary uploads to new places, each under "a lot"
        P.learn(p, {f"n:site{k}.example": [mb * MB, 2 * MB, 2]}, t + k * DAY, "machine")
    assert 4 * MB <= p["en"] <= 140 * MB                                                        # (and slowly: once the picture is established it can only double in a day)
    P.learn(p, {"n:approved-backup.example": [5 * GB, 30 * MB, 4]}, t + 4 * DAY, "machine")     # an approved place: learned as a place...
    assert p["en"] <= 140 * MB                                                                  # ...but it does not make five gigabytes to ANY new place fine
    assert P.judge(p, {"n:thief.example": [3 * GB, 20 * MB, 2]}, t + 5 * DAY, "machine")


def test_a_call_flows_both_ways_and_is_not_mistaken_for_an_upload():
    p = P.new_profile(T0)
    t = live(p, {"n:google.com": [2 * MB, 40 * MB, 20]}, 20, level="machine")
    assert P.judge(p, {"net:52.112.9": [220 * MB, 260 * MB, 2]}, t, "machine") == []           # an hour-long video meeting through a relay never seen before
    assert P.judge(p, {"net:52.112.9": [220 * MB, 6 * MB, 2]}, t, "machine")                    # the same amount one way is an upload


def test_a_slow_leak_adds_up_over_days_even_though_no_five_minutes_is_remarkable():
    p = P.new_profile(T0)
    t = live(p, {"n:google.com": [2 * MB, 40 * MB, 20]}, 20, level="machine")
    seen = []
    for k in range(12 * 24 * 3):                                                                # three days, 12 MB every five minutes
        win = {"n:quiet-drop.example": [12 * MB, 200 * KB, 1]}
        fs = P.judge(p, win, t, "machine")
        seen += [(k, f["rule"], f["points"]) for f in fs]
        P.learn(p, win, t, "machine", flagged={f["place"] for f in fs})
        t += 300
    assert [s[1] for s in seen] == ["pol:slow-leak"] * 3 and [s[2] for s in seen] == [40, 46, 52]      # at 300 MB, 1.2 GB and 4.8 GB: three warnings, each more serious, not one every five minutes
    assert seen[0][0] == 24                                                                     # the first after two hours


def test_a_lot_spread_thinly_over_many_new_places_in_one_day_is_seen_as_a_whole():
    p = P.new_profile(T0)
    t = live(p, {"n:google.com": [2 * MB, 40 * MB, 20]}, 20, level="machine")
    seen = []
    for k in range(40):                                                                         # 90 MB to a different new address every five minutes: each is under "a lot", and none adds up
        win = {f"net:198.51.{k}": [90 * MB, 1 * MB, 1], f"net:203.0.{k}": [90 * MB, 1 * MB, 1], "n:google.com": [1 * MB, 20 * MB, 9]}
        fs = P.judge(p, win, t, "machine")
        seen += [(k, f["rule"], f["points"], f["text"]) for f in fs]
        P.learn(p, win, t, "machine", flagged={f["place"] for f in fs})
        t += 300
    assert [s[1:3] for s in seen] == [("pol:spread", 40), ("pol:spread", 46)]                   # at one gigabyte for the day, and again at four
    assert seen[0][0] == 5 and "many doors" in seen[0][3] and "1.1 GB today" in seen[0][3]
    quiet = P.new_profile(T0)
    t = live(quiet, {"n:google.com": [2 * MB, 40 * MB, 20], "n:news.example": [1 * MB, 9 * MB, 5]}, 20, level="machine")
    for k in range(60):                                                                         # an ordinary busy day of browsing: many new places, a little to each
        assert P.judge(quiet, {f"n:shop{k}.example": [3 * MB, 40 * MB, 6], f"n:blog{k}.example": [2 * MB, 9 * MB, 4]}, t + k * 300, "machine") == []
        P.learn(quiet, {f"n:shop{k}.example": [3 * MB, 40 * MB, 6], f"n:blog{k}.example": [2 * MB, 9 * MB, 4]}, t + k * 300, "machine")


def test_an_ai_assistant_sending_far_more_than_it_ever_did_or_to_somewhere_else():
    assert P.app_key("claude.exe", "C:\\Program Files\\Claude\\claude.exe", True)[1] == "ai"
    p = P.new_profile(T0)
    t = live(p, {"n:anthropic.com": [300 * KB, 900 * KB, 3]}, 10, cls="ai")                    # what you type and attach: kilobytes, to its own service
    f = rules(P.judge(p, {"n:anthropic.com": [60 * MB, 2 * MB, 3]}, t, "app", "claude.exe", "ai", True))["pol:surge"]
    assert f["points"] == 30 and "never sent it more than" in f["text"]                         # a whole folder went into it
    n = rules(P.judge(p, {"n:collector.example": [30 * MB, 1 * MB, 2]}, t, "app", "claude.exe", "ai", True))["pol:new-place"]
    assert n["points"] == 45 and "anthropic.com" in n["text"]                                   # data leaving THROUGH the assistant to a place it never dealt with (a poisoned tool, a hijacked agent)
    assert P.judge(p, {"n:anthropic.com": [2 * MB, 4 * MB, 3]}, t, "app", "claude.exe", "ai", True) == []


def test_a_patient_thief_who_made_a_place_familiar_first_is_still_warned_about():
    p = P.new_profile(T0)
    t = live(p, {"n:warm.example": [40 * KB, 90 * KB, 1]}, 20, cls="script")                   # three weeks of small talk, so the place is "known"
    f = rules(P.judge(p, {"n:warm.example": [900 * MB, 2 * MB, 1]}, t, "app", "powershell.exe", "script", True))["pol:surge"]
    assert f["points"] == 55 and "never sent it more than" in f["text"]                         # a script tool: the same surge weighs more


def test_the_limits_cannot_be_walked_up_quietly():
    p = P.new_profile(T0)
    t = live(p, {"n:acme.example": [2 * MB, 8 * MB, 3]}, 30, level="machine", per_day=6)       # an established place: at most 2 MB at a time, for a month
    assert p["g"]["n:acme.example"]["o"] <= 2 * MB
    sent, flagged = 0, 0
    for k in range(12 * 8):                                                                     # one working day of a thief raising the amount by a fifth every five minutes
        o = int(2 * MB * 1.2 ** k)
        win = {"n:acme.example": [o, 100 * KB, 1]}
        fs = P.judge(p, win, t, "machine")
        flagged += bool(fs)
        P.learn(p, win, t, "machine", flagged={f["place"] for f in fs})
        sent += o
        t += 300
    assert p["g"]["n:acme.example"]["o"] <= 4 * MB + 1                                          # the limit doubled, once, and no more: it cannot be taught gigabytes in a day
    assert flagged >= 40                                                                        # and from 400 MB at a time on, every look was flagged


# ---- which program is sending ---------------------------------------------------------------------------------------------------------------------------------------
def test_the_same_amount_weighs_differently_by_who_sends_it():
    new = {"net:198.51.100": [300 * MB, 2 * MB, 1]}
    ps = P.new_profile(T0)
    t = live(ps, {"n:microsoft.com": [50 * KB, 2 * MB, 2]}, 10, cls="script")
    f = rules(P.judge(ps, new, t, "app", "powershell.exe", "script", True))["pol:new-place"]
    assert f["strong"] and f["points"] == 74 and "PowerShell" in f["text"]                      # a script tool pushing 300 MB to a new address: cut off
    assert P.judge(P.new_profile(T0), new, t, "app", "chrome.exe", "open", True) == []          # a browser goes everywhere: the program is not judged on where...
    m = rules(P.judge(P.new_profile(T0), new, t, "machine"))["pol:new-place"]
    assert m["points"] == 45 and not m["strong"]                                                # ...the machine's own picture warns about a lot going to a new place
    up = rules(P.judge(P.new_profile(T0), {"n:microsoft.com": [60 * MB, 1 * MB, 1]}, t, "app", "msiexec.exe", "updater", True))["pol:more-than-needed"]
    assert up["points"] == 50 and "no reason to send" in up["text"]                             # an updater takes data in
    assert rules(P.judge(P.new_profile(T0), {"net:198.51.100": [60 * MB, 1 * MB, 1]}, t, "app", "msiexec.exe", "updater", True))["pol:more-than-needed"]["strong"]


def test_a_program_first_seen_today_that_sends_a_lot_and_one_pretending_to_be_a_browser():
    t = T0 + 3600
    tool = P.new_profile(T0)
    k, cls, genuine = P.app_key("rclone.exe", "C:\\Users\\sam\\Downloads\\rclone.exe", False)
    f = P.judge(tool, {"n:dropboxapi.com": [500 * MB, 3 * MB, 6]}, t, "app", k, cls, genuine, fleet_app=False)
    assert f and f[0]["strong"] and "rclone.exe" in f[0]["text"]                                # even to the company's own cloud: this program has never sent anything anywhere
    k, cls, genuine = P.app_key("chrome.exe", "C:\\Users\\sam\\AppData\\Local\\Temp\\chrome.exe", False)
    assert P.judge(P.new_profile(T0), {"net:198.51.100": [90 * MB, 1 * MB, 2]}, t, "app", k, cls, genuine, fleet_app=False)[0]["strong"]
    signed = P.judge(P.new_profile(T0), {"n:vendor.example": [90 * MB, 1 * MB, 2]}, t, "app", "newtool.exe", "unknown", True, fleet_app=False)
    assert signed and not signed[0]["strong"]                                                   # a signed program installed today that uploads: a warning, not a cut-off
    whole = P.judge(P.new_profile(T0), {f"net:198.51.{i}": [12 * MB, 100 * KB, 1] for i in range(8)}, t, "app", "x.exe@userland", "unknown", False, fleet_app=False)
    assert rules(whole)["pol:new-program"]["strong"]                                            # spread thinly over many places: the program as a whole is judged


def test_an_established_program_dealing_with_a_new_place_is_recorded_and_far_more_than_ever_is_flagged():
    p = P.new_profile(T0)
    t = live(p, {"n:example-accounts.com": [600 * KB, 2 * MB, 4]}, 12)
    f = rules(P.judge(p, {"n:elsewhere.example": [900 * KB, 700 * KB, 2]}, t, "app", "acct.exe", "unknown", True))["pol:new-contact"]
    assert f["points"] == 30 and "example-accounts.com" in f["text"]                            # "it normally deals with ..."
    assert P.judge(p, {"n:elsewhere.example": [900 * KB, 700 * KB, 2]}, t, "app", "acct.exe", "unknown", True, fleet=frozenset({"n:elsewhere.example"})) == []
    s = rules(P.judge(p, {"n:example-accounts.com": [80 * MB, 2 * MB, 4]}, t + 20 * DAY, "app", "acct.exe", "unknown", True))
    assert "pol:surge" in s
    b = rules(P.judge(p, {"n:example-accounts.com": [600 * KB, 2 * MB, 900]}, t + 20 * DAY, "app", "acct.exe", "unknown", True))["pol:request-burst"]
    assert b["points"] == 26 and "900 connections" in b["text"]


def test_taking_a_lot_from_another_computer_on_the_network_is_collecting():
    p = P.new_profile(T0)
    t = live(p, {"lan:10.0.0.9": [2 * MB, 150 * MB, 6], "n:google.com": [1 * MB, 30 * MB, 9]}, 20, level="machine")
    f = rules(P.judge(p, {"lan:10.0.0.9": [30 * MB, 6 * GB, 40]}, t, "machine"))["pol:collection"]
    assert f["points"] == 30 and "10.0.0.9" in f["text"] and "6.0 GB" in f["text"]
    assert P.judge(p, {"lan:10.0.0.9": [2 * MB, 900 * MB, 6]}, t, "machine") == []
    assert P.judge(p, {"lan:10.0.0.9": [30 * MB, 6 * GB, 40]}, t, "app", "explorer.exe", "system", True) == []      # (the machine's picture judges that, not the program's)


def test_an_hour_when_this_is_normally_idle_weighs_more():
    p = P.new_profile(T0)
    live(p, {"n:google.com": [2 * MB, 40 * MB, 20]}, 12, level="machine", per_day=24)           # twelve days, nine to five
    day = P.judge(p, {"net:198.51.100": [400 * MB, 2 * MB, 1]}, T0 + 12 * DAY + 11 * 3600, "machine")[0]
    night = P.judge(p, {"net:198.51.100": [400 * MB, 2 * MB, 1]}, T0 + 12 * DAY + 3 * 3600, "machine")[0]
    assert night["points"] == day["points"] + 8 and "normally idle" in night["text"] and "idle" not in day["text"]


# ---- the whole business -----------------------------------------------------------------------------------------------------------------------------------------
def test_what_two_machines_do_is_usual_for_the_third_but_one_machine_alone_cannot_make_a_place_usual():
    def store(place, days):
        p, m = P.new_profile(T0), P.new_profile(T0)
        for d in range(days):
            P.learn(p, {place: [1 * MB, 2 * MB, 2]}, T0 + d * DAY + 9 * 3600, "app")
            P.learn(m, {place: [1 * MB, 2 * MB, 2]}, T0 + d * DAY + 9 * 3600, "machine")
        return {"m": m, "a": {"acct.exe": p}}
    fleet = P.fleet_of({"a": store("n:newcloud.example", 3), "b": store("n:newcloud.example", 2), "c": store("n:only-me.example", 9), "d": store("n:newcloud.example", 1), "e": None})
    assert fleet["a"]["acct.exe"]["n"] == 4 and fleet["a"]["acct.exe"]["g"] == {"n:newcloud.example": 2, "n:only-me.example": 1}
    assert P.fleet_places(fleet, "acct.exe") == frozenset({"n:newcloud.example"}) == P.fleet_places(fleet)
    assert P.fleet_places(fleet, "other.exe") == frozenset() and P.fleet_places({}) == frozenset()


def test_what_the_page_shows_for_a_machine():
    st = {"m": P.new_profile(T0), "a": {"calc.exe": P.new_profile(T0), "x.exe@userland": P.new_profile(T0)}}
    for d in range(5):
        for k in range(6):
            t = T0 + d * DAY + (9 + k) * 3600
            P.learn(st["a"]["calc.exe"], {"n:microsoft.com": [4 * KB, 40 * KB, 1]}, t, "app", "utility")
            P.learn(st["m"], {"n:microsoft.com": [4 * KB, 40 * KB, 1], "n:google.com": [1 * MB, 9 * MB, 5]}, t, "machine")
    rows = P.describe(st)
    assert rows[0]["name"] == "The whole machine" and rows[0]["usual"][0] == "google.com" and rows[0]["settled"]
    c = next(r for r in rows if r["app"] == "calc.exe")
    assert c["name"] == "Calculator (calc.exe)" and c["kind"] == "a small Windows tool" and c["usual"] == ["microsoft.com"] and c["most_in"] == 40 * KB and c["days"] == 5
    assert next(r for r in rows if r["app"] == "x.exe@userland")["kind"] == "a program" and P.describe({}) == [] and P.describe(None) == []


# ---- the pictures stay small, and nothing odd breaks them ---------------------------------------------------------------------------------------------------------
def test_a_picture_stays_small_however_many_places_pass_by():
    rnd = random.Random(7)
    m, a = P.new_profile(T0), P.new_profile(T0)
    t = T0
    for k in range(6000):
        win = {f"net:{rnd.randrange(1, 223)}.{rnd.randrange(256)}.{rnd.randrange(256)}": [rnd.randrange(5 * MB), rnd.randrange(50 * MB), rnd.randrange(1, 9)] for _ in range(rnd.randrange(1, 12))}
        P.learn(m, win, t, "machine")
        P.learn(a, win, t, "app", "unknown")
        t += 300
    assert len(m["g"]) <= P.MAX_GROUPS["machine"] and len(a["g"]) <= P.MAX_GROUPS["app"]
    assert len(json.dumps(m)) < 100_000 and len(json.dumps(a)) < 25_000                        # (a place carries a few more of today's counters now: about 215 characters each, 400 places at the most)
    b = P.new_profile(T0)
    P.learn(b, {"n:google.com": [5 * MB, 90 * MB, 80]}, T0, "app", "open")
    assert b["g"] == {} and b["ei"] == 90 * MB                                                  # a browser: the amounts are kept, the places are not (they are nobody's business)


def test_old_peaks_fade_and_a_picture_only_settles_after_days_of_life():
    p = P.new_profile(T0)
    P.learn(p, {"n:a.example": [100 * MB, 1 * MB, 1]}, T0, "machine")
    assert not P.mature(p) and p["eo"] == 100 * MB
    for d in range(1, 60):
        P.learn(p, {"n:a.example": [1 * MB, 1 * MB, 1]}, T0 + d * DAY, "machine")
    assert P.mature(p) and 10 * MB < p["eo"] < 20 * MB                                          # two months later the one big day counts for a fraction


def test_nothing_odd_breaks_the_engine():
    rnd = random.Random(11)
    p = P.new_profile(T0)
    odd = [{}, {"": [0, 0, 0]}, {"n:x": [0, 0]}, {"lan:": [1, 2, 3]}, {"weird": [10 ** 15, 10 ** 15, 10 ** 6]}, {"net:1.2.3": [1.5, 2.5, 3.5]}, {"n:" + "a" * 500: [5, 5, 5]}]
    for win in odd:
        for level, cls in (("machine", "unknown"), ("app", "utility"), ("app", "open"), ("app", "script"), ("app", "nonsense")):
            keep = copy.deepcopy(p)
            fs = P.judge(p, win, T0 + 5, level, "x.exe", cls, rnd.random() < 0.5)
            assert p == keep and all({"rule", "points", "strong", "fatal", "text", "fix", "sig", "place", "guard", "evidence"} <= set(f) for f in fs)
            P.learn(p, win, T0 + 5, level, cls, flagged={f["place"] for f in fs})
    for k in range(3000):                                                                       # a storm of random traffic
        win = {rnd.choice(["n:a.example", "n:b.s3.amazonaws.com", "net:9.9.9", "lan:10.0.0.3", "n:microsoft.com"]): [rnd.choice([0, 1, 10 ** rnd.randrange(10)]), rnd.choice([0, 1, 10 ** rnd.randrange(10)]), rnd.randrange(2000)]}
        cls = rnd.choice(list(P.CLASSES))
        fs = P.judge(p, win, T0 + k * 300, "app", "x.exe", cls, rnd.random() < 0.5, fleet=frozenset(["n:a.example"]) if k % 3 else frozenset(), fleet_app=bool(k % 2))
        assert all(0 < f["points"] <= 98 and f["guard"] == P.GUARD and f["rule"].startswith("pol:") for f in fs)
        P.learn(p, win, T0 + k * 300, "app", cls, flagged={f["place"] for f in fs})
    assert json.loads(json.dumps(p)) == p                                                       # and the picture is still plain data that can be written down


# ---- what a patient or clever thief would try (found by a review that played the attacker) -------------------------------------------------------------------------
def settled():
    p = P.new_profile(T0)
    return p, live(p, {"n:google.com": [2 * MB, 40 * MB, 20]}, 20, level="machine")


def test_an_upload_dressed_up_as_a_call_is_only_excused_as_far_as_a_call_can_go():
    """A call is told from an upload by its shape: it flows both ways. A thief can fake that by having junk sent back. So the shape only excuses what a call can really move."""
    p, t = settled()
    assert P.judge(p, {"net:52.112.9": [220 * MB, 260 * MB, 2]}, t, "machine") == []                # a video meeting through a relay never seen before: fine
    big = rules(P.judge(p, {"net:198.51.100": [900 * MB, 950 * MB, 2]}, t, "machine"))               # 24 megabits a second out, with as much "coming back": no call does that
    assert big["pol:new-place"]["points"] >= 45
    seen = []
    for k in range(12 * 10):                                                                       # ten hours of "call" with one place it only just met: 100 MB each way every five minutes
        win = {"net:198.51.100": [100 * MB, 110 * MB, 1]}
        fs = P.judge(p, win, t, "machine")
        seen += [(k, f["rule"], f["amt"], f["text"]) for f in fs]
        P.learn(p, win, t, "machine", flagged={f["place"] for f in fs})
        t += 300
    assert [s[1] for s in seen] == ["pol:steady-stream"] and 6 * GB <= seen[0][2] < 6 * GB + 101 * MB      # asked about once, when it passes a working day of meetings
    assert "upload can be made to look like a call" in seen[0][3]


def test_sending_a_little_to_a_different_new_place_every_five_minutes_adds_up_over_the_day():
    p, t = settled()
    seen = []
    for k in range(12 * 8):                                                                        # eight hours: 60 MB to a new place each time, never two in the same five minutes
        win = {f"net:198.51.{k}": [60 * MB, 300 * KB, 1]}
        fs = P.judge(p, win, t, "machine")
        seen += [(k, f["rule"], f["points"]) for f in fs]
        P.learn(p, win, t, "machine", flagged={f["place"] for f in fs})
        t += 300
    assert [s[1] for s in seen] == ["pol:spread"] * 2 and [s[2] for s in seen] == [40, 46]          # at one gigabyte and at four: the day as a whole, across the places
    assert seen[0][0] == 17                                                                        # 18 times 60 MB


def test_habit_alone_never_lifts_what_counts_as_a_lot_beyond_a_ceiling():
    """ "A lot to a new place" follows what a machine usually does, and what it usually does can be walked up a little every day. So habit only lifts it so far."""
    p, t = settled()
    for d in range(60):                                                                            # two months of sending just under "a lot" to a new place every single day
        lot = P._a_lot(p, P.MACHINE)
        win = {f"net:198.{d}.7": [int(lot * 0.95), 1 * MB, 1]}
        assert not [f for f in P.judge(p, win, t, "machine") if f["rule"] == "pol:new-place"]
        P.learn(p, win, t, "machine")
        t += DAY
    assert P._a_lot(p, P.MACHINE) == P.A_LOT_CEIL * P.MACHINE["new_out"] == 2400 * MB              # it stops at sixteen times the starting amount (it used to pass 400 GB in two weeks)
    assert P._day_allowance(p) <= P.DAY_CEIL
    assert rules(P.judge(p, {"net:203.0.113": [3 * GB, 2 * MB, 1]}, t, "machine"))["pol:new-place"]
    P.teach_amount(p, 3 * GB, "net:203.0.113", "at-once")                                          # only the administrator's word lifts it further
    assert P._a_lot(p, P.MACHINE) == 6 * GB and P.judge(p, {"net:203.0.114": [5 * GB, 2 * MB, 1]}, t, "machine") == []


def test_gigabytes_to_a_place_a_new_machine_started_with_are_asked_about_once():
    """The places a machine deals with in its first three days are taken as its own, or a new machine would raise an alert about everything. That is also when a thief who got there
    first would plant a place. So: quiet for ordinary amounts, asked about when gigabytes go there within its first two weeks, and silent again once the administrator says it is theirs."""
    p = P.new_profile(T0)
    seen, t = [], T0 + 9 * 3600
    for d in range(12):
        for k in range(6):                                                                         # 600 MB a day, in upload-shaped pieces, to a place first seen on day one
            win = {"n:google.com": [2 * MB, 40 * MB, 20], "net:198.51.100": [100 * MB, 1 * MB, 1]}
            fs = P.judge(p, win, t + d * DAY + k * 3600, "machine")
            seen += [(d, f["rule"], f["amt"]) for f in fs]
            P.learn(p, win, t + d * DAY + k * 3600, "machine", flagged={f["place"] for f in fs})
    assert [s[1] for s in seen] == ["pol:slow-leak"] and 16 * 150 * MB <= seen[0][2] <= 8 * GB     # asked once in those twelve days, when a few gigabytes had gone there
    q = P.new_profile(T0)
    for d in range(12):                                                                            # the same on another machine, where the administrator said "that is our backup" at the first question
        for k in range(6):
            win = {"net:198.51.100": [100 * MB, 1 * MB, 1], "n:google.com": [2 * MB, 40 * MB, 20]}
            fs = P.judge(q, win, t + d * DAY + k * 3600, "machine")
            P.learn(q, win, t + d * DAY + k * 3600, "machine", flagged={f["place"] for f in fs})
            for f in fs:
                P.teach_amount(q, f["amt"], f["place"], "place")
    assert q["g"]["net:198.51.100"]["k"] == 1 and P.judge(q, {"net:198.51.100": [300 * MB, 1 * MB, 1]}, t + 12 * DAY, "machine") == []
    # a place the whole business uses is never asked about (the company's own cloud drive, on every new machine)
    r = P.new_profile(T0)
    for d in range(12):
        for k in range(6):
            assert P.judge(r, {"net:198.51.100": [100 * MB, 1 * MB, 1]}, t + d * DAY + k * 3600, "machine", fleet=frozenset({"net:198.51.100"})) == []
            P.learn(r, {"net:198.51.100": [100 * MB, 1 * MB, 1]}, t + d * DAY + k * 3600, "machine")


def test_megabytes_of_name_look_ups_are_data_leaving_inside_them():
    p, t = settled()
    assert P.dns_volume(p, 3 * MB, t) is None                                                      # a busy day of ordinary look-ups
    got = []
    for k in range(40):
        f = P.dns_volume(p, 4 * MB, t + k * 300)
        if f:
            got.append((k, f["points"], f["amt"]))
    assert [g[1] for g in got] == [40, 46] and got[0][0] == 6 and got[1][2] >= 120 * MB            # at 30 MB and at 120 MB in the day: each said once
    assert P.dns_volume(p, 1 * MB, t + DAY + 5) is None and p["dq"] == 1 * MB                       # a new day starts from nothing
    young = P.new_profile(T0)
    assert P.dns_volume(young, 500 * MB, T0 + 60) is None and P.dns_volume(young, 1, T0 + 120) is None      # a picture that is days old: counted, not yet said


def test_older_pictures_without_the_newer_counters_still_work():
    p, t = settled()
    for k in ("et", "ya", "yar", "yn", "ed", "dq", "dqr", "dqd"):
        p.pop(k, None)
    for st in p["g"].values():
        for k in ("uo", "ft", "so", "sr", "sd", "yd", "k"):
            st.pop(k, None)
    win = {"net:198.51.100": [200 * MB, 210 * MB, 1], "n:google.com": [2 * MB, 40 * MB, 20], "net:203.0.113": [60 * MB, 1 * MB, 1]}
    P.judge(p, win, t, "machine")
    P.learn(p, win, t, "machine")
    P.learn(p, win, t + DAY, "machine")
    assert P.dns_volume(p, 1, t) is None and P.is_known(p, "n:google.com", t) and not P.is_known(p, "net:203.0.113", t) and not P.is_known({}, "x", t)
