"""The behaviour engine: what each machine, and each program on it, normally does with data. Where it gets it from, where it sends it, and how much.

Why it exists. A program can be perfectly ordinary (signed, from Microsoft, in the right folder) and still be doing something it never does. Calculator fetches a few kilobytes of exchange rates
from Microsoft. If Calculator takes fifty megabytes, or sends two megabytes anywhere, or deals with a place it has never dealt with, that is the sign, however clean the file looks. A virus list
cannot see that, and neither can a rule about names. So this engine keeps, for every machine and for every program on it, a small picture of its normal life and judges each new five minutes of
traffic against three kinds of knowledge:

  1. what kind of program it is (CLASSES): a small Windows tool needs kilobytes and only ever talks to its maker; an updater takes a lot in and sends almost nothing out; a browser goes everywhere;
  2. what THIS machine's copy of it has done before (the profile: the places it deals with, and the most it ever moved at a time);
  3. what the same program does on the other machines of the business (the fleet): new for one machine but usual for everybody else is not news.

What is judged is always a combination: an unusual AMOUNT going to (or coming from) an unusual PLACE, by a program that has no reason for either. A new place alone is normal life (the Internet
moves), and a lot of data alone is normal work (backups, uploads). Together, from the wrong program, they are what stealing data looks like.

Where the numbers come from. The amounts are counted at the firewall, in the server's own connection table, not inside the machine: nothing running in the machine can make them smaller. The
watcher inside the machine only says which program owns which connection (service.py puts the two together). A machine without the watcher still has its machine-level picture.

Hard to fool on purpose:
  * a place becomes "known" only after two weeks and several different days (or when other machines deal with it too), so a thief cannot make a place familiar in an afternoon;
  * "the most it ever moved" can at most double in a day once the picture is established, and nothing is learned from five minutes that were flagged, so the limit cannot be walked up
    quietly. And what counts as "a lot to a new place" has a ceiling that habit alone never lifts (A_LOT_CEIL, DAY_CEIL): only the administrator's "this is normal for us" does;
  * a slow leak is caught by adding up what goes to a young place over days, not only by looking at each five minutes, and what goes to ALL young places in a day is added up too, so
    sending a little to a different place every five minutes does not get round it;
  * a call is told from an upload by its shape (a call flows both ways, an upload flows one way), so meetings are not mistaken for theft. A thief can fake that shape by having junk sent
    back, so the shape only excuses what a call can really move: more than CALL_MAX in five minutes is an upload whatever comes back, and "calls" with young places that add up to more
    than a working day of meetings are asked about (steady-stream);
  * the places a picture starts with (its first three days) are accepted as its own without the two weeks, so a new machine does not raise an alert about everything. But several
    gigabytes going to such a place while it is still less than two weeks old, on this machine only, is asked about once (FOUND_TIERS);
  * name look-ups are tiny: megabytes of them in a day are data being carried out inside them, to whatever server (dns_volume).
What it cannot see is in the guide: data leaving inside a service the business really uses, in amounts that service normally carries.

Plain functions and plain dicts, no I/O: every judgement can be tested with made-up traffic (tests/test_smartsec_engine.py and the weeks of simulated work in tests/test_smartsec_sim.py).
"""
from __future__ import annotations

import ipaddress

from . import rules as R

KB, MB, GB = 1 << 10, 1 << 20, 1 << 30
GUARD = "pattern_guard"
WINDOW = 300                                   # seconds one look covers
MAX_GROUPS = {"machine": 400, "app": 80}
MAX_APPS = 48
YOUNG_DAYS = 14                                # a place is "young" for this long after it was first dealt with
KNOWN_DAYS = 3                                 # ...and must have been dealt with on at least this many different days
MATURE_DAYS, MATURE_WINDOWS = 3, 20            # a picture is "established" after this much life
FOUNDING = 3 * 86400                           # the places dealt with in a picture's first three days are what it started with: they need the different days, not the two weeks
DECAY = 0.97                                   # per day: an old peak slowly stops counting
MACHINE = {"label": "a machine", "new_out": 150 * MB, "surge_out": 400 * MB}
SLOW_TIERS = (2, 8, 32)                        # a slow leak: what went to one young place adds up to this many times the "a lot at once" amount
SPREAD_TIERS = (1, 4, 16)                      # ...and spread over many young places in one day: this many times the day's allowance
SPREAD_DAY = 1 * GB                            # the least a day's uploads to places a machine does not normally send to must add up to before it is news
LAN_PULL = 2 * GB                              # taking this much at once from another computer on the network is collecting
CALL_MAX = 400 * MB                            # more than a call can move in five minutes (about 10 megabits a second): this much going out is an upload, whatever comes back
A_LOT_CEIL = 16                                # habit can raise "a lot to a new place" to at most this many times the kind's own amount (the administrator's word can raise it further)
DAY_CEIL = 8 * GB                              # ...and a day's allowance for places it does not normally send to, to at most this
FOUND_TIERS = (16, 64, 256)                    # a place the picture started with, still under two weeks old: asked about when uploads to it add up to this many times "a lot"
STREAM_DAY = 6 * GB                            # sent in one day to ONE young place in the shape of a call: more than a working day of meetings
YOUNG_DAY_ANY = 12 * GB                        # ...and to all young places together, whatever the shape
STREAM_TIERS = (1, 4, 16)
DNS_DAY = 30 * MB                              # name look-ups sent in a day: ten times what a busy computer needs
DNS_TIERS = (1, 4, 16)

# What kind of program it is. out / in: the most a program of this kind has any reason to move in five minutes. vendor_only: it only ever deals with its maker.
# new_out: "a lot" to send to a place it has not sent to before. surge_out / surge_in: the least that counts as "far more than it ever did". no_dest: it goes everywhere by nature, so
# where it goes is not judged for the program (the machine's own picture still sees a lot going to a new place).
CLASSES = {
    "utility": {"label": "a small Windows tool", "vendor_only": True, "out": 1 * MB, "in": 20 * MB, "surge_out": 300 * KB, "surge_in": 5 * MB, "new_out": 1 * MB},
    "system": {"label": "a part of Windows itself", "vendor_only": True, "out": 8 * MB, "in": 150 * MB, "surge_out": 2 * MB, "surge_in": 60 * MB, "new_out": 4 * MB},
    "updater": {"label": "an updater", "out": 30 * MB, "surge_out": 10 * MB, "new_out": 15 * MB},
    "script": {"label": "a command or script tool", "surge_out": 30 * MB, "new_out": 25 * MB, "eager": True},
    "office": {"label": "an office program", "surge_out": 300 * MB, "new_out": 60 * MB},
    "sync": {"label": "a file-sync program", "new_out": 200 * MB},
    "comms": {"label": "a meeting or chat program", "new_out": 150 * MB},
    "ai": {"label": "an AI assistant", "surge_out": 20 * MB, "new_out": 20 * MB},       # what goes into it is what you typed or attached: megabytes, to its own service. More, or to somewhere else, is data leaving through it
    "open": {"label": "a web browser", "new_out": 150 * MB, "no_dest": True},
    "host": {"label": "a Windows service host", "new_out": 300 * MB, "no_dest": True},
    "unknown": {"label": "a program", "surge_out": 60 * MB, "new_out": 40 * MB},
}
_C = {
    "utility": "calc.exe calculatorapp.exe notepad.exe mspaint.exe snippingtool.exe wordpad.exe write.exe charmap.exe winver.exe magnify.exe osk.exe narrator.exe stikynot.exe soundrecorder.exe",
    "system": "explorer.exe dllhost.exe taskhostw.exe lsass.exe services.exe winlogon.exe csrss.exe smss.exe wininit.exe dwm.exe conhost.exe ctfmon.exe sihost.exe fontdrvhost.exe spoolsv.exe runtimebroker.exe "
              "startmenuexperiencehost.exe shellexperiencehost.exe textinputhost.exe lockapp.exe logonui.exe audiodg.exe searchhost.exe searchindexer.exe",
    "updater": "wuauclt.exe usoclient.exe usocoreworker.exe mousocoreworker.exe tiworker.exe trustedinstaller.exe musnotification.exe microsoftedgeupdate.exe googleupdate.exe msiexec.exe officeclicktorun.exe "
               "setup.exe update.exe winget.exe unattended-upgrade apt apt-get dnf yum snapd packagekitd",
    "script": "powershell.exe pwsh.exe cmd.exe wscript.exe cscript.exe mshta.exe rundll32.exe regsvr32.exe certutil.exe bitsadmin.exe curl.exe wget.exe python.exe pythonw.exe node.exe wmic.exe ftp.exe tftp.exe "
              "bash sh dash zsh python python3 perl ruby php curl wget nc ncat netcat socat scp sftp rsync ftp",
    "office": "winword.exe excel.exe powerpnt.exe outlook.exe olk.exe onenote.exe msaccess.exe mspub.exe visio.exe thunderbird.exe acrobat.exe acrord32.exe soffice.bin",
    "sync": "onedrive.exe dropbox.exe googledrivefs.exe box.exe nextcloud.exe megasync.exe icloud.exe iclouddrive.exe rclone.exe",
    "comms": "teams.exe ms-teams.exe msteams.exe zoom.exe cpthost.exe slack.exe webex.exe skype.exe discord.exe whatsapp.exe telegram.exe signal.exe",
    "ai": "claude.exe chatgpt.exe copilot.exe m365copilot.exe gemini.exe perplexity.exe ollama.exe lmstudio.exe cursor.exe windsurf.exe claude ollama",
    "open": "chrome.exe msedge.exe firefox.exe brave.exe opera.exe iexplore.exe msedgewebview2.exe vivaldi.exe chrome chromium firefox firefox-bin",
    "host": "svchost.exe system backgroundtaskhost.exe systemd networkmanager",
}
APP_CLASS = {name: cls for cls, names in _C.items() for name in names.split()}
# The names a person knows these by (only where the file name is not already the name).
NICE = {"calc.exe": "Calculator", "calculatorapp.exe": "Calculator", "notepad.exe": "Notepad", "mspaint.exe": "Paint", "snippingtool.exe": "Snipping Tool", "explorer.exe": "Windows Explorer", "winword.exe": "Word",
        "excel.exe": "Excel", "powerpnt.exe": "PowerPoint", "outlook.exe": "Outlook", "olk.exe": "Outlook", "msedge.exe": "Edge", "chrome.exe": "Chrome", "firefox.exe": "Firefox", "powershell.exe": "PowerShell",
        "pwsh.exe": "PowerShell", "cmd.exe": "the command prompt", "onedrive.exe": "OneDrive", "teams.exe": "Teams", "ms-teams.exe": "Teams", "svchost.exe": "a Windows service host"}
TWO_LEVEL = frozenset("co.uk org.uk ac.uk gov.uk me.uk com.au net.au org.au co.nz co.jp ne.jp or.jp com.br com.mx co.za com.sg com.hk co.in com.cn com.tr co.kr com.tw com.ar co.il com.pl com.ua co.th "
                      "com.my com.ph co.id com.vn com.eg com.sa com.ng co.ke".split())


def fmt(n: float) -> str:
    n = float(n or 0)
    return f"{n / GB:.1f} GB" if n >= GB else f"{n / MB:.0f} MB" if n >= 10 * MB else f"{n / MB:.1f} MB" if n >= MB else f"{n / KB:.0f} KB" if n >= KB else f"{int(n)} bytes"


def nice(app: str) -> str:
    a = str(app or "").split("@")[0]
    return f"{NICE[a]} ({a})" if a in NICE else a


# ---- places ---------------------------------------------------------------------------------------------------------------------------------------------------------
def registrable(host: str) -> str:
    """The part of a name its owner registered: files.example.co.uk -> example.co.uk."""
    lab = [x for x in str(host or "").lower().strip(".").split(".") if x]
    if len(lab) < 2:
        return ".".join(lab)
    return ".".join(lab[-(3 if len(lab) >= 3 and ".".join(lab[-2:]) in TWO_LEVEL else 2):])


def group_of(ip: str, name: str = "") -> str:
    """One "place" for many addresses: the owner's name when it is known (the watcher tells), else the block of addresses. Addresses rotate all day; the owner does not.
       lan:<address>   a computer on your own networks (they keep their address)
       n:<name>        a named place. Where anybody can rent a name (a storage bucket, a tenant), the whole name is the place: one bucket is not the next one
       net:<block>     no name known: the block of 256 addresses it is in"""
    name = str(name or "").lower().strip(".")
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        a = None
    if a is not None and not R.is_public(str(ip)):
        return f"lan:{ip}"
    if name and "." in name and not name.replace(".", "").isdigit():
        return "n:" + (".".join(name.split(".")[-5:]) if R.under(name, R.RENTABLE) else registrable(name))[:80]
    if a is None:
        return f"net:{ip}"[:60]
    return "net:" + (".".join(str(ip).split(".")[:3]) if a.version == 4 else ":".join(a.exploded.split(":")[:3]))


def show(g: str) -> str:
    kind, _, v = str(g).partition(":")
    return v if kind in ("n", "lan") else f"{v}.x" if kind == "net" and "." in v else f"{v}::" if kind == "net" else str(g)


def is_vendor(g: str) -> bool:
    return str(g).startswith("n:") and R.vendor_host(g[2:])


def app_key(name: str, path: str = "", signed: bool = False) -> tuple[str, str, bool]:
    """(the name the picture is kept under, its class, whether it is the genuine program). A class is only believed of the genuine program: something calling itself chrome.exe from a download
    folder is not a browser, it is an unknown program (kept under its own name so it never borrows the real one's picture)."""
    n = R.base(name or path)
    genuine = bool(signed) or R.where(path) == "trusted"
    if not genuine and R.where(path) in ("userland", "other", "unknown") and path:
        return f"{n}@{R.where(path)}", "unknown", False
    return n, (APP_CLASS.get(n, "unknown") if genuine or not path else "unknown"), genuine or not path


# ---- the picture ----------------------------------------------------------------------------------------------------------------------------------------------------
def new_profile(now: float) -> dict:
    """t0 first seen; days / ld: different days seen, the last one; w: five-minute looks with traffic; eo / ei: the most ever sent / taken in one look (bo / bi: what that was when today began);
    en: the most ever sent at once to a place that was new (bn: at the start of today); et: the amount the administrator said is normal to send to a new place;
    h: looks with traffic for each hour of the day; g: the places;
    ys: sent today, as uploads, to places it does not normally send to (ye: the most on any day, yb: what that was when today began, yr: how far today's has been reported);
    ya / yar: the same whatever the shape, and how far it was reported; dq / dqr / dqd: name look-ups sent today, how far reported, which day.
    A place: d different days, ld the last one, w looks, o / i the most sent / taken in one look (bo / bi at the start of today), to / ti totals, f first seen, yo sent while young (yt: reported),
    uo sent as uploads in all (ft: reported, for a place the picture started with), so / sr / sd sent today whatever the shape, reported, which day, n most connections, k taught as known."""
    return {"v": 1, "t0": now, "days": 0, "ld": -1, "w": 0, "eo": 0, "ei": 0, "bo": 0, "bi": 0, "en": 0, "bn": 0, "et": 0, "h": [0] * 24, "g": {}, "ys": 0, "ye": 0, "yb": 0, "yr": 0, "ya": 0, "yar": 0}


def mature(p: dict) -> bool:
    return p.get("days", 0) >= MATURE_DAYS and p.get("w", 0) >= MATURE_WINDOWS


def _day(now: float) -> int:
    return int(now // 86400)


def _known(p: dict, st: dict | None, now: float, fleet_ok: bool) -> bool:
    """Is this a place this one deals with: usual elsewhere in the business, or dealt with here on several different days and either for two weeks or since the picture began."""
    return fleet_ok or (st is not None and bool(st.get("k") or (st["d"] >= KNOWN_DAYS and (now - st["f"] >= YOUNG_DAYS * 86400 or st["f"] - p["t0"] < FOUNDING))))


def is_known(p: dict, g: str, now: float) -> bool:
    """Has the machine (or program) with this picture dealt with this place long enough for it to be one of its own."""
    return bool(p) and "t0" in p and _known(p, (p.get("g") or {}).get(g), now, False)


def _founding_young(p: dict, st: dict | None, now: float) -> bool:
    """One of the places the picture started with, and still less than two weeks old (and not taught): known, but large amounts to it are still asked about."""
    return st is not None and not st.get("k") and st["f"] - p["t0"] < FOUNDING and now - st["f"] < YOUNG_DAYS * 86400


def _params(level: str, cls: str) -> dict:
    return MACHINE if level == "machine" else CLASSES.get(cls, CLASSES["unknown"])


def _a_lot(p: dict, C: dict) -> int:
    """How much is "a lot" for this one to send to a place that is new to it: the class's amount, or four times the most it has ever sent that way (a business that does it every week is not news)."""
    base = C.get("new_out", 40 * MB)
    return int(max(min(max(base, 4 * p.get("en", 0)), A_LOT_CEIL * base), 2 * p.get("et", 0)))      # habit lifts it only so far; what the administrator approved lifts it as far as was approved


def _pieces(p: dict, T: int) -> int:
    """What may add up, in small pieces, to a place that is new before it is a slow leak: "a lot at once", or what the administrator said is normal for this one to send that way."""
    return int(max(T, p.get("ey", 0)))


def _tier(total: float, T: int, tiers=SLOW_TIERS) -> int:
    return sum(1 for k in tiers if total >= k * T)


def _day_allowance(p: dict) -> int:
    """How much this one may send in a day to places it does not normally send to before that is news: a gigabyte, or four times the most it ever did in a day."""
    return int(max(min(max(SPREAD_DAY, 4 * p.get("ye", 0)), DAY_CEIL), 2 * p.get("ed", 0), 4 * p.get("et", 0), p.get("ey", 0)))      # (what may go to one new place, at once or in pieces, may go to a few of them in a day)


def _quiet_hour(p: dict, now: float) -> bool:
    return p.get("days", 0) >= 7 and p.get("w", 0) >= 200 and p["h"][int(now // 3600) % 24] * 50 < p["w"]


def usual(p: dict, n: int = 3) -> list[str]:
    """The places this one deals with most, in words."""
    return [show(g) for g, st in sorted(p.get("g", {}).items(), key=lambda kv: -(kv[1]["to"] + kv[1]["ti"])) if not g.startswith("lan:")][:n]


def judge(p: dict, win: dict, now: float, level: str = "machine", app: str = "", cls: str = "unknown", genuine: bool = True, fleet=frozenset(), fleet_app: bool = True, who: str = "This machine",
          settled: bool | None = None) -> list[dict]:
    """The findings for one look. win: {place: [bytes sent, bytes taken, connections]}. Changes nothing (learn() does).
    level: "machine" (the whole machine, as the firewall sees it) or "app" (one program, when the watcher says which program owns which connection).
    fleet: the places that are usual for this program (or for machines) elsewhere in the business; fleet_app: other machines run this program too.
    settled: is the MACHINE's own picture established (for a program: a program that turns up on a machine that has long been watched is news from its first day; on a machine that is
    itself only days old, everything is new). Left out: whether this picture is."""
    settled = mature(p) if settled is None else settled
    C = _params(level, cls)
    T = _a_lot(p, C)
    eager = level == "app" and (C.get("eager") or not genuine)          # a script tool, or a program that is not what its name says: the same amounts weigh more
    quiet = _quiet_hour(p, now)
    out: list[dict] = []
    subject = app if level == "app" else "machine"
    ext = {g: v for g, v in win.items() if not g.startswith("lan:")}
    tot_o, tot_i = sum(v[0] for v in ext.values()), sum(v[1] for v in ext.values())
    young_o, young_n, young_any = 0, 0, 0                             # what this look sends to places it does not normally send to (as uploads; how many such places are new today; whatever the shape)
    day = _day(now)

    def add(rule, points, text, fix, g="", strong=False, o=0, i=0):
        if quiet:
            points, text = points + 8, text + " It happened at an hour when this is normally idle."
        f = R.F(f"pol:{rule}", GUARD, min(points, 90), text, fix, "T1041" if o >= i else "T1105", strong=strong, evidence=f"{subject}: {fmt(o)} sent, {fmt(i)} taken" + (f", {show(g)}" if g else ""), sig_parts=(subject, g))
        f["place"], f["amt"], f["app"] = g, int(o), (app if level == "app" else "")      # for learn() (what went to a flagged place teaches nothing) and for "this is normal for us" (teach_amount)
        out.append(f)

    for g, v in win.items():
        o, i, n = int(v[0]), int(v[1]), int(v[2]) if len(v) > 2 else 0
        if not o and not i:
            continue
        st = p["g"].get(g)
        fleet_ok = g in fleet
        known = _known(p, st, now, fleet_ok)
        up = o > 0 and (o >= 4 * i or o >= CALL_MAX)                  # shaped like an upload (a call flows both ways), or simply more than any call moves
        place = show(g)
        if g.startswith("lan:"):
            most = st["i"] if st else 0
            if level == "machine" and i >= 4 * max(o, 1) and i >= max(LAN_PULL, 8 * most):
                add("collection", 30, f"{who} took {fmt(i)} from {place} on your network in five minutes" + (f", far more than the {fmt(most)} it ever took at once." if most else ", and it has not taken data from there before."),
                    ["Check what is copying files. A thief gathers files first and sends them out afterwards."], g, o=o, i=i)
            continue
        if level == "app" and C.get("vendor_only") and genuine:
            # a program that only ever deals with its maker
            if g.startswith("n:") and not is_vendor(g) and not fleet_ok and o + i >= 100 * KB:
                big = o >= 1 * MB or o + i >= 20 * MB
                add("out-of-place", 72 if big else 50, f"{nice(app)} {'sent ' + fmt(o) + ' to' if o >= i else 'took ' + fmt(i) + ' from'} {place}. It is {C['label']}: it only ever deals with its maker, and a few kilobytes at that."
                    + ("" if big else " A program plugged into it may be doing this."), ["Isolate and look for what is using it." if big else "Check which program was installed lately."], g, strong=big, o=o, i=i)
                continue
            if o >= C["out"] or i >= C["in"]:
                odd = not known and not is_vendor(g)
                add("more-than-needed", 66 if odd else 50, f"{nice(app)} {'sent ' + fmt(o) + ' to' if o >= C['out'] else 'took ' + fmt(i) + ' from'} {place} in five minutes. It is {C['label']} and has no need for that much"
                    + (f": here it never moved more than {fmt(max(p['eo'], p['ei']))} at a time." if mature(p) else "."), ["Isolate and look for what is using it." if odd else "Check what it was doing."], g, strong=odd, o=o, i=i)
                continue
        if level == "app" and C.get("no_dest"):
            continue                                                    # a browser or a service host goes everywhere: the machine's own picture judges a lot going to a new place
        if level == "app" and "out" in C and not C.get("vendor_only") and o >= C["out"] and up:
            add("more-than-needed", 66 if (not known and not is_vendor(g)) else 50, f"{nice(app)} sent {fmt(o)} to {place} in five minutes. It is {C['label']}: it takes data in, it has no reason to send that much out.",
                ["Check what it is sending."], g, strong=not known and not is_vendor(g), o=o, i=i)
            continue
        if not known and up and not (level == "app" and is_vendor(g)):
            young_o, young_n = young_o + o, young_n + (0 if st and st.get("yd") == day else 1)
            young_total = (st["yo"] if st else 0) + o
            if o >= T:
                add("new-place", (66 if eager else 45) + (8 if o >= 10 * T else 0), f"{who if level == 'machine' else nice(app)} sent {fmt(o)} to {place}, a place {'this machine' if level == 'machine' else 'it'} has "
                    + ("not sent data to before." if st is None else "only just started dealing with.") + (f" It normally deals with {', '.join(usual(p))}." if level == "app" and usual(p) else "")
                    + ("" if eager else " Fine if the person meant to send files there."), ["Ask the person. Quarantine if nobody sent files on purpose."], g, strong=eager, o=o, i=i)
                continue
            tier = _tier(young_total, _pieces(p, T))
            if tier > (st["yt"] if st else 0) and settled:           # (while the machine's picture is days old everything is new: what adds up then is how it gets to know its places)
                add("slow-leak", (52 if eager else 40) + 6 * (tier - 1), f"{who if level == 'machine' else nice(app)} has now sent {fmt(young_total)} in small pieces to {place}, a place it only started dealing with "
                    + ("today." if st is None or now - st["f"] < 86400 else f"{int((now - st['f']) // 86400)} days ago.") + " Data taken a little at a time looks like this.", ["Check what is sending to it."], g, o=young_total, i=i)
                continue
        if not known and o and not (level == "app" and is_vendor(g)):
            young_any += o
            if level == "machine" and not up and settled:
                # flowing both ways, like a call: fine for an hour or two. All day, to a place it only just met, is more than meetings (and is how an upload is dressed up as a call)
                today = (st.get("so", 0) if st and st.get("sd") == day else 0) + o
                tier = _tier(today, STREAM_DAY, STREAM_TIERS)
                if tier > (st.get("sr", 0) if st and st.get("sd") == day else 0):
                    add("steady-stream", 40 + 6 * (tier - 1), f"{who} has sent {fmt(today)} today to {place}, a place it only just started dealing with, with about as much coming back. A call looks like this for an hour or two; "
                        "this much in a day is more than meetings, and it is how an upload can be made to look like a call.", ["Check what is talking to it."], g, o=today, i=i)
                    continue
        if known and up and not fleet_ok and _founding_young(p, st, now) and settled and not (level == "app" and is_vendor(g)):
            total = st.get("uo", 0) + o
            tier = _tier(total, T, FOUND_TIERS)
            if tier > st.get("ft", 0):
                add("slow-leak", (52 if eager else 40) + 6 * (tier - 1), f"{who if level == 'machine' else nice(app)} has now sent {fmt(total)} to {place}, a place it has only dealt with for {int((now - st['f']) // 86400)} days "
                    "and that no other machine here uses. Fine if it is a backup, a sync or an upload you set up.", ["Check what is sending to it. Press “This is normal for us” if you set it up."], g, o=total, i=i)
                continue
        if known and up and st and st["o"] > 0 and o >= max(C.get("surge_out", 200 * MB), 8 * st["o"]):
            add("surge", (40 if (o >= 20 * st["o"] and o >= 5 * C.get("surge_out", 200 * MB)) else 30) + (15 if eager else 0), f"{who if level == 'machine' else nice(app)} sent {fmt(o)} to {place} in five minutes. It deals with that place regularly, "
                f"but never sent it more than {fmt(st['o'])} at a time.", ["Check whether a large upload or backup was meant."], g, o=o, i=i)
            continue
        if level == "app" and mature(p) and st is None and not fleet_ok and not is_vendor(g) and o + i >= 1 * MB:
            add("new-contact", 30, f"{nice(app)} is dealing with {place} for the first time ({fmt(o)} sent, {fmt(i)} taken)." + (f" It normally deals with {', '.join(usual(p))}." if usual(p) else ""),
                ["Nothing to do unless other signs appear."], g, o=o, i=i)
            continue
        if level == "app" and st and st.get("n", 0) and n >= max(300, 10 * st["n"]):
            add("request-burst", 26, f"{nice(app)} opened {n} connections to {place} in five minutes, where {st['n']} was the most before. Something is asking for far more than usual.", ["Check what it is doing."], g, o=o, i=i)
    if level == "machine" and settled and not any(f["rule"] in ("pol:new-place", "pol:slow-leak", "pol:steady-stream") for f in out):
        # nothing remarkable to any one place in this look: the day as a whole (a lot, a little at a time, to one new place after another or to many at once)
        same = p.get("ld") == day
        if young_o and (p.get("yn", 0) if same else 0) + young_n >= 2:       # two or more such places today, in this look or one after another (to ONE place it is a slow leak, above)
            D, today = _day_allowance(p), (p.get("ys", 0) if same else 0) + young_o
            tier = _tier(today, D, SPREAD_TIERS)
            if tier > (p.get("yr", 0) if same else 0):
                add("spread", 40 + 6 * (tier - 1), f"{who} has sent {fmt(today)} today to places it does not normally send to, in amounts that are each unremarkable. Data taken out through many doors looks like this.", ["Check what is sending."], "", o=today, i=0)
        if young_any and not out:
            today = (p.get("ya", 0) if same else 0) + young_any
            tier = _tier(today, max(YOUNG_DAY_ANY, 2 * p.get("ed", 0)), STREAM_TIERS)
            if tier > (p.get("yar", 0) if same else 0):
                add("steady-stream", 40 + 6 * (tier - 1), f"{who} has sent {fmt(today)} today to places it only just started dealing with, counting everything, calls included. That is more than a day of meetings.", ["Check what is sending."], "", o=today, i=0)
    if level == "app" and not out and not C.get("no_dest"):
        # nothing about any one place: the program as a whole, against the most it ever moved
        if now - p["t0"] < 86400 and not fleet_app and tot_o >= 50 * MB and tot_o >= 4 * tot_i:
            add("new-program", 65 if not genuine else 45, f"{nice(app)}, a program first seen on this machine today, has sent {fmt(tot_o)} out in five minutes.", ["Find out what it is and who installed it."], "", strong=not genuine, o=tot_o, i=tot_i)
        elif mature(p) and "surge_out" in C and p["eo"] > 0 and tot_o >= max(C["surge_out"], 10 * p["eo"]) and tot_o >= 4 * tot_i:
            add("surge", 50 if C.get("vendor_only") else 35, f"{nice(app)} sent {fmt(tot_o)} in five minutes. It has never sent more than {fmt(p['eo'])} at a time.", ["Check what it is sending."], "", o=tot_o, i=tot_i)
        elif mature(p) and "surge_in" in C and p["ei"] > 0 and tot_i >= max(C["surge_in"], 10 * p["ei"]):
            add("surge", 45, f"{nice(app)} took {fmt(tot_i)} in five minutes. It has never asked for more than {fmt(p['ei'])} at a time.", ["Check what it is fetching."], "", o=tot_o, i=tot_i)
    return out


def _grow(env: int, x: int, base: int, limited: bool, least: int) -> int:
    """The most ever seen, moving up to x. Once the picture is established it can at most double in a day (from what it was when the day began), so it cannot be walked up quietly."""
    if x <= env:
        return env
    return int(x) if not limited else int(max(env, min(x, max(2 * base, least))))


def learn(p: dict, win: dict, now: float, level: str = "machine", cls: str = "unknown", flagged=()) -> None:
    """Add one look to the picture. flagged: the places that were flagged in this look: what went there is counted (so a slow leak keeps adding up) but it teaches nothing."""
    day = _day(now)
    if p["ld"] != day:
        p["days"], p["ld"] = p["days"] + 1, day
        p["ye"] = _grow(int(p.get("ye", 0) * DECAY), p.get("ys", 0), int(p.get("yb", 0) * DECAY), mature(p), 256 * MB) if p.get("yr", 0) == 0 else int(p.get("ye", 0) * DECAY)      # (a day that was flagged teaches nothing)
        p["yb"], p["ys"], p["yr"], p["ya"], p["yar"], p["yn"] = p["ye"], 0, 0, 0, 0, 0
        for k in ("eo", "ei", "en"):
            p[k] = int(p[k] * DECAY)
        p["bo"], p["bi"], p["bn"] = p["eo"], p["ei"], p["en"]
        for st in p["g"].values():
            st["o"], st["i"] = int(st["o"] * DECAY), int(st["i"] * DECAY)
            st["bo"], st["bi"] = st["o"], st["i"]
            for k in ("sd", "so", "sr", "yd"):                        # (today's own counters: gone with the day, so a picture stays small)
                st.pop(k, None)
    if not any(v[0] or v[1] for v in win.values()):
        return
    C = _params(level, cls)
    T = _a_lot(p, C)
    est = mature(p)
    p["w"] += 1
    p["h"][int(now // 3600) % 24] += 1
    flagged = set(flagged)
    whole = "" in flagged                                             # the program as a whole was flagged: its totals teach nothing
    if not whole:
        p["eo"] = _grow(p["eo"], sum(v[0] for g, v in win.items() if not g.startswith("lan:") and g not in flagged), p["bo"], est, 1 * MB)
        p["ei"] = _grow(p["ei"], sum(v[1] for g, v in win.items() if not g.startswith("lan:") and g not in flagged), p["bi"], est, 16 * MB)
    if level == "app" and C.get("no_dest"):
        return
    cap = MAX_GROUPS[level]
    for g, v in win.items():
        o, i, n = int(v[0]), int(v[1]), int(v[2]) if len(v) > 2 else 0
        if not o and not i:
            continue
        st = p["g"].get(g)
        if st is None:
            if len(p["g"]) >= cap:
                old = min((k for k, s in p["g"].items() if s["ld"] != day), key=lambda k: (p["g"][k]["d"], p["g"][k]["ld"], p["g"][k]["to"] + p["g"][k]["ti"]), default=None)
                if old is None:
                    continue                                          # the picture is full of places seen today: this one waits
                del p["g"][old]
            st = p["g"][g] = {"d": 0, "ld": -1, "w": 0, "o": 0, "i": 0, "to": 0, "ti": 0, "f": now, "yo": 0, "yt": 0, "bo": 0, "bi": 0, "n": 0}
        young = not _known(p, st, now, False)
        up = o > 0 and (o >= 4 * i or o >= CALL_MAX)
        st["w"] += 1
        st["to"] += o
        st["ti"] += i
        if up and not g.startswith("lan:"):
            st["uo"] = st.get("uo", 0) + o
            if _founding_young(p, st, now) and (g in set(flagged) or est):
                st["ft"] = max(st.get("ft", 0), _tier(st["uo"], T, FOUND_TIERS))        # (not while the picture is days old: what piled up then is asked about on the first settled day, once)
        if young and not g.startswith("lan:"):
            st["yo"] += o
            st["yt"] = max(st["yt"], _tier(st["yo"], _pieces(p, T)))
            if st.get("sd") != day:
                st["sd"], st["so"], st["sr"] = day, 0, 0
            st["so"] += o
            st["sr"] = max(st["sr"], _tier(st["so"], STREAM_DAY, STREAM_TIERS))
            if level == "machine":
                p["ya"] = p.get("ya", 0) + o
                if up:
                    p["ys"] = p.get("ys", 0) + o
                    if st.get("yd") != day:
                        st["yd"], p["yn"] = day, p.get("yn", 0) + 1
        if g in flagged:
            continue
        if st["ld"] != day:
            st["d"], st["ld"] = st["d"] + 1, day
        lim = est and st["d"] >= KNOWN_DAYS
        st["o"], st["i"], st["n"] = _grow(st["o"], o, st["bo"], lim, 256 * KB), _grow(st["i"], i, st["bi"], lim, 4 * MB), max(st["n"], n)
        if young and not g.startswith("lan:") and up and o < T:
            p["en"] = _grow(p["en"], o, p["bn"], est, 4 * MB)        # only what was not "a lot" teaches what a lot is: one approved place does not make every new place fine
    if level == "machine":
        p["yr"] = max(p.get("yr", 0), _tier(p.get("ys", 0), _day_allowance(p), SPREAD_TIERS))
        p["yar"] = max(p.get("yar", 0), _tier(p.get("ya", 0), max(YOUNG_DAY_ANY, 2 * p.get("ed", 0)), STREAM_TIERS))


def teach_amount(p: dict, amount: int, place: str = "", what: str = "at-once") -> None:
    """The administrator said "this is normal for us" about data going somewhere new. The place (when the alert was about one) is one of this picture's own from now on: what goes there
    is no longer added up as going to a stranger. what: "at-once", a lot sent in one go: sending up to twice that much to a new place is no longer news; "day", a lot over a day to
    many places: up to twice that much in a day is no longer news; "pieces", what had added up in small pieces to a place that was new: several times that much adding up to another
    new place is no longer news either (a studio that sends its work to a new client every week is asked once, not every week); "place": only the place is taught."""
    if what == "at-once":
        p["et"] = max(p.get("et", 0), int(amount))
    elif what == "day":
        p["ed"] = max(p.get("ed", 0), int(amount))
    elif what == "pieces":
        p["ey"] = max(p.get("ey", 0), 4 * int(amount))
    st = (p.get("g") or {}).get(place) if place else None
    if st is not None:
        st["k"] = 1


def dns_volume(p: dict, sent: int, now: float, who: str = "This machine") -> dict | None:
    """Name look-ups are tiny: a busy computer sends a few megabytes of them in a day. Tens of megabytes are data being carried out inside the names themselves, to whatever server, which
    is the one road out that passes even a strict firewall. Adds this look's bytes to the day's count in the picture and returns a finding the first time each level is passed."""
    day = _day(now)
    if p.get("dqd") != day:
        p["dqd"], p["dq"], p["dqr"] = day, 0, 0
    p["dq"] = p.get("dq", 0) + int(sent)
    tier = _tier(p["dq"], DNS_DAY, DNS_TIERS)
    if tier <= p.get("dqr", 0):
        return None
    p["dqr"] = tier
    if not mature(p):
        return None                                                   # (counted, so that the first settled day does not report the whole of it at once)
    f = R.F("pol:dns-volume", GUARD, 40 + 6 * (tier - 1), f"{who} has sent {fmt(p['dq'])} of name look-ups today. Look-ups are tiny: this much is data being carried out inside them. "
            "A computer that is itself a name server for others does this too.", ["Check which program is asking. Press “This is normal for us” if this machine is a name server."], "T1048.003",
            evidence=f"{fmt(p['dq'])} of look-ups today", sig_parts=("machine", "dns"))
    f["place"], f["amt"], f["app"] = "", int(p["dq"]), ""
    return f


# ---- the fleet: what is usual across the business ---------------------------------------------------------------------------------------------------------------------
def fleet_of(stores: dict) -> dict:
    """stores: {machine id: {"m": machine picture, "a": {program: picture}}} -> {"m": {place: machines}, "a": {program: {"n": machines, "g": {place: machines}}}}.
    A place counts for a machine once it was dealt with there on two different days."""
    fm: dict = {}
    fa: dict = {}
    for st in stores.values():
        for g, s in ((st or {}).get("m") or {}).get("g", {}).items():
            if s["d"] >= 2:
                fm[g] = fm.get(g, 0) + 1
        for app, p in ((st or {}).get("a") or {}).items():
            e = fa.setdefault(app, {"n": 0, "g": {}})
            e["n"] += 1
            for g, s in p.get("g", {}).items():
                if s["d"] >= 2:
                    e["g"][g] = e["g"].get(g, 0) + 1
    return {"m": fm, "a": fa}


def fleet_places(fleet: dict, app: str | None = None, me_counts: bool = True) -> frozenset:
    """The places that are usual elsewhere: dealt with on at least two machines (so one infected machine cannot make a place usual by itself)."""
    src = (fleet or {}).get("m", {}) if app is None else ((fleet or {}).get("a", {}).get(app) or {}).get("g", {})
    return frozenset(g for g, n in src.items() if n >= 2)


def describe(store: dict, top: int = 6) -> list[dict]:
    """What the page shows for a machine: its busiest programs, the places each normally deals with and the most each ever moved at a time."""
    rows = []
    for app, p in ((store or {}).get("a") or {}).items():
        cls = APP_CLASS.get(app.split("@")[0], "unknown") if "@" not in app else "unknown"
        rows.append({"app": app, "name": nice(app), "kind": CLASSES[cls]["label"], "days": p.get("days", 0), "usual": usual(p, 4), "most_out": p.get("eo", 0), "most_in": p.get("ei", 0), "looks": p.get("w", 0), "settled": mature(p)})
    rows.sort(key=lambda r: -r["looks"])
    m = (store or {}).get("m") or {}
    return [{"app": "", "name": "The whole machine", "kind": "everything it sends and takes", "days": m.get("days", 0), "usual": usual(m, 5), "most_out": m.get("eo", 0), "most_in": m.get("ei", 0), "looks": m.get("w", 0), "settled": mature(m)}] + rows[:top] if m else rows[:top]
