"""What is normal for one machine, learned while it is healthy.

A machine is watched in two ways at once: against the clean-Windows list in rules.py (the same for every machine) and against its own habits here. Every business has software the list does not
know (the accounting program that phones its own server, the remote-support tool, a backup server that reaches every computer), so each machine gets a learning time (48 hours by default, counted
from when it was first watched and again from when its watcher is installed):

  * small oddities (weak signs) seen during the learning time are counted, not shown; the ones that came back are that machine's normal from then on ("graduate");
  * every other sign still warns during the learning time but does not cut the machine off, and it is remembered ("held"): what a machine was already doing when SmartSecurity arrived never
    cuts it off by surprise later. It stays a warning until the administrator decides. Only a sign that is NEW after the learning time can cut a machine off;
  * signs only an attack makes (fatal) always act, and so does a program talking to a criminal control server (urgent);
  * signs that the watching itself is being interfered with (TAMPER: the watcher went silent, a report too heavy to check) are never learned, held or taught: they always show;
  * connections and start-up items that were not themselves flagged are learned at any time, as long as nothing strong was seen in the same report.

"This is normal for us" on an alert teaches the same thing by hand. Install the watcher while the machine is healthy: what an infected machine does during its learning time would be learned too.
"""
from __future__ import annotations

from . import rules as R

MAX_DEST = 1500
MAX_PERSIST = 600
MAX_APPROVED = 1200
MAX_WEAK = 800
MAX_HELD = 300
MAX_TAUGHT = 200
WEAK_BELOW = 50                    # a sign under this many points that is not "strong" is a small oddity
TAMPER = frozenset({"pol:watcher-silent", "report-heavy"})


def fresh(now: float) -> dict:
    return {"first": now, "reports": 0, "dest": {}, "persist": [], "approved": [], "boots": 0, "weak": {}, "held": [], "graduated": False, "seeded": False, "taught": []}


def norm(b, now: float) -> dict:
    """What is kept about a machine, in today's shape whatever was stored (an older version's record, or a damaged one): missing parts are filled in, wrong ones replaced."""
    f = fresh(now)
    if not isinstance(b, dict):
        return f
    for k, v in f.items():
        if not isinstance(b.get(k), type(v)) or (isinstance(v, (int, float)) and isinstance(b.get(k), bool) != isinstance(v, bool)):
            b[k] = b.get(k) if (k == "first" and isinstance(b.get(k), (int, float)) and not isinstance(b.get(k), bool)) else v
    return b


def restart(b: dict, now: float):
    """A new learning time (the watcher was installed for the first time: what it sees is new to Yado One)."""
    b["first"], b["graduated"] = now, False
    b.setdefault("weak", {})


def dkey(proc: str, dst: str, port: int) -> str:
    net = ".".join(str(dst).split(".")[:3]) if "." in str(dst) else str(dst)
    return f"{R.base(proc)}|{net}|{int(port)}"


def learning(b: dict, now: float, hours: int) -> bool:
    return now - b.get("first", now) < hours * 3600


def is_weak(f: dict) -> bool:
    return not f["strong"] and not f["fatal"] and f["points"] < WEAK_BELOW and f["rule"] not in TAMPER


def seen_dest(b: dict):
    """A function (proc, dst, port) -> has this machine done this, in this way, at least twice while healthy."""
    d = b.get("dest", {})
    return lambda proc, dst, port: d.get(dkey(proc, dst, port), 0) >= 2 or (not proc and any(k.endswith(f"|{'.'.join(str(dst).split('.')[:3])}|{int(port)}") and v >= 2 for k, v in d.items()))


def absorb(b: dict, rep: dict, findings: list[dict], flagged_conns=(), flagged_persist=()):
    """Learn from a report: every connection and start-up item that was not itself flagged. Nothing is learned from a report with a strong sign in it (it would teach the machine that the attack is normal)."""
    b["reports"] = b.get("reports", 0) + 1
    if any(f["strong"] or f["fatal"] for f in findings):
        return
    d = b.setdefault("dest", {})
    bad = set(flagged_conns)
    for c in rep.get("conns", []):
        if R.is_public(c["dst"]) and (c["proc"], c["dst"], c["port"]) not in bad:
            k = dkey(c["proc"], c["dst"], c["port"])
            if k in d or len(d) < MAX_DEST:
                d[k] = min(d.get(k, 0) + 1, 1000)
    pl = b.setdefault("persist", [])
    have = set(pl)
    for p in rep.get("persist", []):
        k = f"{p['kind']}|{p['name'].lower()}"
        if k not in have and k not in flagged_persist and len(pl) < MAX_PERSIST:
            pl.append(k)
            have.add(k)


def seed(b: dict, rep: dict):
    """The very first report of a machine's first watcher: what is set to start by itself today is what this machine "always had". Done once in a machine's life: a watcher that is installed
    again later (perhaps because something removed it) does not get to call what it finds then "always there"."""
    b["seeded"] = True
    pl = b.setdefault("persist", [])
    have = set(pl)
    for p in rep.get("persist", []):
        k = f"{p['kind']}|{p['name'].lower()}"
        if k not in have and len(pl) < MAX_PERSIST:
            pl.append(k)
            have.add(k)


def note_weak(b: dict, findings: list[dict]):
    """During the learning time: count the small oddities instead of showing them."""
    w = b.setdefault("weak", {})
    for s in {f["sig"] for f in findings}:
        if s in w or len(w) < MAX_WEAK:
            w[s] = min(w.get(s, 0) + 1, 1000)


def graduate(b: dict) -> int:
    """The learning time is over: the small oddities that came back are this machine's normal. Returns how many were learned (0 when this was already done)."""
    if b.get("graduated"):
        return 0
    got = [s for s, n in (b.get("weak") or {}).items() if n >= 2]
    teach(b, got)
    b["graduated"] = True
    b["weak"] = {}
    return len(got)


def note_held(b: dict, findings: list[dict]):
    """During the learning time: remember every sign this machine already shows that is more than a small oddity. They keep warning, and they never cut it off by themselves later."""
    h = b.setdefault("held", [])
    for f in findings:
        if not is_weak(f) and not f["fatal"] and not f.get("urgent") and f["rule"] not in TAMPER and f["sig"] not in h and len(h) < MAX_HELD:
            h.append(f["sig"])


def teach(b: dict, sigs: list[str]):
    ap = b.setdefault("approved", [])
    for s in sigs:
        if s not in ap:
            ap.append(s)
    del ap[:-MAX_APPROVED]


def teach_by_hand(b: dict, items: list[dict], now: float):
    """The administrator said "this is normal for us". items: [{sig, text, rule}]. Kept with its words, so that it can be shown and taken back."""
    teach(b, [i["sig"] for i in items])
    t = b.setdefault("taught", [])
    have = {x.get("sig") for x in t}
    t += [{"sig": i["sig"], "text": str(i.get("text") or "")[:240], "rule": str(i.get("rule") or "")[:40], "at": now} for i in items if i["sig"] not in have]
    del t[:-MAX_TAUGHT]


def unteach(b: dict, sig: str) -> bool:
    """Take one thing back: it is flagged again the next time it is seen. Returns whether it was there."""
    had = sig in b.get("approved", []) or any(x.get("sig") == sig for x in b.get("taught", []))
    b["approved"] = [x for x in b.get("approved", []) if x != sig]
    b["taught"] = [x for x in b.get("taught", []) if x.get("sig") != sig]
    b["held"] = [x for x in b.get("held", []) if x != sig]
    return had
