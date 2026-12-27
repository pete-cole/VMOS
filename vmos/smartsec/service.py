"""SmartSecurity: takes in what each machine is doing, decides whether it is normal, and acts so that work carries on.

Two kinds of eyes, working together:
  the firewall   sees every machine's connections from outside, with nothing installed in the machine (criminal servers, odd ports, beaconing, a machine sweeping the network);
  the sensor     a small program inside the machine (Windows or Linux) that reports its programs, who they talk to, what starts by itself and what happens to its files.

What they see goes through the rules (rules.py) and the machine's own habits (baseline.py). The result is one verdict per machine:
  ok          nothing unusual
  watch       a few low signs, recorded
  suspicious  worth a look: the administrator is told, nothing is cut off
  critical    serious or well corroborated: the machine is quarantined at once (a sealed network zone: no Internet, no other machine, no server), the administrator gets a pop-up and an e-mail with the
              reasons and what to do, and, if Quiet Swap allows, a clean machine takes its place so the person can carry on.

Quarantine, like the health check's seclusion, must work at any hour with nobody typing the admin password, so it is a small table of its own (fw/seclude.py "isolated"). Letting a machine out,
teaching "this is normal for us", changing settings and swapping need the administrator.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import threading
import time

from . import baseline as B, catalog as K, intel as I, profile as P, rules as R
from .pstore import ProfileStore

GUARDS = {"boot_guard", "egress_guard", "script_guard", "ai_guard", "pattern_guard", "ransom_tripwire", "honeytokens", "persistence_watch", "lateral_brake"}
BEHAVIOURS = {"quarantine", "continuity_brake", "quiet_swap", "herd_immunity", "horizon_watch", "installer_aware"}
KV_CFG, KV_M, KV_FLAGS, KV_ISO, KV_INTEL, KV_CODES, KV_ALL, KV_KEY, KV_DENY = "smart:cfg", "smart:m:", "smart:flags", "smart:iso", "smart:intel", "smart:codes", "smart:all", "smart:abusekey", "smart:deny"
CODE_TTL = 24 * 3600
MAX_FLAGS = 120
MAX_REASONS = 8                        # how many reasons an alert shows; "this is normal for us" teaches exactly these
AUTO_CLOSED = "Nothing more was seen for six hours"
AGAIN_DAYS = 7                         # the very same alert within this many days of closing by itself comes back as that alert, and then stays until it has been looked at
CLEAR_AFTER = 6 * 3600
REPORT_EVERY = 15                      # seconds: the least gap between two reports from one machine
BOOT_WINDOW = 600
FLOW_EVERY, INTEL_EVERY = 30, 300
SWAP_AGAIN = 24 * 3600                 # an automatic Quiet Swap of one machine at most this often
DENY_DAYS = 7                          # how long an address found on a quarantined machine stays on the shared watch list
HERD_RULES = {"never-net", "shell-net", "bad-port"}        # the signs whose address is worth looking for on the other machines
HERD_MAX = 8                           # ...at most this many addresses from one quarantine
HERD_KEEP = 6 * 3600                   # "this machine has also talked to that address" counts for this long
SENSOR_KEEP = 3600                     # what a watcher's report found counts for this long after the report (a machine that was switched off is not judged for ever on its last report)
FREEZE_RULES = {"decoy", "ransom-ext", "ransom-prelude"}   # ransomware at work: the network is not enough, the machine is frozen too
POL_KEEP = 3600                        # a finding of the behaviour engine counts together with other signs for this long
FLOW_FORGET = 900                      # a connection that is gone is forgotten after this long
FLEET_EVERY, FLUSH_EVERY = 900, 300
NAME_KEEP = 3 * 86400                  # which name goes with which address: believed for three days
NAME_OK_KEEP = 7 * 86400               # the server's own look-up of a name vouches for the neighbourhood it led to for this long
NAME_AGAIN, NAME_AGAIN_BAD = 6 * 3600, 3600      # a name is looked up again this often (one that led nowhere: sooner)
NAME_WAIT = 2.0                        # seconds a report waits for the look-ups of names it is the first to mention
LOOKUPS_PER_REPORT = 40
NAMES_MAX = 8000
SILENT_AFTER = 1200                    # a watcher that says nothing for this long, on a machine that is running and using the network, is a sign of its own
FW_RETRY = 30                          # seconds between two tries to have the firewall apply a quarantine it has not applied
VID_RE = re.compile(r"^[0-9a-f]{10}\Z")
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


FLAG_SHAPE = (("name", ""), ("at", 0.0), ("updated", 0.0), ("closed", 0.0), ("why_closed", ""), ("isolated", False), ("ack", 0.0), ("state", "suspicious"), ("score", 0.0), ("reasons", []), ("recommended", []),
              ("sigs", []), ("teach", []), ("rules", []), ("swap", {}), ("herd", {}), ("test", False), ("why", ""))


class SmartError(ValueError):
    def __init__(self, msg, status=400):
        super().__init__(msg)
        self.status = status


def sha(x: str) -> str:
    return hashlib.sha256(x.encode()).hexdigest()


# ---- the decision -------------------------------------------------------------------------------------------------------------------------------------------
# The behaviour engine can say several things about one and the same movement of data (a lot was gathered, a lot was sent to a new place, in that order...). They are one kind of sign, not three.
DATA_SIGNS = {"pol:new-place", "pol:slow-leak", "pol:spread", "pol:surge", "pol:collection", "pol:chain", "pol:more-than-needed", "pol:out-of-place", "pol:new-contact", "pol:request-burst", "pol:new-program",
              "pol:steady-stream", "pol:dns-volume"}
HERD_SIGNS = {"herd-hit", "herd-ip"}          # "an address found on a quarantined machine", seen by the watcher and by the firewall: one match, one kind


def kind_of(rule: str) -> str:
    return "data" if rule in DATA_SIGNS else "herd" if rule in HERD_SIGNS else rule


def _total(pts: list[int]) -> int:
    return 0 if not pts else min(100, round(pts[0] + 0.5 * sum(pts[1:3]) + 0.25 * sum(pts[3:6])))


def assess(findings: list[dict], sens: str, quarantine_on=True, learning=False, calm=False, heightened=False, held=()) -> dict:
    """findings -> {score, state, isolate, why}.

    What cuts a machine off by itself:
      * a strong sign whose own points reach the line. Small oddities beside it add nothing: they never push a sign over a line it did not reach;
      * a strong sign under the line together with another real sign (25 points or more) of a different kind, when the two together reach the line;
      * without any strong sign: two real signs of different kinds that together are ten points over the line (Strict: one sign that reaches the line);
      * a sign only an attack makes (fatal): always, whatever else is true;
      * a program talking to a criminal control server (urgent): also during the learning time and a maintenance window.
    One weak sign never is enough, and ten of the same weak sign are still one weak sign. The learning time and an installer or maintenance window only ever lower the response.
    held: signs this machine already showed during its learning time, during a maintenance window, or was let back out with. They keep the alert serious but never cut the machine off by
    themselves: only what is new does."""
    S = K.SENSITIVITY.get(sens) or K.SENSITIVITY[K.DEFAULT_SENSITIVITY]
    iso_at, warn_at = S["isolate_at"] - (10 if heightened else 0), S["warn_at"] - (5 if heightened else 0)
    best: dict[str, int] = {}
    for f in findings:
        k = kind_of(f["rule"])
        best[k] = max(best.get(k, 0), f["points"])
    score = _total(sorted(best.values(), reverse=True))
    real = sorted((p for p in best.values() if p >= 25), reverse=True)
    weight = _total(real)
    fatal = any(f["fatal"] for f in findings)
    strong = max((f["points"] for f in findings if f["strong"]), default=0)
    if strong >= iso_at:
        serious = True
    elif strong:
        serious = len(real) >= 2 and weight >= iso_at
    elif S["need_corroboration"]:
        serious = len(real) >= 2 and weight >= iso_at + 10
    else:
        serious = weight >= iso_at
    new = [f for f in findings if f["sig"] not in held] if held else findings
    urgent = any(f.get("urgent") and f["points"] >= iso_at for f in new)
    if fatal:
        isolate, why = True, "a sign that only comes with an attack"
    elif urgent:
        isolate, why = True, "a program on it is talking to a criminal control server"
    elif learning:
        isolate, why = False, "still learning this machine's normal habits"
    elif calm:
        isolate, why = False, "an installer or maintenance window is on"
    elif serious and len(new) != len(findings):
        isolate = assess(new, sens, True, False, False, heightened)["isolate"]
        why = "serious and corroborated" if isolate else "this machine already did this before: it waits for your decision"
    else:
        isolate, why = serious, ("serious and corroborated" if serious else "")
    isolate = bool(isolate and quarantine_on)
    state = "critical" if (isolate or (fatal and not quarantine_on) or serious) else "suspicious" if score >= warn_at else "watch" if findings else "ok"
    return {"score": score, "state": state, "isolate": isolate, "why": why, "fatal": fatal, "urgent": urgent}


def _dns(name: str):
    """The server's own look-up of a name: its addresses, [] when there is no such name, None when the look-up itself did not work."""
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)})
    except socket.gaierror as e:
        return [] if e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)) else None
    except (OSError, UnicodeError):
        return None


def plan_from(iso, machines=None, alive=None) -> dict:
    """The quarantine list as the firewall needs it. iso: what is kept under smart:iso (read tolerantly: a damaged entry is skipped, never an error, because every firewall change passes
    through here). machines: the firewall's own list, so a machine that was moved is cut off at the address it has now. alive: the ids of the machines that still exist (a deleted machine's
    address must not stay cut off for whoever gets it next)."""
    by = {m.get("vid"): m for m in (machines or []) if isinstance(m, dict)}
    ips, macs, taps = set(), set(), set()
    for x in iso if isinstance(iso, list) else []:
        if not isinstance(x, dict) or not isinstance(x.get("vid"), str):
            continue
        if alive is not None and x["vid"] not in alive:
            continue
        cur = by.get(x["vid"]) or {}
        ip, mac = cur.get("ip") or x.get("ip"), str(cur.get("mac") or x.get("mac") or "").lower()
        if ip:
            ips.add(str(ip))
        if mac:
            macs.add(mac)
        if VID_RE.match(x["vid"]):
            taps.add("vt" + x["vid"])                           # the machine's own network port: whatever address it gives itself, nothing passes
    return {"isolated": sorted(ips), "isolated_macs": sorted(macs), "isolated_taps": sorted(taps)}


def trim(f: dict) -> dict:
    return {k: f[k] for k in ("rule", "guard", "level", "points", "strong", "fatal", "urgent", "text", "fix", "tech", "evidence", "sig", "place", "amt", "app", "dst", "quiet") if k in f}


class Smart:
    def __init__(self, core, now=time.time, get=None, demo=None, resolve=None):
        self.c, self.now = core, now
        self.mu = threading.RLock()
        self.hist: dict[str, dict] = {}                      # per machine: beacon history of Internet connections (memory only)
        self.f_flow: dict[str, list] = {}                    # per machine: what the firewall's view found at the last look
        self.last_flow = self.last_intel = 0.0
        self.jobs: dict[str, dict] = {}                      # swaps in progress (by alert): only these are really running
        self.hits: dict[str, float] = {}
        cfg = getattr(core, "cfg", None)
        self.demo = bool(demo if demo is not None else (getattr(cfg, "staging", False) or os.environ.get("VMOS_SMART_DEMO")))
        self._intel_busy = False
        self._tick_err = self._flow_err = self._m_err = 0.0
        try:
            self.intel = I.Intel(self._intel_load, self._intel_save, get or (lambda url, **kw: self._demo_get(url) if self.demo else I.http_get(url, **kw)), now, key=lambda: self._kv(KV_KEY, ""))
        except Exception:  # noqa: BLE001 (what was kept of the published lists cannot be read: start with none, they are fetched again)
            self.intel = I.Intel(lambda: None, self._intel_save, get or (lambda url, **kw: self._demo_get(url) if self.demo else I.http_get(url, **kw)), now, key=lambda: self._kv(KV_KEY, ""))
        # ---- the behaviour engine (profile.py): the amounts are counted here, at the firewall; the watcher only says which program owns which connection
        self.ft: dict[str, dict] = {}                        # per machine: its connections as the firewall last saw them, and what each has moved since it was last counted
        self.primed = False                                  # the first look after starting only takes stock: what a connection moved before is not this five minutes' news
        self.ipof: dict[str, str] = {}                       # per machine: the address its connections were last counted under (a new machine, or a new address, takes stock first)
        self.pol: dict[str, dict] = {}                       # per machine: the engine's findings that are still fresh {sig: [finding, until]}
        self.fleet: dict = {"m": {}, "a": {}}                # what is usual across the business
        self.acct = None                                     # is the server counting bytes (None: not known yet)
        self.table = None                                    # can the firewall's connection table be read (None: no live firewall here)
        self.last_window = self.last_fleet = self.last_flush = 0.0
        self._acct_asked = False
        self.started = now()
        self.up: dict[str, float] = {}                       # per machine: since when it has been running (as far as this run of Yado One has seen)
        self.enforced = None                                 # did the firewall apply the quarantine list (None: nothing to apply yet, or no live firewall)
        self.enforce_error = ""
        self._fw_retry = 0.0
        self._dirty = False                                  # something small changed that is worth writing down at the next flush
        self._swaps_checked = False
        # ---- names: what a watcher says an address is called is only believed when the server's own look-up of that name leads to the same neighbourhood
        self.resolve = resolve if resolve is not None else (None if (self.demo or not getattr(cfg, "vuln_auto", True)) else _dns)
        self.trust_names = self.demo                         # (the example data of the preview: nothing to look up)
        self._dns_slots = threading.BoundedSemaphore(8)      # at most this many of the server's own name look-ups at a time
        self._pending: set = set()                           # names being looked up right now
        self.names_ok = None                                 # do the server's own look-ups work (None: none tried yet)
        key = folder = None
        if not self.demo:
            try:
                key, folder = core.vault.subkey("smart:profiles"), core.cfg.vault_dir / "smartsec"
            except Exception:  # noqa: BLE001 (no vault here: the pictures are kept in memory)
                key = folder = None
        self.ps = ProfileStore(folder, key)
        self._plan_seen = json.dumps(self.firewall_plan(), sort_keys=True)

    # ---- keeping things ---------------------------------------------------------------------------------------------------------------------------------
    @property
    def ix(self):
        return self.c.index

    def _kv(self, k, default=None):
        return self.ix.kv_get(k, default)

    def _j(self, k, default):
        try:
            v = json.loads(self._kv(k, "") or "null")
            return default if v is None else v
        except (ValueError, TypeError):
            return default

    def _put(self, k, v):
        self.ix.kv_set(k, json.dumps(v, separators=(",", ":")))

    def _all(self) -> list:
        """The signs taught as normal for every machine."""
        v = self._j(KV_ALL, [])
        return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []

    def _codes(self) -> dict:
        """The one-time codes that are still good."""
        d = self._j(KV_CODES, {})
        return {k: v for k, v in d.items() if isinstance(v, dict) and isinstance(v.get("vid"), str) and isinstance(v.get("exp"), (int, float)) and v["exp"] > self.now()} if isinstance(d, dict) else {}

    def _intel_load(self):
        return self._j(KV_INTEL, None)

    def _intel_save(self, st):
        self._put(KV_INTEL, st)

    def _audit(self, event, **kw):
        if getattr(self.c, "audit", None):
            try:
                self.c.audit.log(event, **kw)
            except Exception:  # noqa: BLE001 (writing the log must never stop a verdict)
                pass

    def _limit(self, key, per=REPORT_EVERY) -> bool:
        t = self.now()
        if t - self.hits.get(key, 0) < per:
            return False
        self.hits[key] = t
        if len(self.hits) > 3000:
            self.hits = {k: v for k, v in self.hits.items() if t - v < 600}
        return True

    # ---- settings ----------------------------------------------------------------------------------------------------------------------------------------------
    def cfg(self) -> dict:
        d = self._j(KV_CFG, {})
        feats = {f["id"]: f["default"] for f in K.FEATURES}
        for k, v in (d.get("features") or {}).items():
            if k in feats:
                feats[k] = v
        return {"features": feats, "sensitivity": d.get("sensitivity") if d.get("sensitivity") in K.SENSITIVITY else K.DEFAULT_SENSITIVITY, "learn_hours": int(d["learn_hours"]) if isinstance(d.get("learn_hours"), int) and not isinstance(d.get("learn_hours"), bool) else 48,
                "maintenance_until": float(d.get("maintenance_until") or 0), "notify_email": str(d.get("notify_email") or ""), "notify_suspicious": bool(d.get("notify_suspicious")),
                "user_email_domain": str(d.get("user_email_domain") or ""), "ai_ok": [str(x).lower() for x in (d.get("ai_ok") or [])][:40], "exclude": list(d.get("exclude") or [])[:200]}

    def enabled(self, cfg=None) -> set:
        f = (cfg or self.cfg())["features"]
        return {g for g in GUARDS if f.get(g)}

    def set_cfg(self, admin_pw, ch: dict) -> dict:
        cur = self.cfg()
        d = {"features": dict(cur["features"]), **{k: cur[k] for k in ("sensitivity", "learn_hours", "maintenance_until", "notify_email", "notify_suspicious", "user_email_domain", "ai_ok", "exclude")}}
        known = {f["id"]: f for f in K.FEATURES}
        for k, v in (ch.get("features") or {}).items():
            f = known.get(k)
            if not f:
                raise SmartError("That guard does not exist.")
            if f.get("choices"):
                if v not in f["choices"]:
                    raise SmartError(f"{f['name']} is one of: {', '.join(f['choices'])}.")
            elif not isinstance(v, bool):
                raise SmartError("A guard is on or off.")
            d["features"][k] = v
        if "sensitivity" in ch:
            if ch["sensitivity"] not in K.SENSITIVITY:
                raise SmartError("Sensitivity is relaxed, balanced or strict.")
            d["sensitivity"] = ch["sensitivity"]
        if "learn_hours" in ch:
            if isinstance(ch["learn_hours"], bool) or not isinstance(ch["learn_hours"], int) or not 0 <= ch["learn_hours"] <= 336:
                raise SmartError("The learning time is 0 to 336 hours.")
            d["learn_hours"] = ch["learn_hours"]
        if "maintenance_hours" in ch:
            h = ch["maintenance_hours"]
            if isinstance(h, bool) or not isinstance(h, (int, float)) or not 0 <= h <= 72:
                raise SmartError("A maintenance window is 0 to 72 hours.")
            d["maintenance_until"] = self.now() + h * 3600 if h else 0
        for k, n in (("notify_email", 120), ("user_email_domain", 80)):
            if k in ch:
                v = str(ch[k] or "").strip()
                if v and (len(v) > n or not re.fullmatch(r"[A-Za-z0-9._%+@-]+", v) or (k == "notify_email" and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", v))):
                    raise SmartError("That is not a valid e-mail address." if k == "notify_email" else "That is not a valid domain name.")
                d[k] = v
        if "notify_suspicious" in ch:
            d["notify_suspicious"] = bool(ch["notify_suspicious"])
        if "ai_ok" in ch:
            d["ai_ok"] = [x.strip().lower() for x in ch["ai_ok"] if re.fullmatch(r"[A-Za-z0-9._ -]{1,60}", str(x).strip())][:40]
        if "exclude" in ch:
            ids = {v["id"] for v in self.ix.vms()}
            d["exclude"] = [x for x in ch["exclude"] if x in ids][:200]
        self.c.admin(admin_pw, "smart.settings")
        self._put(KV_CFG, d)
        self.ix.save()
        self._audit("smart.settings", changed=sorted(ch))
        return self.cfg()

    def exempt(self, vid: str, on: bool = True) -> None:
        """Leave a machine out of SmartSecurity, or put it back. Used by the Outside-In Pen Test job to exempt the Kali machine
        it uses: a pen-test machine's whole purpose is to behave like an attacker (scanning, probing), so watching it would keep
        cutting it off. No password of its own -- the caller is the pen-test job's Set up, which the administrator authenticates;
        the change is audited either way."""
        with self.mu:
            cur = self.cfg()
            ex = [x for x in cur.get("exclude", []) if x != vid]
            if on and vid:
                ex.append(vid)
            if ex == cur.get("exclude", []):
                return
            d = {"features": dict(cur["features"]), **{k: cur[k] for k in ("sensitivity", "learn_hours", "maintenance_until", "notify_email", "notify_suspicious", "user_email_domain", "ai_ok")}, "exclude": ex[:200]}
            self._put(KV_CFG, d)
            self.ix.save()
        self._audit("smart.exempt", vm=vid, on=bool(on))

    def set_key(self, admin_pw, key: str):
        key = (key or "").strip()
        if key and not re.fullmatch(r"[A-Za-z0-9._-]{8,80}", key):
            raise SmartError("That does not look like an abuse.ch key.")
        self.c.admin(admin_pw, "smart.key")
        self.ix.kv_set(KV_KEY, key)
        self.ix.save()
        return {"ok": True, "set": bool(key)}

    # ---- machines ------------------------------------------------------------------------------------------------------------------------------------------------
    def _watched(self) -> list[dict]:
        """The ordinary machines SmartSecurity watches, with their network address."""
        ex = set(self.cfg()["exclude"])
        by = {}
        fw = getattr(self.c, "fw", None)
        if fw:
            try:
                by = {m["vid"]: m for m in fw.machines(None, heal=False, tidy=False)}      # (only reading: tidying the firewall's own records is the firewall's business, under its own lock)
            except Exception:  # noqa: BLE001
                by = {}
        out = []
        for v in self.ix.vms():
            if self.ix.kv_get(f"tplcopy:{v['id']}") is not None or v["id"] in ex:
                continue
            m = by.get(v["id"], {})
            if m.get("fixed"):
                continue
            out.append({"vid": v["id"], "name": v["name"], "ip": m.get("ip", ""), "mac": m.get("mac", ""), "zone": m.get("zone", ""), "owner": m.get("owner", "")})
        return out

    def _m(self, vid: str) -> dict:
        """What is kept about one machine, always in today's shape (a record from an older version, or a damaged one, is filled in rather than trusted)."""
        d = self._j(KV_M + vid, None)
        new = not isinstance(d, dict)
        t = self.now()
        if new:
            d = {}
        for k, v in (("status", "ok"), ("score", 0), ("sensor", {}), ("f_sensor", []), ("f_herd", []), ("recent_ips", []), ("flag", "")):
            if not isinstance(d.get(k), type(v)) or isinstance(d.get(k), bool):
                d[k] = v
        if isinstance(d.get("first"), bool) or not isinstance(d.get("first"), (int, float)):
            d["first"] = t
        d["base"] = B.norm(d.get("base"), d["first"])
        if new:
            self._put(KV_M + vid, d)                              # kept from the first time it is seen: its learning time starts now, once, not afresh at every look
        return d

    def _save_m(self, vid: str, m: dict):
        self._put(KV_M + vid, m)

    # ---- the sensor's door --------------------------------------------------------------------------------------------------------------------------------------
    def new_code(self, admin_pw, vid: str, url: str) -> dict:
        w = next((x for x in self._watched() if x["vid"] == vid), None)
        if not w or not w["ip"]:
            raise SmartError("That machine is not one SmartSecurity can reach yet. Start it once, then try again.")
        self.c.admin(admin_pw, "smart.sensor", vm=vid)
        codes = self._codes()
        code = "-".join("".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(4))
        codes[sha(code)] = {"vid": vid, "exp": self.now() + CODE_TTL}
        self._put(KV_CODES, codes)
        self.ix.save()
        return {"code": code, "expires": self.now() + CODE_TTL, "machine": w["name"], "url": url}

    def code_info(self, code: str, ip: str) -> dict:
        c = self._codes().get(sha((code or "").strip().upper()))
        if not c:
            raise SmartError("That code is not valid, was already used, or has expired. Ask the administrator for a new one.", 403)
        return c

    def _issue_key(self, vid: str, os_name: str = "") -> tuple[dict, bool]:
        """Give the machine a fresh watcher key and say whether this is its first enrolment. Shared by code enrolment and
        automatic (address-matched) enrolment, so the two never drift apart in how they start a machine's learning time."""
        secret = secrets.token_urlsafe(32)
        with self.mu:
            m = self._m(vid)
            old = m["sensor"]
            first = not old.get("key") and not old.get("n") and not m["base"].get("seeded")
            m["sensor"] = {"key": sha(secret), "at": self.now(), "last": 0, "os": (str(os_name)[:40] or str(old.get("os") or "")), "n": 0 if first else int(old.get("n") or 0),
                           "boot": old.get("boot", 0), "again": 0 if first else int(old.get("again") or 0) + 1}
            if first:
                B.restart(m["base"], self.now())              # what the watcher sees is new to Yado One: this machine's learning time starts now. Only the first time: a watcher installed
            self._save_m(vid, m)                              # again (perhaps because something removed it) learns nothing afresh, and what it finds then is not "what was always there"
            self.ix.save()
        return {"id": vid, "secret": secret, "interval": 300}, first

    def agent_enrol(self, code: str, ip: str) -> dict:
        if not self._limit(f"enrol:{ip}", 5):
            raise SmartError("Too many tries. Wait a moment.", 429)
        c = self.code_info(code, ip)
        w = next((x for x in self._watched() if x["vid"] == c["vid"]), None)
        if not w or w["ip"] != ip:
            raise SmartError("This code is for a different machine.", 403)
        payload, first = self._issue_key(c["vid"])
        with self.mu:
            codes = self._codes()
            codes.pop(sha(code.strip().upper()), None)
            self._put(KV_CODES, codes)
            self.ix.save()
        self._audit("smart.sensor.enrolled", vm=c["vid"], again=not first)
        return payload

    def auto_enrol(self, ip: str, os_name: str = "") -> dict:
        """Enrol with no one-time code, identifying the machine only by its own network address — so it can ever only be
        the machine that is actually calling, enrolling as itself. This is how a watcher baked into a template enrols as its
        new identity on first boot (a machine built from a template is a new, unique machine with its own id), and how a
        watcher re-finds itself after it was moved or its install was repaired. The web door reaches this only for a request
        that came straight to the server over the machine's own connection (visitor: direct); an address from the Internet or
        one passed on by another program never gets here, so it cannot be used to enrol as some other machine from outside.
        It only ever matches one of this server's OWN machines (the ones it already watches and knows the address of)."""
        if not self._limit(f"autoenrol:{ip}", 5):
            raise SmartError("Too many tries. Wait a moment.", 429)
        matches = [x for x in self._watched() if x["ip"] and x["ip"] == ip]
        if len(matches) != 1:                                 # exactly one of this server's machines owns this address; never guess when none or (a stale record) several do
            raise SmartError("This machine could not be matched to one of this server's own machines by its address. Ask the administrator for a one-time code.", 403)
        payload, first = self._issue_key(matches[0]["vid"], os_name)
        self._audit("smart.sensor.enrolled", vm=matches[0]["vid"], again=not first, auto=True)
        return payload

    def admit(self, token: str, ip: str) -> str:
        """Who is knocking: the machine's id, or SmartError. Asked before a report's body is even read (the web door reads nothing from somebody it does not know).
        Only looks the machine up, never makes a record: a made-up name must leave nothing behind."""
        vid, _, secret = (token or "").partition(".")
        m = self._j(KV_M + vid, None) if vid and len(vid) <= 64 else None
        key = m["sensor"].get("key") if isinstance(m, dict) and isinstance(m.get("sensor"), dict) else None
        if not isinstance(key, str) or not secrets.compare_digest(key, sha(secret)):
            raise SmartError("This machine is not recognised. Ask the administrator for a new one-time code.", 401)
        w = next((x for x in self._watched() if x["vid"] == vid), None)
        if not w or (w["ip"] and w["ip"] != ip):
            raise SmartError("This report did not come from the machine it names.", 403)         # a report is only believed from the machine's own address
        if not self._limit(f"rep:{vid}"):
            raise SmartError("Too soon after the last report. Keep it and send it with the next one.", 429)    # (not "ok": the watcher only forgets what it saw once a report was really taken)
        return vid

    def accept(self, vid: str, body) -> dict:
        self.ingest(vid, body)
        return {"ok": True, "interval": 120 if self.status_of(vid) in ("critical", "suspicious") else 300}

    def report(self, token: str, ip: str, body: dict) -> dict:
        return self.accept(self.admit(token, ip), body)

    def status_of(self, vid):
        return self._m(vid)["status"]

    # ---- deciding ----------------------------------------------------------------------------------------------------------------------------------------------------
    def _ioc(self, cfg=None) -> tuple[dict, dict, dict]:
        """(addresses on the live criminal lists, names on them, addresses found on a machine that was quarantined here)."""
        cfg = cfg or self.cfg()
        ips, doms = self.intel.iocs() if cfg["features"].get("horizon_watch") else ({}, {})
        herd = {}
        if cfg["features"].get("herd_immunity"):
            cut = self.now() - DENY_DAYS * 86400
            d = self._j(KV_DENY, {})
            herd = {ip: (str(v.get("why") or ""), str(v.get("vid") or "")) for ip, v in (d.items() if isinstance(d, dict) else []) if isinstance(v, dict) and isinstance(v.get("at"), (int, float)) and v["at"] >= cut}
        return ips, doms, herd

    def _never(self) -> set:
        """Addresses no list ever gets a machine flagged for: this server's own addresses on the zones and the name servers it asks. (A list that names one of them is wrong, or was tampered with.)"""
        out = set()
        fw = getattr(self.c, "fw", None)
        if fw:
            try:
                from ..fw import model as M
                pol = fw.policy()
                out |= {str(x) for x in pol.get("dns") or []} | {M.zone_gateway(z) for z in M.bridge_zones(pol)}
            except Exception:  # noqa: BLE001
                pass
        return out

    def calm(self, cfg=None) -> bool:
        cfg = cfg or self.cfg()
        if not cfg["features"].get("installer_aware"):
            return False
        v = getattr(self.c, "vuln", None)
        try:
            patching = bool(v and v.patching())
        except Exception:  # noqa: BLE001
            patching = False
        return patching or cfg["maintenance_until"] > self.now()

    def _ctx(self, vid: str, m: dict, cfg: dict, boot=False, iocs=None, never=None) -> dict:
        ips, doms, herd = iocs or self._ioc(cfg)
        on = self.enabled(cfg)
        herd = {ip: why for ip, (why, src) in herd.items() if src != vid}          # (the machine an address was found on is not warned about itself: its own alert says it)
        pm, fleet = self.ps.get(vid).get("m") or {}, P.fleet_places(self.fleet)

        def familiar(dst):                                                         # has this business dealt with that place for a long time (then a list naming it is more likely wrong)
            g = self._place(vid, dst)
            return g in fleet or P.is_known(pm, g, self.now())
        return {"features": on, "calm": self.calm(cfg), "boot": boot, "ioc_ips": ips, "ioc_domains": doms, "herd_ips": herd, "never_ips": self._never() if never is None else never, "familiar": familiar,
                "seen_dest": B.seen_dest(m["base"]), "known_persist": set(m["base"]["persist"]), "known_sigs": set(m["base"]["approved"]) | set(self._all()), "honey_on": "honeytokens" in on, "ai_ok": cfg["ai_ok"]}

    def _learn(self, vid: str, m: dict, fs: list[dict], learning: bool) -> tuple[list[dict], bool]:
        """The learning time (baseline.py): small oddities are counted, not shown, and every other sign seen is remembered. When it ends, what came back is this machine's normal.
        Returns (the findings to act on, whether what is remembered about the machine changed). What is remembered here decides later whether a machine is cut off, so a change that
        matters (a sign held, the learning time ended) is written to disk within seconds, not at the next big save."""
        b = m["base"]
        if learning:
            weak = [f for f in fs if B.is_weak(f)]
            held0, weak0 = len(b.get("held", [])), json.dumps(b.get("weak", {}), sort_keys=True)
            B.note_weak(b, weak)
            B.note_held(b, fs)
            if len(b.get("held", [])) != held0:
                self._dirty = "now"
            return [f for f in fs if not B.is_weak(f)], (len(b.get("held", [])), json.dumps(b.get("weak", {}), sort_keys=True)) != (held0, weak0)
        if b.get("graduated"):
            return fs, False
        n = B.graduate(b)
        self._dirty = "now"
        if n:
            self._audit("smart.learned", vm=vid, habits=n)
        known = set(b["approved"])
        return [f for f in fs if f["sig"] not in known or f["fatal"]], True

    def ingest(self, vid: str, raw) -> dict:
        cfg = self.cfg()
        rep = R.clean_report(raw)
        self._check_names(rep)                                    # (waits a moment for the server's own look-ups of names it has not seen before; no lock is held)
        now = self.now()
        with self.mu:
            m = self._m(vid)
            boot_age = now - rep["boot"] if rep["boot"] else None
            boot = boot_age is not None and 0 <= boot_age < BOOT_WINDOW
            if not m["base"].get("seeded"):
                B.seed(m["base"], rep)                            # the very first report: what starts by itself today is what this machine always had
                self._save_m(vid, m)
            ctx = self._ctx(vid, m, cfg, boot)
        ctx["flagged_conns"], ctx["flagged_persist"] = set(), set()
        fs = R.evaluate_report(rep, ctx)                          # the long part (every command line against every rule): done without the lock, so one heavy report holds nobody up
        with self.mu:
            m = self._m(vid)
            if rep["boot"] and abs(rep["boot"] - float(m["sensor"].get("boot") or 0)) > 120:      # a new start of the machine (the watcher works the time out afresh each run, a little differently)
                m["base"]["boots"] = m["base"].get("boots", 0) + 1
                m["sensor"]["boot"] = rep["boot"]
            seen = set(m.get("decoy_seen") or [])
            if seen and not rep["decoys"]:
                m["decoy_seen"] = []                              # the decoys are as they should be again: the tripwire is live
            elif seen:
                fs = [f for f in fs if not (f["rule"] in ("decoy", "decoy-gone") and f["sig"] in seen)]      # the administrator has already decided about exactly this; a different decoy, or this one changed again after being put back, still counts
            B.absorb(m["base"], rep, fs, ctx["flagged_conns"], ctx["flagged_persist"])
            self._names_in(vid, rep)
            pol = self._judge_apps(vid, m, rep, ctx) if "pattern_guard" in ctx["features"] else []
            if ctx["calm"]:
                for x in fs + pol:
                    if not x["fatal"]:
                        x["quiet"] = 1                            # seen while an installer or a maintenance window was on: it never cuts the machine off afterwards either
            fs, _ = self._learn(vid, m, fs + pol, B.learning(m["base"], now, cfg["learn_hours"]))
            mine = {x["sig"] for x in pol}
            self._pol_put(vid, [x for x in fs if x["sig"] in mine], now)       # the engine's findings stay fresh for an hour, so they count together with what comes next
            fs = [x for x in fs if x["sig"] not in mine]
            m["sensor"].update({"last": now, "os": rep["os"], "host": rep["host"], "n": int(m["sensor"].get("n") or 0) + 1, "version": rep["sensor"], "sampled": rep["sampled"], "unchecked": rep.get("unchecked", 0)})
            m["f_sensor"], m["f_sensor_at"] = [trim(x) for x in fs], now
            m["recent_ips"] = sorted({c["dst"] for c in rep["conns"] if R.is_public(c["dst"])})[:300]
            self._save_m(vid, m)
        return self._decide(vid)

    def flows(self) -> list[dict]:
        """Every connection in the kernel's connection table, as it was opened: who started it, and to where (fw/store.py parse_conntrack). Empty where the firewall is not live."""
        fw = getattr(self.c, "fw", None)
        if not fw or not getattr(fw, "live", False):
            return []
        self.table = bool(shutil.which("conntrack"))              # (shown on the page when the tool is missing: the firewall's view and the amounts need it)
        if not self.table:
            return []
        from ..fw.store import parse_conntrack
        return parse_conntrack(fw.run(["conntrack", "-L"], timeout=10).stdout)

    # ---- the behaviour engine: places, amounts, and which program ------------------------------------------------------------------------------------------------
    def _names(self, vid: str) -> dict:
        """Which name goes with which address, for ONE machine (what its own watcher said and the server confirmed). One machine's word is never used for another machine."""
        return self.ps.get(vid).setdefault("names", {})

    def _nv(self) -> dict:
        """What the server's own look-ups found: {name: {"n": {first two numbers of an address: when}, "t": when last asked}}."""
        return self.ps.get("_names").setdefault("chk", {})

    def _name_ok(self, ip: str, name: str) -> bool:
        if self.trust_names:
            return True
        t = ((self._nv().get(name) or {}).get("n") or {}).get(".".join(ip.split(".")[:2]))
        return bool(t and self.now() - t < NAME_OK_KEEP)

    def _looked_up(self, name: str, ips):
        """One of the server's own look-ups came back (from a look-up thread). ips: None when the look-up itself failed."""
        with self.mu:
            nv, t = self._nv(), self.now()
            e = nv.setdefault(name, {"n": {}, "t": 0})
            e["t"] = t
            if ips is None:
                self._dns_fail = getattr(self, "_dns_fail", 0) + 1
                if self._dns_fail >= 5:
                    self.names_ok = False
            else:
                self._dns_fail, self.names_ok = 0, True
                for ip in ips[:64]:
                    if R.is_public(ip) and ip.count(".") == 3:
                        e["n"][".".join(ip.split(".")[:2])] = t
            for k in [k for k, v in e["n"].items() if t - v > NAME_OK_KEEP]:
                del e["n"][k]
            if len(nv) > NAMES_MAX:
                for k in sorted(nv, key=lambda k: nv[k]["t"])[:len(nv) - NAMES_MAX + 500]:
                    del nv[k]
            self._pending.discard(name)
            self.ps.touch("_names")

    def _lookup(self, names: list[str]):
        """Ask the server's own name service about these names, and wait a moment for the answers (what is not back by then is not believed in this report; the next one finds it).
        Each look-up runs in a thread of its own that never holds up anything: not the report (which waits NAME_WAIT seconds at the most), and not Yado One stopping."""
        with self.mu:
            todo = [n for n in names if n not in self._pending][:max(0, 200 - len(self._pending))]
            self._pending |= set(todo)
        if not todo:
            return
        back = threading.Semaphore(0)

        def one(n):
            ips = None
            try:
                with self._dns_slots:
                    ips = self.resolve(n)
            except Exception:  # noqa: BLE001
                ips = None
            try:
                self._looked_up(n, ips)
            finally:
                back.release()
        for n in todo:
            threading.Thread(target=one, args=(n,), daemon=True, name="smart-names").start()
        end = time.monotonic() + NAME_WAIT
        for _ in todo:
            if not back.acquire(timeout=max(0.0, end - time.monotonic())):
                break

    def _check_names(self, rep: dict):
        """A watcher says which name goes with which address. It runs inside the machine, so a machine that has been taken over can say anything: that a thief's address is called
        Microsoft, for one. So a name only counts when the server's own look-up of that name leads to the same neighbourhood of addresses. What cannot be confirmed is kept as
        "claimed" (shown, never trusted), and the address is judged as an address."""
        pairs = {(c["dst"], c["host"]) for c in rep["conns"] if c["host"] and R.is_public(c["dst"])} | {(ip, n) for ip, n in rep["names"].items() if R.is_public(ip)}
        if pairs and self.resolve and not self.trust_names:
            t = self.now()
            with self.mu:
                nv = self._nv()
                want = [n for n in dict.fromkeys(n for _, n in sorted(pairs)) if t - (nv.get(n) or {}).get("t", 0) > (NAME_AGAIN if (nv.get(n) or {}).get("n") else NAME_AGAIN_BAD)][:LOOKUPS_PER_REPORT]
            if want:
                self._lookup(want)
        with self.mu:
            ok = {p for p in pairs if p[0].count(".") == 3 and self._name_ok(*p)}
        for c in rep["conns"]:
            if c["host"] and (c["dst"], c["host"]) not in ok:
                c["claimed"], c["host"] = c["host"], ""
        rep["names"] = {ip: n for ip, n in rep["names"].items() if (ip, n) in ok}
        rep["unchecked"] = len(pairs) - len(ok)

    def _names_in(self, vid: str, rep: dict):
        """The names of this report that were confirmed, kept for this machine (called with the lock held)."""
        t, nm = self.now(), self._names(vid)
        new = {c["dst"]: c["host"] for c in rep["conns"] if c.get("host") and R.is_public(c["dst"])}
        new.update(rep["names"])
        for ip, name in new.items():
            nm[ip] = [name[:120], t]
        if new:
            if len(nm) > 3000:
                for ip in sorted(nm, key=lambda k: nm[k][1])[:len(nm) - 2500]:
                    del nm[ip]
            self.ps.touch(vid)

    def _place(self, vid: str, dst: str) -> str:
        n = self._names(vid).get(dst)
        return P.group_of(dst, n[0] if n and self.now() - n[1] < NAME_KEEP else "")

    def _account(self, conns: list[dict], watched: dict, now: float):
        """The connection table into each machine's own table: what every connection has moved since the last look. wo/wi wait for the machine's five minutes to close, ro/ri for the
        watcher's next report (which says whose connection it was).
        A machine seen for the first time, or at a new address, only has stock taken: what its connections moved before is not this five minutes' news, and what is already open is marked
        "old" (it may be left over from whoever had the address before, so nothing is concluded from it)."""
        acct = None
        cur: dict[str, dict] = {}
        for c in conns:
            w = watched.get(c["src"])
            if not w:
                continue
            acct = bool(acct) or c.get("bytes_out") is not None
            e = cur.setdefault(w["vid"], {}).setdefault(f'{c["proto"]}|{c.get("sport", "")}|{c["dst"]}|{c.get("dport", "")}', [0, 0])
            e[0] += int(c.get("bytes_out") or 0)                  # (lines that cannot be told apart, such as two pings to one address, are one connection here: added up, then compared)
            e[1] += int(c.get("bytes_in") or 0)
        with self.mu:
            for ip, w in watched.items():
                vid = w["vid"]
                t = self.ft.setdefault(vid, {})
                stock = self.ipof.get(vid) != ip
                self.ipof[vid] = ip
                for key, (o, i) in cur.get(vid, {}).items():
                    e = t.get(key)
                    if e is None:
                        e = t[key] = {"o": o, "i": i, "t0": now, "t1": now, "wo": 0, "wi": 0, "ro": 0, "ri": 0, "new": 1}
                        if stock:
                            e["old"] = 1
                        do, di = (0, 0) if stock else (o, i)
                    else:
                        do, di = (o - e["o"] if o >= e["o"] else o), (i - e["i"] if i >= e["i"] else i)        # a counter that went down is a new connection on the same ports
                        e["o"], e["i"], e["t1"] = o, i, now
                    e["wo"] += do
                    e["wi"] += di
                    e["ro"] += do
                    e["ri"] += di
            for vid, t in self.ft.items():
                for k in [k for k, e in t.items() if now - e["t1"] > FLOW_FORGET]:
                    del t[k]
                if len(t) > 6000:                                 # only what was NOT in the table this time may go: a live connection that is dropped would come back as "new", with its whole life counted as this look's
                    for k in sorted((k for k, e in t.items() if e["t1"] < now), key=lambda k: t[k]["t1"])[:len(t) - 5000]:
                        del t[k]
            self.primed = True
            if acct is not None:
                self.acct = acct

    def _pol_put(self, vid: str, fs: list[dict], now: float):
        d = self.pol.setdefault(vid, {})
        for f in fs:
            d[f["sig"]] = [trim(f), now + POL_KEEP]
        for k in [k for k, v in d.items() if v[1] <= now]:
            del d[k]
        if len(d) > 40:
            for k in sorted(d, key=lambda k: d[k][0]["points"])[:len(d) - 40]:
                del d[k]

    def _pol_live(self, vid: str) -> list[dict]:
        now = self.now()
        fs = [v[0] for v in self.pol.get(vid, {}).values() if v[1] > now]
        rules = {f["rule"] for f in fs}
        if "pol:collection" in rules and rules & {"pol:new-place", "pol:slow-leak", "pol:spread"}:
            fs.append(trim(R.F("pol:chain", P.GUARD, 55, "First a lot of data was gathered from your own network, then a lot was sent out to a new place. In that order, it is what data theft looks like.",
                               ["Ask the person. Quarantine if nobody moved those files on purpose."], "T1020", evidence="gathered, then sent out", sig_parts=("machine", "chain"))))
        return fs

    def _machine_error(self, vid: str, e: Exception):
        """One machine's look went wrong: the others are looked at all the same, and it is written down (not at every look)."""
        if self.now() - self._m_err > 600:
            self._m_err = self.now()
            self._audit("smart.machine_error", vm=vid, error=f"{type(e).__name__}: {e}"[:200])

    def _close_windows(self, watched: dict, cfg: dict, now: float, span: float = P.WINDOW):
        """Every five minutes: each machine's traffic, place by place, against its own picture (the machine-level view: no watcher needed).
        span: how long it really was since the last time (a server that was busy elsewhere for an hour must not judge the hour as five minutes)."""
        by_vid = {w["vid"]: w for w in watched.values()}
        fleet = P.fleet_places(self.fleet)
        scale = min(1.0, P.WINDOW / max(span, 1.0)) if span > 1.5 * P.WINDOW else 1.0
        for vid in list(self.ft):
            if vid not in by_vid:
                continue
            try:
                self._close_one(vid, cfg, now, fleet, scale)
            except Exception as e:  # noqa: BLE001
                self._machine_error(vid, e)

    def _close_one(self, vid: str, cfg: dict, now: float, fleet, scale: float):
        with self.mu:
            t = self.ft.get(vid, {})
            win: dict[str, list] = {}
            dns_o = 0
            for key, e in t.items():
                if e["wo"] or e["wi"] or e.pop("new", 0):
                    part = key.split("|")
                    if part[3] == "53":
                        dns_o += int(e["wo"] * scale)             # name look-ups, to whatever server (the zone's own one too): counted for the day (profile.dns_volume)
                    w = win.setdefault(self._place(vid, part[2]), [0, 0, 0])
                    w[0] += int(e["wo"] * scale)
                    w[1] += int(e["wi"] * scale)
                    w[2] += 1
                    e["wo"] = e["wi"] = 0
            m = self._m(vid)
            if not m["sensor"].get("key"):
                for e in t.values():
                    e["ro"] = e["ri"] = 0                         # nobody will say whose connections these were
            st = self.ps.get(vid)
            if st.get("m") is None:
                st["m"] = P.new_profile(now)
                self.ps.touch(vid)
            known = set(m["base"]["approved"]) | set(self._all())
            fs = [f for f in P.judge(st["m"], win, now, "machine", fleet=fleet) if f["sig"] not in known] if self.acct else []
            day = st["m"].get("ld")
            P.learn(st["m"], win, now, "machine", flagged={f["place"] for f in fs})
            if dns_o and self.acct:
                d = P.dns_volume(st["m"], dns_o, now)
                if d and d["sig"] not in known:
                    fs.append(d)
            if win or st["m"].get("ld") != day:
                self.ps.touch(vid)                                # (only a picture that changed is written again)
            if self.calm(cfg):
                for f in fs:
                    f["quiet"] = 1
            fs, changed = self._learn(vid, m, fs, B.learning(m["base"], now, cfg["learn_hours"]))
            self._pol_put(vid, fs, now)
            if changed:
                self._save_m(vid, m)
        if fs:
            self._decide(vid)

    def _judge_apps(self, vid: str, m: dict, rep: dict, ctx: dict) -> list[dict]:
        """A report has come in: the bytes the firewall counted since the last one are given to the program that owned each connection, and each program is judged against its own picture.
        Called with the lock held. Returns the findings (not yet through the learning time; ingest() puts them through it and keeps them fresh for an hour)."""
        now = self.now()
        t = self.ft.get(vid, {})
        since = now - (m["sensor"].get("last") or 0)
        own: dict[tuple, dict | None] = {}
        for s in rep["socks"]:
            k = (s["proto"], s["lport"])
            own[k] = s if k not in own or (own[k] and own[k]["proc"] == s["proc"]) else None       # two programs on one port in one report: nobody's
        apps: dict[str, dict] = {}
        un_o = tot_o = 0
        for key, e in t.items():
            o, i = e["ro"], e["ri"]
            if not o and not i:
                continue
            e["ro"] = e["ri"] = 0
            proto, sport, dst, _ = key.split("|")
            if not R.is_public(dst):
                continue
            tot_o += o
            s = own.get((proto, int(sport) if sport.isdigit() else -1))
            if not s:
                un_o += o
                continue
            k, cls, genuine = P.app_key(s["proc"], s["path"], s["signed"])
            w = apps.setdefault(k, {"cls": cls, "genuine": genuine, "win": {}})["win"].setdefault(self._place(vid, dst), [0, 0, 0])
            w[0] += o
            w[1] += i
            w[2] += 1
        if not m["sensor"].get("n") or since > 1800 or not self.acct:
            return []                                               # the first report, or the first after a long silence: the bytes cover who knows how long, so they are not judged
        scale = min(1.0, P.WINDOW / max(since, 1.0))                # a report that covers more than five minutes is judged at its five-minute rate
        st = self.ps.get(vid)
        pics = st.setdefault("a", {})
        out = []
        for k, a in apps.items():
            win = {g: [int(v[0] * scale), int(v[1] * scale), v[2]] for g, v in a["win"].items()}
            p = pics.get(k)
            if p is None:
                if len(pics) >= P.MAX_APPS:
                    del pics[min(pics, key=lambda x: (pics[x]["ld"], pics[x]["w"]))]
                p = pics[k] = P.new_profile(now)
            fa = (self.fleet.get("a") or {}).get(k) or {}
            fs = [f for f in P.judge(p, win, now, "app", k, a["cls"], a["genuine"], fleet=P.fleet_places(self.fleet, k), fleet_app=fa.get("n", 0) >= 2, settled=P.mature(st.get("m") or {})) if f["sig"] not in ctx["known_sigs"]]
            P.learn(p, win, now, "app", a["cls"], flagged={f["place"] for f in fs})
            out += fs
        if rep["sampled"] >= 8 and un_o * scale >= max(50 * P.MB, 0.3 * tot_o * scale):
            out.append(R.F("pol:hidden-sender", P.GUARD, 30, f"This machine sent {P.fmt(un_o)} that no program on it owns up to (the watcher looked {rep['sampled']} times and saw no program holding those connections). "
                           "A hidden program sends like this; so do virtual machines and containers inside the machine.", ["Check for Hyper-V, WSL or Docker on it. If there is none, examine the machine."], "T1014", evidence=f"{P.fmt(un_o)} of {P.fmt(tot_o)}",
                           sig_parts=("machine", "hidden")))
        self.ps.touch(vid)
        return [f for f in out if f["sig"] not in ctx["known_sigs"]]

    def _silent(self, watched: dict, cfg: dict, now: float):
        """A watcher that stopped reporting while its machine is running and using the network. Counted from the later of its last report and the machine's start (a machine that was off
        overnight is not "silent"), and never learned, held or taught away: a watcher that stops is exactly what an attacker wants nobody to look at."""
        for w in watched.values():
            vid = w["vid"]
            try:
                since = self.up.get(vid)
                if since is None:
                    continue                                        # not running
                m = self._m(vid)
                last = float(m["sensor"].get("last") or 0)
                quiet = now - max(last, since, self.started)
                if not m["sensor"].get("key") or not last or quiet < SILENT_AFTER or self.is_quarantined(vid):
                    continue
                with self.mu:
                    if not any(now - e["t1"] < 120 for e in self.ft.get(vid, {}).values()):
                        continue
                    f = R.F("pol:watcher-silent", P.GUARD, 40, f"The watcher on this machine has said nothing for {int(quiet // 60)} minutes, although the machine is running and using the network. "
                            "Malware switches protection off first; the watcher may also simply have been removed.", ["Check that the watcher's scheduled task is still there. Install it again if it is not."], "T1562.001",
                            evidence=f"nothing for {int(quiet // 60)} min", sig_parts=("machine", "silent"))
                    self._pol_put(vid, [f], now)
                self._decide(vid)
            except Exception as e:  # noqa: BLE001
                self._machine_error(vid, e)

    def observe_flows(self):
        """The firewall's view: every machine's connections, with nothing installed in the machine."""
        cfg = self.cfg()
        on = self.enabled(cfg)
        now = self.now()
        watched = {w["ip"]: w for w in self._watched() if w["ip"]}
        for w in watched.values():                                  # since when each machine has been running (for "the watcher went silent")
            try:
                running = bool(self.c.is_running(w["vid"]))
            except Exception:  # noqa: BLE001
                running = False
            if running:
                self.up.setdefault(w["vid"], now)
            else:
                self.up.pop(w["vid"], None)
        conns = self.flows()
        self._account(conns, watched, now)                          # always: it also knows what was already open when a machine was first seen or let back out
        if "pattern_guard" in on and now - self.last_window >= P.WINDOW:
            span = now - self.last_window if self.last_window else P.WINDOW
            self.last_window = now
            self._close_windows(watched, cfg, now, span)
            self._silent(watched, cfg, now)
        by: dict[str, list] = {}
        with self.mu:
            for c in conns:
                w = watched.get(c["src"])
                if not w:
                    continue
                e = self.ft.get(w["vid"], {}).get(f'{c["proto"]}|{c.get("sport", "")}|{c["dst"]}|{c.get("dport", "")}')
                if e is not None and e.get("old"):
                    continue                                        # open since before this machine was watched at this address, or since before it was let back out: nothing is concluded from it
                by.setdefault(c["src"], []).append({"dst": c["dst"], "dport": int(c["dport"]) if str(c.get("dport") or "").isdigit() else 0, "sport": c.get("sport", ""), "proto": c["proto"]})
        iocs, never = self._ioc(cfg), self._never()
        for ip, w in watched.items():
            try:
                self._observe_one(w["vid"], ip, by.get(ip, []), cfg, iocs, never, now)
            except Exception as e:  # noqa: BLE001 (one machine's trouble never stops the look at the others)
                self._machine_error(w["vid"], e)

    def _observe_one(self, vid: str, ip: str, flows: list[dict], cfg: dict, iocs, never, now: float):
        with self.mu:
            m = self._m(vid)
            ctx = self._ctx(vid, m, cfg, iocs=iocs, never=never)
            fs = [f for f in R.flow_findings(ip, flows, self.hist.setdefault(vid, {}), ctx, now) if f["sig"] not in ctx["known_sigs"]]
            if ctx["calm"]:
                for f in fs:
                    f["quiet"] = 1
            fs, changed = self._learn(vid, m, fs, B.learning(m["base"], now, cfg["learn_hours"]))
            had = bool(self.f_flow.get(vid))
            self.f_flow[vid] = [trim(f) for f in fs]
            if changed:
                self._save_m(vid, m)
            status = m["status"]
        if fs or had or status != "ok":
            self._decide(vid)

    def _brake(self) -> str:
        """The Business Continuity Brake: why this machine is not cut off by itself right now ("" when the brake is not holding).
        It counts the machines that were cut off automatically and that nobody has decided about yet, however long ago: the brake does not let another one through because an hour passed.
        It lets go when a person lets machines back out (or teaches that what they did is normal)."""
        iso = self.iso()
        cut = [x for x in iso if x.get("flag") and not x.get("manual")]
        copies = {x["vid"] for x in iso if not x.get("flag") and not x.get("manual")}      # sealed evidence copies are not machines anybody works on
        n = len([w for w in self._watched() if w["vid"] not in copies])
        limit = max(2, -(-n // 4))                                  # a quarter of the machines, and never fewer than two
        return f"{len(cut)} machines are cut off and waiting for your decision, so this one waits for it too (Business Continuity Brake)" if len(cut) >= limit else ""

    def _decide(self, vid: str) -> dict:
        cfg = self.cfg()
        now = self.now()
        with self.mu:
            m = self._m(vid)
            known = set(m["base"]["approved"]) | set(self._all())
            sensor = m["f_sensor"] if now - float(m.get("f_sensor_at") or 0) < SENSOR_KEEP else []      # a machine is not judged for ever on its last report
            herd = m["f_herd"] if now - float(m.get("f_herd_at") or 0) < HERD_KEEP else []
            best = {}
            for f in list(sensor) + list(self.f_flow.get(vid, [])) + list(herd) + self._pol_live(vid):
                if not isinstance(f, dict) or (f.get("sig") in known and not f.get("fatal")):
                    continue
                if f["sig"] not in best or f["points"] > best[f["sig"]]["points"]:
                    best[f["sig"]] = f
            fs = sorted(best.values(), key=lambda f: -f["points"])
            learning = B.learning(m["base"], now, cfg["learn_hours"])
            held = set(m["base"].get("held", [])) | {f["sig"] for f in fs if f.get("quiet")}
            v = assess(fs, cfg["sensitivity"], bool(cfg["features"].get("quarantine")), learning, self.calm(cfg), self.intel.heightened()["on"] and bool(cfg["features"].get("horizon_watch")), held)
            if v["isolate"] and not v["fatal"] and cfg["features"].get("continuity_brake") and not self.is_quarantined(vid):
                hold = self._brake()                            # judgement calls never cut off a large part of the business; a sign only an attack makes is not held back
                if hold:
                    v = {**v, "isolate": False, "why": hold}
            m["status"], m["score"] = (v["state"] if v["state"] != "ok" or not m.get("flag") else m["status"]), v["score"]
            m["learning"] = learning
            flag, new = None, False
            if v["state"] in ("suspicious", "critical"):
                flag, new = self._flag(vid, m, fs, v)
            go = bool(flag and v["isolate"] and not flag.get("isolated"))
            if go:                                                # marked while the lock is held: a second look while the firewall is still at work must not do it all again
                self._upd_flag(flag["id"], isolated=True, isolated_at=now, state="critical")
            self._save_m(vid, m)
        if go:
            self.quarantine(vid, flag["id"])
        elif flag and new and v["state"] == "suspicious":
            self._notify(flag, "suspicious")
        return {"state": v["state"], "score": v["score"], "flag": flag["id"] if flag else ""}

    # ---- flags (what the pop-up and the page show) --------------------------------------------------------------------------------------------------------------------
    def flags(self) -> list[dict]:
        """The alerts, each in today's shape (an entry that is not an alert at all is left out, a missing part is filled in)."""
        v = self._j(KV_FLAGS, [])
        out = []
        for x in v if isinstance(v, list) else []:
            if not isinstance(x, dict) or not isinstance(x.get("id"), str) or not isinstance(x.get("vid"), str):
                continue
            for k, d in FLAG_SHAPE:
                ok = (isinstance(x.get(k), (int, float)) and not isinstance(x.get(k), bool)) if isinstance(d, float) else isinstance(x.get(k), type(d))
                if not ok:
                    x[k] = type(d)(d) if not isinstance(d, (list, dict)) else type(d)()
            if not x["name"]:
                x["name"] = x["vid"]
            out.append(x)
        return out

    def _put_flags(self, fl):
        """Kept: every alert that is still open, and the newest closed ones (an open alert never falls off the end of the list)."""
        if len(fl) > MAX_FLAGS:
            room = max(0, MAX_FLAGS - len([x for x in fl if not x.get("closed")]))
            keep = {id(x) for x in [x for x in fl if x.get("closed")][:room]}
            fl = [x for x in fl if not x.get("closed") or id(x) in keep]
        self._put(KV_FLAGS, fl)

    def _flag(self, vid: str, m: dict, fs: list[dict], v: dict) -> tuple[dict, bool]:
        """Makes or updates the machine's open alert. Returns (the alert, whether it is new). Called with the lock held."""
        fl = self.flags()
        name = next((w["name"] for w in self._watched() if w["vid"] == vid), vid)
        cur = next((x for x in fl if x["vid"] == vid and not x["closed"]), None)
        t = self.now()
        shown = fs[:MAX_REASONS]
        reasons = [{"text": x["text"], "level": x["level"], "guard": x["guard"], "evidence": x["evidence"], "tech": x["tech"], "rule": x["rule"], "sig": x["sig"], "fatal": bool(x["fatal"]),
                    **({"dst": x["dst"]} if x.get("dst") else {}), **({"amt": x["amt"], "app": x.get("app", ""), "place": x.get("place", "")} if x.get("amt") else {})} for x in shown]
        rec = []
        for x in shown:
            for y in x["fix"]:
                if y not in rec:
                    rec.append(y)
        rec += ["Change this person's passwords from a different, clean machine.", "Do not sign in to anything new from this machine.", "Keep the machine sealed until IT Security has looked at it."] if v["state"] == "critical" else \
               ["Ask the person what they were doing just before this.", "If it is something your business does, press “This is normal for us” and it will not be flagged again."]
        new = cur is None
        mark = [v["state"]] + sorted(x["sig"] for x in fs)
        if new:
            # The very same thing again, after its alert closed by itself unseen (a job that runs every night, say): not one more alert each time, but the same one back, and this time
            # it stays until somebody has looked at it. A one-off oddity goes away by itself; something that keeps happening waits for an answer.
            back = next((x for x in fl if x["vid"] == vid and x["closed"] and x.get("why_closed") == AUTO_CLOSED and t - x["closed"] < AGAIN_DAYS * 86400 and (x.get("mark") or [None])[1:] == mark[1:]), None)
            if back is not None:
                cur = back
                cur.update(closed=0, why_closed="", again=int(cur.get("again") or 1) + 1, sticky=True, ack=0, mark=None)
                fl.remove(cur)
            else:
                cur = {"id": secrets.token_hex(5), "vid": vid, "name": name, "at": t, "closed": 0, "why_closed": "", "isolated": False, "ack": 0, "mailed": False, "swap": {}, "test": False, "herd": {}}
            fl.insert(0, cur)
            m["flag"] = cur["id"]
        esc = cur.get("state") != v["state"] and v["state"] == "critical"
        changed = new or cur.get("mark") != mark                    # "updated" only moves when what is being said changes: an alert that only repeats itself grows old and closes
        # A day's total to many places has no place to its name: "this is normal for us" teaches the AMOUNT (the engine's allowance for a day, _teach_amounts), it does not switch the
        # check off for this machine for good, which approving its sign would.
        teachable = [x for x in shown if not x["fatal"] and x["rule"] not in B.TAMPER and not (x["rule"] in ("pol:spread", "pol:steady-stream") and not x.get("place"))]
        cur.update({"updated": t if changed else cur.get("updated", t), "mark": mark, "state": v["state"], "score": v["score"], "reasons": reasons, "recommended": rec[:8], "why": v["why"], "n": len(fs),
                    # teach: exactly what is shown and can be taught ("this is normal for us" never approves something the administrator was not shown, nor a sign only an attack makes)
                    "teach": [{"sig": x["sig"], "rule": x["rule"], "text": x["text"][:240]} for x in teachable],
                    # sigs: everything a machine let back out without teaching is not cut off for again (it still warns)
                    "sigs": [x["sig"] for x in fs if not x["fatal"] and x["rule"] not in B.TAMPER][:40],
                    "rules": sorted({x["rule"] for x in fs}), "since_clean": cur.get("since_clean", t)})
        if esc:
            cur["ack"] = 0                                          # the pop-up speaks again when it gets worse
        if any(x.get("amt") for x in fs):
            cur["sticky"] = True                                    # what the behaviour engine says about an amount it says once (at each level): such a question waits until somebody has seen it
        self._put_flags(fl)
        if new or esc:
            self._audit("smart.flag", vm=vid, state=v["state"], score=v["score"], rules=",".join(cur["rules"])[:200])
            self._save()
        return cur, new

    def _save(self):
        """Writes what SmartSecurity knows to disk now (the rare, important moments: a new alert, a quarantine, a release). Never stops a verdict."""
        try:
            self.ix.save()
        except Exception as e:  # noqa: BLE001
            self._audit("smart.save_failed", error=str(e)[:160])

    def _flag_by(self, fid: str) -> dict:
        f = next((x for x in self.flags() if x["id"] == fid), None)
        if not f:
            raise SmartError("That alert is gone. Open SmartSecurity again to see what is there now.", 404)
        return f

    def _upd_flag(self, fid: str, **kw):
        with self.mu:
            fl = self.flags()
            for f in fl:
                if f["id"] == fid:
                    f.update(kw)
            self._put_flags(fl)

    def ack(self, fid: str):
        self._upd_flag(fid, ack=self.now())
        self._dirty = self._dirty or True                         # written down with the next flush (an alert that was seen must not pop up again after a restart)
        return {"ok": True}

    def alert(self) -> dict:
        """What the pop-up shows: open alerts the administrator has not yet seen (critical first)."""
        self._demo_ready()
        op = [f for f in self.flags() if not f["closed"] and not f.get("ack") and not f.get("test")]
        op.sort(key=lambda f: (f["state"] != "critical", -f["updated"]))
        return {"flags": [{"id": f["id"], "vid": f["vid"], "name": f["name"], "state": f["state"], "isolated": f["isolated"], "at": f["at"], "updated": f["updated"], "reasons": f["reasons"][:3],
                           "recommended": f["recommended"][:4], "swap": (f.get("swap") or {}).get("state", "")} for f in op[:6]], "newest": max([f["updated"] for f in op], default=0), "total": len(op), "demo": self.demo}

    # ---- quarantine ---------------------------------------------------------------------------------------------------------------------------------------------------
    def iso(self) -> list[dict]:
        v = self._j(KV_ISO, [])
        return [x for x in v if isinstance(x, dict) and isinstance(x.get("vid"), str)] if isinstance(v, list) else []

    def firewall_plan(self, machines=None) -> dict:
        """Who is quarantined (given to the firewall with every plan, see fw/seclude.py). machines: the firewall's own list, when it is the one asking, so a machine that was moved
        to another network since is cut off at the address it has now. Takes no lock, and never raises: the firewall calls this while it builds every one of its plans."""
        ix = getattr(self.c, "index", None)
        if not ix:
            return plan_from([], machines)
        try:
            alive = {v["id"] for v in ix.vms()}
        except Exception:  # noqa: BLE001
            alive = None
        return plan_from(self._j(KV_ISO, []), machines, alive)

    def is_quarantined(self, vid: str) -> bool:
        return any(x["vid"] == vid for x in self.iso())

    def hidden(self) -> set:
        """Machines the person no longer sees because a clean one took their place."""
        return {x["vid"] for x in self.iso() if x.get("hidden")}

    def _republish(self):
        """Hand the firewall the quarantine list when it changed, and find out whether it was really applied. A quarantine the firewall did not apply is not in force: the page says so
        (overview "enforced"), it is written down, and it is tried again every FW_RETRY seconds until it is."""
        plan = json.dumps(self.firewall_plan(), sort_keys=True)
        if plan == self._plan_seen:
            return
        fw = getattr(self.c, "fw", None)
        if not fw:
            self._plan_seen = plan
            return
        self._fw_retry = self.now()
        try:
            r = fw.republish() or {}
        except Exception as e:  # noqa: BLE001
            r = {"ok": False, "error": str(e)}
        live = bool(getattr(fw, "live", False))
        if not live or ("secluded" in r and not r.get("secluded_error")):
            self._plan_seen = plan
            if live:
                if self.enforced is False:
                    self._audit("smart.firewall_ok")
                self.enforced, self.enforce_error = True, ""
            return
        err = str(r.get("secluded_error") or r.get("error") or "the firewall service did not answer")[:200]
        if self.enforced is not False or err != self.enforce_error:
            self._audit("smart.firewall_failed", error=err)
        self.enforced, self.enforce_error = False, err
        self._plan_seen = ""

    def quarantine(self, vid: str, fid: str = "", hidden=False, manual=False) -> dict:
        w = next((x for x in self._watched() if x["vid"] == vid), None)
        fw = getattr(self.c, "fw", None)
        ip, mac = (w or {}).get("ip", ""), (w or {}).get("mac", "")
        if (not ip or not mac) and fw:
            try:
                a = fw.ensure(vid)
                ip, mac = ip or a["ip"], mac or a["mac"]
            except Exception:  # noqa: BLE001
                pass
        with self.mu:
            had = next((x for x in self.iso() if x["vid"] == vid), None)
            again = bool(had and fid and had.get("flag") == fid)    # this alert has already cut this machine off: nothing is announced a second time
            iso = [x for x in self.iso() if x["vid"] != vid] + [{"vid": vid, "ip": ip, "mac": mac, "at": had["at"] if had and "at" in had else self.now(), "flag": fid or (had or {}).get("flag", ""),
                                                                "hidden": bool(hidden or (had or {}).get("hidden")), "manual": bool(manual)}]
            self._put(KV_ISO, iso)
            m = self._m(vid)
            m["status"] = "quarantined"
            self._save_m(vid, m)
            if fid:
                self._upd_flag(fid, isolated=True, isolated_at=self.now(), state="critical")
            self._save()
        self._republish()
        if fid and not again:
            f = self._flag_by(fid)
            self._audit("smart.quarantine", vm=vid, flag=fid, manual=bool(manual), in_force=self.enforced is not False)
            self._notify(f, "quarantined")
            if FREEZE_RULES & set(f.get("rules", [])):
                threading.Thread(target=self._freeze, args=(vid,), daemon=True, name="smart-freeze").start()
            cfg = self.cfg()
            if cfg["features"].get("herd_immunity"):
                try:
                    self._herd(fid)
                except Exception as e:  # noqa: BLE001 (looking at the other machines must never undo this quarantine)
                    self._audit("smart.herd_failed", error=str(e)[:160])
            if cfg["features"].get("quiet_swap") == "auto":
                self.swap(None, vid, fid, auto=True)
        return {"ok": True, "ip": ip, "in_force": self.enforced is not False}

    def _freeze(self, vid):
        """Encryption goes on inside the machine whatever the network does, so a machine showing ransomware signs is frozen (its screen and memory are kept for examination)."""
        try:
            self.c.suspend_active(vid)
            self._audit("smart.frozen", vm=vid)
        except Exception as e:  # noqa: BLE001
            self._audit("smart.freeze_failed", vm=vid, error=str(e)[:160])

    def release(self, admin_pw, vid: str, learn=False, scope="machine") -> dict:
        self.c.admin(admin_pw, "smart.release", vm=vid)
        if not self.is_quarantined(vid) and not any(w["vid"] == vid for w in self._watched()):
            raise SmartError("That machine is not watched.", 404)
        return self._release(vid, "Let out by the administrator", learn, scope)

    def _teach_amounts(self, vid: str, f: dict):
        """ "This is normal for us" on data going somewhere new teaches the engine too, not only the alert (profile.teach_amount): the place becomes one of the machine's own, and, for a
        lot sent at once, in pieces or in a day, that amount is no longer news. A place taught for the machine is taught for its programs too, and the other way round, so that the same
        question is not asked a second time from the other side."""
        st = self.ps.get(vid)
        for r in f.get("reasons", []):
            rule = r.get("rule") if isinstance(r, dict) else None
            if rule in ("pol:new-place", "pol:slow-leak", "pol:spread", "pol:steady-stream") and r.get("amt"):
                p = (st.get("a") or {}).get(r["app"]) if r.get("app") else st.get("m")
                if p:
                    young = rule == "pol:slow-leak" and "small pieces" in str(r.get("text"))      # (the other slow leak is about a place the picture started with: only that place is taught)
                    P.teach_amount(p, r["amt"], r.get("place", ""), "at-once" if rule == "pol:new-place" else "day" if not r.get("place") else "pieces" if young else "place")
                    if r.get("place"):
                        for q in [st.get("m")] + list((st.get("a") or {}).values()):
                            if q and q is not p:
                                P.teach_amount(q, 0, r["place"], "place")
                    self.ps.touch(vid)

    def _teach(self, m: dict, items: list, scope: str):
        """ "This is normal for us": exactly what the alert showed (never more, and never a sign only an attack makes: those are not on an alert's teach list), kept with its words so that
        it can be shown and taken back. Called with the lock held."""
        items = [i for i in items if isinstance(i, dict) and isinstance(i.get("sig"), str)]
        if not items:
            return
        if scope == "all":
            self._put(KV_ALL, sorted(set(self._all()) | {i["sig"] for i in items})[-600:])
            info = [x for x in self._j(KV_ALL + ":info", []) if isinstance(x, dict)]
            have = {x.get("sig") for x in info}
            info += [{"sig": i["sig"], "text": str(i.get("text") or "")[:240], "rule": str(i.get("rule") or "")[:40], "at": self.now()} for i in items if i["sig"] not in have]
            self._put(KV_ALL + ":info", info[-B.MAX_TAUGHT:])
        else:
            B.teach_by_hand(m["base"], items, self.now())

    def untaught(self, admin_pw, sig: str, vid: str = "") -> dict:
        """Take back one "this is normal for us" (for one machine, or the ones taught for all machines when vid is empty): it is flagged again the next time it is seen."""
        self.c.admin(admin_pw, "smart.untaught", vm=vid or "all")
        with self.mu:
            if vid:
                if not any(w["vid"] == vid for w in self._watched()):
                    raise SmartError("That machine is not watched.", 404)
                m = self._m(vid)
                was = B.unteach(m["base"], str(sig))
                self._save_m(vid, m)
            else:
                cur = self._all()
                was = sig in cur
                self._put(KV_ALL, [x for x in cur if x != sig])
                self._put(KV_ALL + ":info", [x for x in self._j(KV_ALL + ":info", []) if isinstance(x, dict) and x.get("sig") != sig])
            self._save()
        self._audit("smart.untaught", vm=vid or "all", was=bool(was))
        return {"ok": True, "was": bool(was)}

    def _release(self, vid, why, learn=False, scope="machine", held=True):
        with self.mu:
            fl = self.flags()
            now = self.now()
            sigs, teach, decoys = [], [], []
            for x in fl:
                if x["vid"] == vid and not x["closed"]:
                    sigs += x.get("sigs", [])
                    teach += x.get("teach", [])
                    decoys += [r["sig"] for r in x.get("reasons", []) if isinstance(r, dict) and r.get("rule") in ("decoy", "decoy-gone") and r.get("sig")]
                    if learn:
                        self._teach_amounts(vid, x)
                    x.update(closed=now, why_closed=why, isolated=False)
            self._put_flags(fl)
            m = self._m(vid)
            if learn:                                               # "this was fine": the addresses it was quarantined over come off the shared watch list too
                d = self._j(KV_DENY, {})
                self._put(KV_DENY, {ip: v for ip, v in (d.items() if isinstance(d, dict) else []) if not (isinstance(v, dict) and v.get("vid") == vid)})
                self._teach(m, teach, scope)
            elif sigs and held:                                 # let out without "this is normal": the same signs warn again, but they do not cut the machine off again by themselves
                h = m["base"].setdefault("held", [])
                h += [x for x in dict.fromkeys(sigs) if x not in h][:max(0, B.MAX_HELD - len(h))]
            if decoys:                                              # a decoy that was touched stays touched until the watcher puts it back: the administrator has now decided about it, so it
                m["decoy_seen"] = sorted(set(m.get("decoy_seen") or []) | set(decoys))[-40:]      # does not cut the machine off again at the very next report. A fresh change still does
            m.update(status="ok", score=0, f_sensor=[], f_herd=[], flag="", released=now)
            self.f_flow.pop(vid, None)
            self.hist.pop(vid, None)
            self.pol.pop(vid, None)
            for e in self.ft.get(vid, {}).values():
                e["old"] = 1                                        # what is in the connection table now was opened before it was cut off: nothing is concluded from it any more
            self._save_m(vid, m)
            self._put(KV_ISO, [x for x in self.iso() if x["vid"] != vid])
            self._save()
        self._republish()
        self._audit("smart.release", vm=vid, learn=bool(learn), scope=scope)
        return {"ok": True}

    def dismiss(self, admin_pw, fid: str, learn=False, scope="machine") -> dict:
        """A suspicious alert that is not a problem: close it, and (if asked) teach that it is normal."""
        f = self._flag_by(fid)
        self.c.admin(admin_pw, "smart.dismiss", vm=f["vid"])
        if f["isolated"]:
            return self._release(f["vid"], "Marked as normal by the administrator", learn, scope)
        with self.mu:
            m = self._m(f["vid"])
            if learn:
                self._teach_amounts(f["vid"], f)
                self._teach(m, f.get("teach", []), scope)
            m.update(status="ok", score=0, f_sensor=[], f_herd=[], flag="")
            self.f_flow.pop(f["vid"], None)
            self.pol.pop(f["vid"], None)
            self._save_m(f["vid"], m)
            self._upd_flag(fid, closed=self.now(), why_closed="Marked as normal by the administrator" if learn else "Closed by the administrator")
            self._save()
        return {"ok": True}

    def forget(self, vid: str):
        """A machine was deleted: it is no longer quarantined (its address must be free for whoever gets it next), its alerts close, and what was kept about it goes."""
        with self.mu:
            iso = self.iso()
            if any(x["vid"] == vid for x in iso):
                self._put(KV_ISO, [x for x in iso if x["vid"] != vid])
            fl, ch = self.flags(), False
            for x in fl:
                if x["vid"] == vid and not x["closed"]:
                    x.update(closed=self.now(), why_closed="The machine was deleted", isolated=False)
                    ch = True
            if ch:
                self._put_flags(fl)
            self.ix.kv_del(KV_M + vid)
            d = self._j(KV_DENY, {})
            if isinstance(d, dict) and any(isinstance(v, dict) and v.get("vid") == vid for v in d.values()):
                self._put(KV_DENY, {ip: v for ip, v in d.items() if not (isinstance(v, dict) and v.get("vid") == vid)})
            for box in (self.ft, self.pol, self.hist, self.f_flow, self.up, self.ipof):
                box.pop(vid, None)
            try:
                self.ps.drop(vid)
            except ValueError:
                pass
            self._save()
        self._republish()

    # ---- herd immunity ---------------------------------------------------------------------------------------------------------------------------------------------
    def _herd(self, fid: str):
        """The addresses a machine was quarantined over are looked for on every other machine at once, and kept on a shared watch list for a week. A match is a warning, and it counts together
        with that machine's own signs; it never cuts a machine off on its own, because one address is often shared by thousands of harmless sites.
        Which addresses: only the one each finding is about, as a field of its own (never read out of the words a report supplied, which a machine that was taken over can fill with any
        address it likes), never one of this server's own or a name server, and never one the healthy machines deal with as part of their normal work."""
        f = self._flag_by(fid)
        never = self._never() | R.NEVER_LIST
        cand = []
        for r in f["reasons"]:
            ip = r.get("dst") if isinstance(r, dict) else None
            if r.get("rule") in HERD_RULES and isinstance(ip, str) and R.is_public(ip) and ip not in never and ip not in cand:
                cand.append(ip)
        others = [w for w in self._watched() if w["vid"] != f["vid"] and not self.is_quarantined(w["vid"])]
        fleet, t, ips = P.fleet_places(self.fleet), self.now(), []
        with self.mu:
            for ip in cand:
                usual = False
                for w in others:
                    g = self._place(w["vid"], ip)
                    if g in fleet or P.is_known(self.ps.get(w["vid"]).get("m") or {}, g, t):
                        usual = True
                        break
                if not usual:
                    ips.append(ip)
            ips = ips[:HERD_MAX]
        hits = []
        if ips:
            with self.mu:
                d = self._j(KV_DENY, {})
                deny = {ip: v for ip, v in (d.items() if isinstance(d, dict) else []) if isinstance(v, dict) and isinstance(v.get("at"), (int, float)) and v["at"] >= t - DENY_DAYS * 86400}
                for ip in ips:
                    deny[ip] = {"why": f"found on {f['name']} when it was quarantined", "at": t, "vid": f["vid"]}
                self._put(KV_DENY, dict(list(deny.items())[-2000:]))
            for w in others:
                with self.mu:
                    m = self._m(w["vid"])
                    got = sorted(set(ips) & (set(m["recent_ips"]) | {k.rpartition(":")[0] for k in self.hist.get(w["vid"], {})}))
                    if not got:
                        continue
                    fnd = trim(R.F("herd-hit", "egress_guard", 38, f"This machine has also talked to {', '.join(got[:3])}, an address found on {f['name']} when it was quarantined.", ["Look at this machine together with that one."], "T1071",
                                   evidence=f"{w['name']} -> {got[0]}", sig_parts=("herd", got[0]), dst=got[0]))
                    if fnd["sig"] in set(m["base"]["approved"]) | set(self._all()):
                        continue                                    # taught as normal: it does not come back through another machine's quarantine
                    m["f_herd"], m["f_herd_at"] = [fnd], t
                    self._save_m(w["vid"], m)
                hits.append({"vid": w["vid"], "name": w["name"]})
                self._decide(w["vid"])
        self._upd_flag(fid, herd={"ips": ips, "hits": hits, "at": self.now()})
        self._save()

    # ---- Quiet Swap -------------------------------------------------------------------------------------------------------------------------------------------------------
    def swap_plan(self, vid: str, since: float = 0) -> dict:
        """What a Quiet Swap would do for this machine, or why it cannot."""
        acc = self.c.accounts
        try:
            private = bool(acc.keyed(vid))
        except Exception:  # noqa: BLE001
            private = False
        if not private:
            pts = []
            try:
                pts = [s for s in self.c._store(vid).snaps if not s.get("damaged")]
            except Exception:  # noqa: BLE001
                pass
            cut = (since or self.now()) - 900
            last = (self._m(vid).get("swaps") or [{}])[-1]
            if last.get("point_created") and self.now() - last.get("at", 0) < 14 * 86400:
                cut = min(cut, last["point_created"] - 1)          # the restore point used last time did not cure it: this time an older one
            ok = [s for s in pts if s["created"] < cut]
            if not ok:
                return {"possible": False, "strategy": "restore", "why": "There is no healthy restore point from before the first sign was seen" + (" that is older than the one already tried" if last.get("point_created") else "") + ", so there is nothing clean to go back to."}
            s = max(ok, key=lambda s: s["created"])
            return {"possible": True, "strategy": "restore", "point": {"id": s["id"], "created": s["created"], "kind": s["kind"]},
                    "text": "The machine is put back to its last restore point from before the first sign was seen. A sealed copy of the infected disk is kept for IT Security. Work saved after that restore point is not in the clean one. "
                            "If the trouble is older than that restore point it will be flagged again, and the next swap goes back further."}
        holders = acc.holders(vid)
        if not holders:
            return {"possible": False, "strategy": "template", "why": "This machine belongs to nobody Yado One can build a new one for."}
        try:
            u = acc.get(holders[0])
            role = acc.role(u["role"])
        except Exception:  # noqa: BLE001
            return {"possible": False, "strategy": "template", "why": "The person's role is missing."}
        if role.get("machine") != "kiosk" and not role.get("template"):
            return {"possible": False, "strategy": "template", "why": "The person's role has no template to build a clean machine from."}
        return {"possible": True, "strategy": "template", "person": u["name"], "uid": holders[0], "text": "This machine is private to its owner, so Yado One cannot read inside it. A fresh machine is built for them from their role's template (a clean install with the business software). The infected one is kept sealed. Files stored only on the old machine are not in the new one."}

    def swap(self, admin_pw, vid: str, fid: str, auto=False) -> dict:
        if not auto:
            self.c.admin(admin_pw, "smart.swap", vm=vid)
        f = self._flag_by(fid)
        cur = f.get("swap") or {}
        if cur.get("state") == "done" or (cur.get("state") == "running" and fid in self.jobs):
            return cur
        last = (self._m(vid).get("swaps") or [{}])[-1]
        if auto and self.now() - last.get("at", 0) < SWAP_AGAIN:     # a swap that did not cure it must not repeat by itself: a person decides
            why = "A clean machine was already put in its place within the last day and the trouble came back, so this one waits for you."
            self._upd_flag(fid, swap={"state": "impossible", "why": why, "strategy": "", "steps": []})
            return {"state": "impossible", "why": why}
        plan = self.swap_plan(vid, f.get("since_clean") or f["at"])
        if not plan["possible"]:
            self._upd_flag(fid, swap={"state": "impossible", "why": plan["why"], "strategy": plan["strategy"], "steps": [], **({"evidence": cur["evidence"]} if cur.get("evidence") else {})})
            return {"state": "impossible", "why": plan["why"]}
        job = {"state": "running", "strategy": plan["strategy"], "steps": [], "started": self.now(), "auto": auto, **({"evidence": cur["evidence"]} if cur.get("evidence") else {})}
        self.jobs[fid] = job
        self._upd_flag(fid, swap=dict(job))
        threading.Thread(target=self._swap_run, args=(vid, fid, plan, job), daemon=True, name="smart-swap").start()
        return job

    def _step(self, fid, job, text, ok=True):
        job["steps"].append({"t": self.now(), "text": text, "ok": ok})
        self._upd_flag(fid, swap=dict(job))

    def _swap_run(self, vid, fid, plan, job):
        c = self.c
        try:
            if plan["strategy"] == "restore":
                if c.is_running(vid):
                    c.stop_active(vid)
                    self._step(fid, job, "The infected machine was switched off.")
                # first make sure the roll-back can start at all: the sealed copy is only made for a swap that is really going to happen
                if any(j.get("status") == "running" for j in (getattr(c, "_rolling", None) or {}).values()):
                    raise RuntimeError("another machine is being rolled back right now. Start the swap again when that has finished")
                if hasattr(c, "_can_restore"):
                    c._can_restore(vid)
                ev = job.get("evidence")
                if ev and not any(v["id"] == ev for v in self.ix.vms()):
                    ev = None
                if ev:
                    self._step(fid, job, "The sealed copy of the infected disk made earlier is kept for IT Security.")
                else:
                    name = next((w["name"] for w in self._watched() if w["vid"] == vid), vid)
                    ev = c._copy_machine(vid, f"{name} (quarantined evidence)", owner=None, what="machine")["id"]
                    job["evidence"] = ev
                    self._step(fid, job, "A sealed copy of the infected disk was kept for IT Security.")
                    self.quarantine(ev, "", hidden=False)
                c.restore_start(vid, plan["point"]["id"])
                self._step(fid, job, "Putting the machine back to its last clean restore point…")
                end = self.now() + 6 * 3600
                while True:
                    s = c.roll_status(vid)
                    if s and s.get("status") != "running":
                        if s.get("status") == "error":
                            raise RuntimeError(s.get("error") or "the roll-back failed")
                        break
                    if self.now() >= end:
                        raise RuntimeError("the roll-back did not finish in six hours. The machine stays quarantined")       # (never reported as done, never let back out, unless it really finished)
                    time.sleep(3)
                self._step(fid, job, "The machine is back to a clean state and is on the network again.")
                with self.mu:
                    m = self._m(vid)
                    m["swaps"] = (m.get("swaps") or [])[-9:] + [{"at": self.now(), "point": plan["point"]["id"], "point_created": plan["point"]["created"]}]
                    self._save_m(vid, m)
                self._release(vid, "Replaced by a clean machine (Quiet Swap)", held=False)
            else:
                job_p = c.provision(plan["uid"])
                self._step(fid, job, "A fresh machine is being built from the role's template…")
                end = self.now() + 3 * 3600
                while self.now() < end and job_p["status"] in ("queued", "copying"):
                    time.sleep(3)
                if job_p["status"] != "done":
                    raise RuntimeError(job_p.get("error") or "the new machine could not be built")
                job["new_vm"] = job_p["vm"]
                self._step(fid, job, "The person's clean machine is ready.")
                with self.mu:
                    self._put(KV_ISO, [dict(x, hidden=True) if x["vid"] == vid else x for x in self.iso()])
                    m = self._m(vid)
                    m["swaps"] = (m.get("swaps") or [])[-9:] + [{"at": self.now()}]
                    self._save_m(vid, m)
                self._upd_flag(fid, why_closed="Replaced by a clean machine (Quiet Swap)")
            job["state"] = "done"
            job["finished"] = self.now()
            self._upd_flag(fid, swap=dict(job))
            self._save()
            self._audit("smart.swap", vm=vid, strategy=plan["strategy"], auto=job.get("auto", False))
            self._notify(self._flag_by(fid), "swapped")
        except Exception as e:  # noqa: BLE001 (a swap that fails leaves the machine quarantined, which is safe)
            job["state"] = "failed"
            job["why"] = str(e)[:200]
            try:
                self._step(fid, job, f"The swap stopped: {str(e)[:160]}", ok=False)
            except Exception:  # noqa: BLE001
                pass
            self._audit("smart.swap_failed", vm=vid, error=str(e)[:160])
        finally:
            self.jobs.pop(fid, None)

    def _stale_swaps(self):
        """After a restart: a swap that was "running" when Yado One stopped is not running any more. It is marked as stopped, so the button works again (the machine is still quarantined)."""
        with self.mu:
            fl, ch = self.flags(), False
            for x in fl:
                sw = x.get("swap") or {}
                if sw.get("state") == "running" and x["id"] not in self.jobs:
                    sw.update(state="failed", why="Yado One was restarted while the swap was running. The machine is still quarantined: start the swap again.")
                    sw.setdefault("steps", []).append({"t": self.now(), "text": "The swap was interrupted by a restart.", "ok": False})
                    x["swap"], ch = sw, True
            if ch:
                self._put_flags(fl)

    # ---- telling people ----------------------------------------------------------------------------------------------------------------------------------------------
    def _person_mail(self, vid) -> str:
        try:
            for uid in self.c.accounts.holders(vid):
                n = self.c.accounts.get(uid)["name"]
                if "@" in n:
                    return n
                d = self.cfg()["user_email_domain"]
                if d:
                    return f"{n}@{d}"
        except Exception:  # noqa: BLE001
            pass
        return ""

    def _notify(self, f: dict, kind: str):
        """Tell people by e-mail. Never in the way of protection: sent from a thread of its own, because a mail server that does not answer takes its time."""
        if not getattr(self.c, "mail", None) or f.get("test"):
            return
        if getattr(self, "sync_mail", False):
            self._notify_now(f, kind)
        else:
            threading.Thread(target=self._notify_now, args=(dict(f), kind), daemon=True, name="smart-mail").start()

    def _notify_now(self, f: dict, kind: str):
        cfg = self.cfg()
        mail = self.c.mail
        try:
            if kind == "quarantined" and cfg["notify_email"]:
                why = "\n".join(f"  - {r['text']}" for r in f["reasons"][:5])
                rec = "\n".join(f"  - {x}" for x in f["recommended"][:6])
                done = ("it was cut off from the Internet and from every other machine. Its screen and disk are intact." if self.enforced is not False else
                        "Yado One has asked the firewall to cut it off, but the firewall has NOT confirmed this yet. Open SmartSecurity now: the top of the page says whether the quarantine is in force.")
                mail.send(cfg["notify_email"], f"Yado One SmartSecurity: {f['name']} was quarantined",
                          f"SmartSecurity quarantined the machine “{f['name']}”.\n\nWhy:\n{why}\n\nWhat was done: {done}\n\n"
                          f"What to do next:\n{rec}\n\nOpen SmartSecurity in Yado One to see the evidence, let the machine out if it was a false alarm, or give the person a clean machine.\n")
            elif kind == "swapped":
                if cfg["notify_email"]:
                    mail.send(cfg["notify_email"], f"Yado One SmartSecurity: {f['name']} was replaced by a clean machine",
                              f"The quarantined machine “{f['name']}” has been replaced with a clean one ({(f.get('swap') or {}).get('strategy')}). The infected machine is kept sealed for IT Security.\n")
                to = self._person_mail(f["vid"])
                if to:
                    mail.send(to, "Your computer has been replaced with a clean one",
                              "Hello,\n\nOur security system noticed something unusual on your computer and, to keep your work and the company safe, has given you a clean one. "
                              "You do not need to do anything: sign in as usual. If a file you were working on is missing, tell IT and they will help you get it back.\n\nThank you,\nIT\n")
            elif kind == "suspicious" and cfg["notify_email"] and cfg["notify_suspicious"]:
                mail.send(cfg["notify_email"], f"Yado One SmartSecurity: something unusual on {f['name']}", "\n".join(f"- {r['text']}" for r in f["reasons"][:5]) + "\n\nNothing was cut off. Open SmartSecurity to look.\n")
        except Exception as e:  # noqa: BLE001 (mail must never stop protection)
            self._audit("smart.mail_failed", error=str(e)[:160])

    # ---- the clock ----------------------------------------------------------------------------------------------------------------------------------------------------------
    def tick(self):
        try:
            self._tick()
        except Exception as e:  # noqa: BLE001 (the scheduler runs the other services after this one)
            if self.now() - self._tick_err > 600:
                self._tick_err = self.now()
                self._audit("smart.tick_error", error=f"{type(e).__name__}: {e}"[:200])

    def _tick(self):
        t = self.now()
        if not self._swaps_checked:
            self._swaps_checked = True
            self._stale_swaps()
        if self._plan_seen or t - self._fw_retry >= FW_RETRY:     # (a quarantine the firewall has not applied is tried again, but not at every tick)
            self._republish()
        if self._dirty == "now":
            self._dirty = False
            self._save()
        if t - self.last_flow >= FLOW_EVERY:
            self.last_flow = t
            for step in (lambda: self._close_stale(t), self.observe_flows):       # (closing first, so a flag nothing has spoken of for six hours is not kept alive by its own old findings)
                try:
                    step()
                except Exception as e:  # noqa: BLE001
                    if t - self._flow_err > 600:
                        self._flow_err = t
                        self._audit("smart.flow_error", error=f"{type(e).__name__}: {e}"[:160])
        if t - self.last_fleet >= FLEET_EVERY:
            self.last_fleet = t
            ids = {w["vid"] for w in self._watched()}
            alive = {v["id"] for v in self.ix.vms()}
            with self.mu:                                         # (the pictures are only ever changed under this lock)
                self.fleet = P.fleet_of({v: self.ps.get(v) for v in ids})
                for v in self.ps.known():                         # a machine that is gone: its picture goes too (one that is only left out of SmartSecurity for now keeps it)
                    if v not in alive and not v.startswith("_"):
                        self.ps.drop(v)
                        for box in (self.ft, self.pol, self.hist, self.f_flow, self.up, self.ipof):
                            box.pop(v, None)
        if t - self.last_flush >= FLUSH_EVERY:
            self.last_flush = t
            with self.mu:
                self.ps.flush()
            if self._dirty:
                self._dirty = False
                self._save()
            fw = getattr(self.c, "fw", None)
            if self.acct is False and not self._acct_asked and fw and getattr(fw, "live", False):
                self._acct_asked = True                           # the firewall's helper switches byte counting on each time it applies: ask it once
                self._plan_seen = ""
        auto = getattr(getattr(self.c, "cfg", None), "vuln_auto", True) or self.demo      # the same switch as the daily vulnerability check: off in tests, so nothing reaches for the Internet by itself
        if auto and t - self.last_intel >= INTEL_EVERY and not self._intel_busy and self.cfg()["features"].get("horizon_watch"):
            self.last_intel = t
            self.refresh_intel()

    def close(self):
        """Yado One is being locked: write the pictures down."""
        try:
            with self.mu:
                self.ps.flush()
        except Exception:  # noqa: BLE001
            pass

    def refresh_intel(self, force=False, wait=False):
        def run():
            try:
                self.intel.refresh(force)
            finally:
                self._intel_busy = False
        if self._intel_busy:
            return {"busy": True}
        self._intel_busy = True
        if wait:
            run()
        else:
            threading.Thread(target=run, daemon=True, name="smart-intel").start()
        return {"started": True}

    def _close_stale(self, t):
        """An alert nothing has spoken of for six hours closes by itself; a serious one, and one that has come back after closing by itself, only once the administrator has seen it."""
        with self.mu:
            fl = self.flags()
            ch = False
            for f in fl:
                if not f["closed"] and not f["isolated"] and t - f["updated"] > CLEAR_AFTER and (f.get("ack") or (f["state"] != "critical" and not f.get("sticky"))):
                    f.update(closed=t, why_closed=AUTO_CLOSED)
                    m = self._m(f["vid"])
                    m.update(status="ok", score=0, flag="", f_sensor=[], f_herd=[])
                    self.pol.pop(f["vid"], None)
                    self._save_m(f["vid"], m)
                    ch = True
            if ch:
                self._put_flags(fl)

    # ---- a safe drill ---------------------------------------------------------------------------------------------------------------------------------------------------
    def drill(self, admin_pw, vid: str) -> dict:
        """Shows exactly what an alert looks like, with a made-up report, without cutting anything off or sending anything."""
        self.c.admin(admin_pw, "smart.drill", vm=vid)
        w = next((x for x in self._watched() if x["vid"] == vid), None)
        if not w:
            raise SmartError("That machine is not watched.")
        rep = R.clean_report({"procs": [{"name": "explorer.exe", "path": "C:\\Windows\\explorer.exe", "parent": "userinit.exe", "signed": True},
                                        {"name": "powershell.exe", "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "parent": "WINWORD.EXE", "cmd": "powershell -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA", "signed": True}],
                              "conns": [{"proc": "explorer.exe", "dst": "203.0.113.50", "port": 443, "host": "files-sync-update.top"}]})
        fs = [trim(f) for f in R.evaluate_report(rep, {"features": GUARDS, "boot": False})]
        v = assess(fs, self.cfg()["sensitivity"], True)
        with self.mu:
            fl = self.flags()
            fid = secrets.token_hex(5)
            fl.insert(0, {"id": fid, "vid": vid, "name": w["name"], "at": self.now(), "updated": self.now(), "closed": self.now(), "why_closed": "Drill (nothing was cut off)", "isolated": False, "ack": self.now(), "state": v["state"], "score": v["score"],
                          "reasons": [{"text": f["text"], "level": f["level"], "guard": f["guard"], "evidence": f["evidence"], "tech": f["tech"], "rule": f["rule"]} for f in fs[:3]], "recommended": ["This was a drill. Nothing was cut off."],
                          "sigs": [], "rules": [f["rule"] for f in fs], "n": len(fs), "swap": {}, "test": True, "herd": {}, "why": v["why"]})
            self._put_flags(fl)
        return {"ok": True, "state": v["state"], "score": v["score"], "would_isolate": v["isolate"], "findings": fs}

    # ---- the page ------------------------------------------------------------------------------------------------------------------------------------------------------------------
    def machines(self) -> list[dict]:
        out = []
        iso = {x["vid"]: x for x in self.iso()}
        now, hours = self.now(), self.cfg()["learn_hours"]
        for w in self._watched():
            m = self._m(w["vid"])
            s = m["sensor"]
            last, since = float(s.get("last") or 0), self.up.get(w["vid"])
            out.append({"vid": w["vid"], "name": w["name"], "ip": w["ip"], "owner": w["owner"], "status": "quarantined" if w["vid"] in iso else m["status"], "score": m["score"], "sensor": bool(s.get("key")),
                        "last": last, "os": s.get("os", ""), "learning": B.learning(m["base"], now, hours), "flag": m.get("flag", ""),
                        "hidden": bool(iso.get(w["vid"], {}).get("hidden")), "running": bool(self.c.is_running(w["vid"])) if hasattr(self.c, "is_running") else False,
                        "learned": len(m["base"].get("dest", {})), "boots": m["base"].get("boots", 0), "noted": len(m["base"].get("weak", {})), "held": len(m["base"].get("held", [])),
                        "taught": len(m["base"].get("taught", [])), "unchecked": int(s.get("unchecked") or 0),
                        "silent": bool(s.get("key") and last and since is not None and now - max(last, since, self.started) > SILENT_AFTER), "programs": len(self.ps.get(w["vid"]).get("a") or {})})
        return out

    def picture(self, vid: str) -> dict:
        """What is normal for one machine, in words: its busiest programs, the places each deals with and the most each ever moved at a time. And what the administrator taught by hand
        ("this is normal for us"), for this machine and for all of them, so that it can be taken back."""
        w = next((x for x in self._watched() if x["vid"] == vid), None)
        if not w:
            raise SmartError("That machine is not watched.", 404)
        m = self._m(vid)
        return {"name": w["name"], "counting": self.acct, "table": self.table, "rows": [dict(r, most_out=P.fmt(r["most_out"]), most_in=P.fmt(r["most_in"])) for r in P.describe(self.ps.get(vid), 12)],
                "taught": [x for x in m["base"].get("taught", []) if isinstance(x, dict)][-50:], "taught_all": [x for x in self._j(KV_ALL + ":info", []) if isinstance(x, dict)][-50:],
                "held": len(m["base"].get("held", []))}

    def features(self) -> list[dict]:
        cfg = self.cfg()
        ms = self.machines()
        withs = len([m for m in ms if m["sensor"]])
        out = []
        for f in K.FEATURES:
            v = cfg["features"][f["id"]]
            out.append({**f, "value": v, "on": (v is True) or (f.get("choices") and v != "off"), "sensor_machines": withs if f["needs"] in ("sensor", "both") else None})
        return out

    def _demo_ready(self):
        if self.demo and not self._kv("smart:seeded"):
            self.ix.kv_set("smart:seeded", "1")
            if not self.iso() and not self.flags():       # (example data never replaces anything real)
                self.demo_seed()
        if self.demo and not self.intel.st.get("sources"):
            self.intel.refresh(True)                     # the sample feeds are local, so the brief is there at once

    def overview(self) -> dict:
        self._demo_ready()
        cfg = self.cfg()
        fl = self.flags()
        ms = self.machines()
        on = self.enabled()
        return {"features": self.features(), "sensitivity": cfg["sensitivity"], "levels": {k: {"label": v["label"], "text": v["text"]} for k, v in K.SENSITIVITY.items()}, "cfg": {k: cfg[k] for k in ("learn_hours", "maintenance_until", "notify_email", "notify_suspicious", "user_email_domain", "ai_ok", "exclude")},
                "machines": ms, "flags": [f for f in fl if not f["closed"]], "history": [f for f in fl if f["closed"]][:30], "heightened": self.intel.heightened(), "sources": self.intel.status(),
                "brief": self.intel.brief(on), "calm": self.calm(cfg), "demo": self.demo, "key_set": bool(self._kv(KV_KEY, "")), "counting": self.acct, "table": self.table,
                "enforced": self.enforced, "enforce_error": self.enforce_error, "names_ok": True if self.trust_names else (self.names_ok if self.resolve else False), "brake": self._brake() if cfg["features"].get("continuity_brake") else "",
                "counts": {"watched": len(ms), "sensors": len([m for m in ms if m["sensor"]]), "quarantined": len([m for m in ms if m["status"] == "quarantined"]), "suspicious": len([m for m in ms if m["status"] == "suspicious"]),
                           "ok": len([m for m in ms if m["status"] in ("ok", "watch")])}, "door": self.door()}

    def door(self) -> dict:
        """Whether the machines may reach Yado One to report (a firewall rule per zone, made on request)."""
        fw = getattr(self.c, "fw", None)
        if not fw:
            return {"ready": False, "zones": []}
        try:
            pol = fw.policy()
            zs = [z["id"] for z in pol["zones"] if z["kind"] == "bridge"]
            have = {r["src_zone"] for r in pol["rules"] if str(r["id"]).startswith("sys-smart-") and r["enabled"]}
            return {"ready": bool(zs) and all(z in have for z in zs), "zones": [{"id": z, "open": z in have} for z in zs]}
        except Exception:  # noqa: BLE001
            return {"ready": False, "zones": []}

    def open_door(self, admin_pw) -> dict:
        """Let machines reach this server's web address (and nothing else on it) so the sensor can report: one firewall rule per zone."""
        fw = self.c.fw
        pol = fw.policy()
        zs = [z["id"] for z in pol["zones"] if z["kind"] == "bridge"]
        port = self.c.cfg.port
        sid = "smart-report"
        rules = [{"id": f"sys-smart-{z}", "name": f"Machines in “{z}” may report to SmartSecurity", "enabled": True, "src_zone": z, "dst_zone": "host", "src": "any", "dst": "any", "service": sid, "action": "allow", "log": False,
                  "schedule": "", "comment": "Made by SmartSecurity so the sensor inside a machine can report to Yado One. Only the web port.", "origin": "system", "pin": False} for z in zs]

        def fn(p):
            p["services"] = [s for s in p["services"] if s["id"] != sid] + [{"id": sid, "name": "SmartSecurity report", "type": "single", "entries": [{"proto": "tcp", "ports": str(port)}], "members": [], "system": False,
                                                                           "note": "The Yado One web port, so the sensor inside a machine can report."}]
            p["rules"] = [r for r in p["rules"] if not str(r.get("id", "")).startswith("sys-smart-")] + [dict(r) for r in rules]
        fw.change(fn, admin_pw, "smart.door")
        return self.door()

    # ---- the preview ----------------------------------------------------------------------------------------------------------------------------------------------------------------
    def _demo_get(self, url, **kw):
        from . import demo
        return demo.get(url)

    def demo_seed(self):
        from . import demo
        demo.seed(self)
