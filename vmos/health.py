"""The health check for computers outside VMOS: enrolling them, what they report, who gets cut off, and getting them let back in.

A computer outside VMOS that signs in to the directory (or uses anything else in VMOS) runs a small check-in program (vmos/agent/). It is enrolled once with a one-time code. From then on it says,
every so often, what is installed, which security updates are waiting, and whether its antivirus and firewall are on. What it says goes through the same lists as the machines on the Security and
Vulnerabilities page (so "being used in attacks right now" means the same thing everywhere), and the rules in fw/posture.py turn it into a verdict:

  severe  -> cut off at once (the seclusion table in fw/seclude.py: no machine, no zone, no directory; only the VMOS web page stays open, so that it can report that it has been fixed)
  warning -> a few days to fix it (7 by default), then cut off
  fixed   -> let back in by itself, unless an administrator cut it off by hand

Begin Remediation does not send commands: it queues words from a short fixed list ("install-updates", "update-av", ...), and the program on the computer carries out its own routine for each.
Nothing here needs the administrator's password to CUT OFF a computer (that must happen at any hour); letting one back in before it is fixed, changing settings, enrolling and removing do.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import threading
import time

from .agent import URL_RE
from .fw import posture as PO, seclude as SC

KV = "oh:state"
KINDS = ("windows", "linux", "mac")
DIRECTIVES = ("enable-av", "update-av", "scan-av", "enable-fw", "install-updates", "restart")        # the only things the server can ask a computer to do, in the order they are done
DIRECTIVE_TEXT = {"enable-av": "Switch the antivirus on", "update-av": "Update the antivirus's virus list", "scan-av": "Scan for viruses and remove what is found", "enable-fw": "Switch the firewall on",
                  "install-updates": "Install the waiting security updates", "restart": "Restart the computer if the updates need it"}
MAX_COMPUTERS = 100
CODE_TTL = 24 * 3600
INTERVAL, FAST = 3600, 120                  # seconds between check-ins; and while something is waiting to be done or the computer is cut off
MAX_LOG = 30
ODD_EVERY = 3600                            # an odd address at check-in is written down (and logged) at most this often for one computer: whoever holds its key can send as many as they like
MAX_BODY = 4 << 20
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}\Z")
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"          # no 0/O, 1/I


class HealthError(ValueError):
    def __init__(self, msg, status=400):
        super().__init__(msg)
        self.status = status


def _sha(x: str) -> str:
    return hashlib.sha256(x.encode()).hexdigest()


def new_code() -> str:
    return "-".join("".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(4))


def clean_ip(ip: str) -> str:
    try:
        a = ipaddress.IPv4Address(str(ip).strip())
    except ValueError:
        raise HealthError("That is not an IPv4 address (like 192.168.1.50).") from None
    if not a.is_private or a.is_loopback or a.is_link_local or not SC.usable(a):
        raise HealthError("The address must be one on your own network (like 192.168.1.50 or 10.0.0.20).")
    return str(a)


def own_network(ip: str) -> bool:
    """Is this an address an administrator could have enrolled a computer at (clean_ip)."""
    try:
        clean_ip(ip)
    except HealthError:
        return False
    return True


def shown(ip) -> str:
    """An address as it may be written in a log: it can be anything at all when a forwarder passed it on."""
    try:
        return str(ipaddress.ip_address(str(ip).strip().split("%")[0]))
    except ValueError:
        return "an address that is not one"


class Health:
    def __init__(self, core, now=time.time):
        self.c, self.now = core, now
        self.mu = threading.RLock()
        self.hits: dict[str, tuple[float, list[float]]] = {}                 # the limiter: {what: (its window in seconds, when it was asked)}
        self._hits_mu, self._swept = threading.Lock(), 0.0
        try:
            st = json.loads(core.index.kv_get(KV) or "{}")
        except (ValueError, TypeError):
            st = {}
        self.st = {"policy": PO.clean_settings(st.get("policy")), "computers": st.get("computers") or {}, "codes": st.get("codes") or {}, "auto_fix": bool(st.get("auto_fix")), "domain": st.get("domain") or {}}
        self._plan_seen = json.dumps(self.firewall_plan(), sort_keys=True)

    # ---- keeping things ---------------------------------------------------------------------------------------------------------------
    def _save(self):
        self.c.index.kv_set(KV, json.dumps(self.st, separators=(",", ":")))

    def _audit(self, event, **kw):
        if self.c.audit:
            try:
                self.c.audit.log(event, **kw)
            except Exception:  # noqa: BLE001 (writing the log must never stop a check-in)
                pass

    def _note(self, c: dict, text: str):
        c["log"] = ([{"at": self.now(), "t": text[:200]}] + c.get("log", []))[:MAX_LOG]

    def _limit(self, key: str, n: int, per: float = 60.0):
        """At most n in `per` seconds for this key, or 429. Asked by the web server's own thread (enrolling, fetching the program) and by the threads that take check-ins, at the same time:
        hence a lock, of its own (nothing else is done while it is held). Old entries are swept out now and then, each by its own window, so that a crowd of addresses asking for the
        program does not make the hour's count of a computer's check-ins be forgotten."""
        with self._hits_mu:
            t = self.now()
            h = [x for x in self.hits.get(key, (per, []))[1] if t - x < per]
            if len(h) >= n:
                raise HealthError("Too many requests. Wait a minute and try again.", 429)
            h.append(t)
            self.hits[key] = (per, h)
            if len(self.hits) > 2000 and not 0 <= t - self._swept < 5:
                self._swept = t
                self.hits = {k: v for k, v in self.hits.items() if v[1] and t - v[1][-1] < v[0]}

    def _vuln(self):
        return getattr(self.c, "vuln", None)

    # ---- the firewall's part ---------------------------------------------------------------------------------------------------------------
    def firewall_plan(self) -> dict:
        """Who is cut off (the firewall adds who is waiting to enrol, because it knows the list of computers for the directory). Only addresses the firewall can use: its helper refuses a
        whole plan for one address it cannot, and then nothing in the plan is applied any more: no new cut-off, no letting back in, and no quarantine by SmartSecurity, which is sent with it."""
        with self.mu:
            cs = list(self.st["computers"].values())
            return {"secluded": sorted({a for a in (SC.usable(c.get("ip")) for c in cs if c.get("secluded")) if a}),
                    "enrolled": sorted({a for a in (SC.usable(c.get("ip")) for c in cs if c.get("key")) if a})}

    def _republish(self):
        """Tell the firewall if the list of cut-off computers changed. Called without holding the lock: the firewall may be busy and asks us for the plan."""
        plan = json.dumps(self.firewall_plan(), sort_keys=True)
        if plan == self._plan_seen:
            return
        self._plan_seen = plan
        fw = getattr(self.c, "fw", None)
        if fw:
            try:
                fw.republish()
            except Exception as e:  # noqa: BLE001 (the next tick tries again)
                self._plan_seen = ""
                self._audit("health.firewall_failed", error=str(e)[:200])

    # ---- enrolling ----------------------------------------------------------------------------------------------------------------------
    @staticmethod
    def _blank(cid: str, name: str, ip: str, kind: str, host: str = "") -> dict:
        return {"id": cid, "name": name, "ip": ip, "kind": kind, "host": host, "added": time.time(), "enrolled": 0, "key": "", "seen": 0, "agent": 0, "os": "", "level": "unknown",
                "found": [], "warn_since": {}, "due": 0, "exposure": {}, "secluded": None, "exempt_until": 0, "directives": [], "remediation": None, "log": []}

    # ---- domain (bulk) enrolment ------------------------------------------------------------------------------------------------------
    # A GPO that deploys the check-in program to many computers cannot carry a one-time code for each. Instead the administrator turns on
    # a single domain enrolment secret; a computer that reaches this server straight over its own connection (never through the public
    # address) and presents the secret is given a one-time code for itself, found or newly made by its address, which it then uses through
    # the ordinary enrolment door. The secret is distributed by the policy (it lives in SYSVOL, readable by domain computers), so it only
    # ever lets a computer enrol ITSELF for the health check (something it could report as anyway); it is revocable and only works on the
    # local network.
    def domain_info(self) -> dict:
        return {"set": bool((self.st.get("domain") or {}).get("hash"))}

    def domain_secret_new(self, admin_pw: str) -> dict:
        self.c.admin(admin_pw, "health.domain_secret")
        token = secrets.token_urlsafe(24)
        with self.mu:
            self.st["domain"] = {"hash": _sha(token), "at": self.now()}
            self._save()
        self._audit("health.domain_secret")
        return {"secret": token}

    def domain_secret_clear(self, admin_pw: str) -> dict:
        self.c.admin(admin_pw, "health.domain_secret_clear")
        with self.mu:
            self.st["domain"] = {}
            self._save()
        self._audit("health.domain_secret_clear")
        return {"ok": True}

    def _domain_name(self, base: str) -> str:
        base = re.sub(r"[^A-Za-z0-9 ._-]", "", str(base or "").strip())[:40].strip()
        if not NAME_RE.match(base or ""):
            base = "Computer"
        names = {x["name"].lower() for x in self.st["computers"].values()}
        if base.lower() not in names:
            return base
        for i in range(2, 1000):
            cand = f"{base} {i}"[:40]
            if cand.lower() not in names:
                return cand
        return base

    def domain_code(self, secret: str, ip: str, host: str, kind: str, url: str, how: str = "direct") -> dict:
        """A computer presents the domain secret and is handed a one-time code for itself (by its own address). Same answer whether the
        computer is new or already known; a new one is made, an existing one at this address (or host name) is reused, never duplicated."""
        self._limit(f"domain:{clean_ip(ip)}", 10)                   # raises 429 itself when over
        dom = self.st.get("domain") or {}
        if not dom.get("hash") or not secret or not hmac.compare_digest(dom["hash"], _sha(str(secret))):
            raise HealthError("Domain enrolment is not turned on, or that secret is not right.", 403)
        if how == "public":
            raise HealthError("A computer enrols from your own network, straight to this server, not through the server's public address.", 403)
        ip = clean_ip(ip)
        if kind not in KINDS:
            raise HealthError("Say whether it is a Windows, Linux or Mac computer.")
        if not URL_RE.match(url or ""):
            raise HealthError("Give the address the computer will use to reach this server, like https://192.168.1.10:8443.")
        host = str(host or "").strip()[:60]
        with self.mu:
            c = next((x for x in self.st["computers"].values() if x["ip"] == ip), None)
            if c is None and host:
                c = next((x for x in self.st["computers"].values() if (x.get("host") or "").lower() == host.lower()), None)
            if c is None:
                if len(self.st["computers"]) >= MAX_COMPUTERS:
                    raise HealthError(f"Yado One keeps up to {MAX_COMPUTERS} computers in the health check.")
                cid = secrets.token_hex(4)
                c = self.st["computers"][cid] = self._blank(cid, self._domain_name(host or ip), ip, kind, host)
            else:
                c.update(kind=kind, ip=ip, host=host or c.get("host", ""))
            self.st["codes"] = {h: v for h, v in self.st["codes"].items() if v["cid"] != c["id"] and v["exp"] > self.now()}
            code = new_code()
            self.st["codes"][_sha(code)] = {"cid": c["id"], "exp": self.now() + CODE_TTL, "url": url, "kind": kind}
            self._note(c, "A one-time code was made for it by domain enrolment.")
            self._save()
        self._audit("health.domain_code", computer=c["id"], ip=ip)
        return {"code": code, "expires": self.now() + CODE_TTL, "url": url, "kind": kind}

    def enrol(self, admin_pw: str, name: str, ip: str, kind: str, url: str = "") -> dict:
        """A one-time code for a computer: new, or one that is enrolled already and needs its program put on again. url is the VMOS server's address as the computer will reach it (https://192.168.1.10:8443).
        Returns {code, expires, computer, url}."""
        name = (name or "").strip()
        if not NAME_RE.match(name):
            raise HealthError("Give the computer a name of letters, numbers, spaces, dots or dashes (up to 40).")
        if kind not in KINDS:
            raise HealthError("Say whether it is a Windows, Linux or Mac computer.")
        ip = clean_ip(ip)
        if not URL_RE.match(url or ""):
            raise HealthError("Give the address the computer will use to reach this server, like https://192.168.1.10:8443.")
        self.c.admin(admin_pw, "health.enrol", name=name, ip=ip)
        with self.mu:
            c = next((x for x in self.st["computers"].values() if x["ip"] == ip), None)
            if c is None:
                if len(self.st["computers"]) >= MAX_COMPUTERS:
                    raise HealthError(f"Yado One keeps up to {MAX_COMPUTERS} computers in the health check.")
                if any(x["name"].lower() == name.lower() for x in self.st["computers"].values()):
                    raise HealthError("Another computer already has that name.")
                cid = secrets.token_hex(4)
                c = self.st["computers"][cid] = self._blank(cid, name, ip, kind)
            else:
                c.update(name=name, kind=kind)
            self.st["codes"] = {h: v for h, v in self.st["codes"].items() if v["cid"] != c["id"] and v["exp"] > self.now()}
            code = new_code()
            self.st["codes"][_sha(code)] = {"cid": c["id"], "exp": self.now() + CODE_TTL, "url": url, "kind": kind}
            self._note(c, "A one-time code was made for it.")
            self._save()
            view = self._view(c)
        self._audit("health.code", computer=c["id"], name=name)
        return {"code": code, "expires": self.now() + CODE_TTL, "computer": view, "url": url, "kind": kind}

    def code_info(self, code: str, kind: str, ip: str = "") -> dict:
        """What is needed to hand the program to a computer that has a valid, unused code: {url, kind}. The same answer for every kind of wrong code."""
        if ip:
            self._limit("script:" + ip, 20)
        with self.mu:
            rec = self.st["codes"].get(_sha(str(code or "").strip().upper()))
            if not rec or rec["exp"] < self.now() or rec.get("kind") != kind:
                raise HealthError("That code is not valid, was already used, or has expired. Ask the administrator for a new one.", 403)
            return {"url": rec["url"], "kind": rec["kind"]}

    def agent_enrol(self, code: str, ip: str, host: str, agent_v: int = 1, how: str = "direct") -> dict:
        """The computer presents its one-time code. Returns what it keeps: {id, secret, interval}. how: the way the request reached this server (visitor.arrival)."""
        self._limit("enrol:" + ip, 10)
        h = _sha(str(code or "").strip().upper())
        with self.mu:
            rec = self.st["codes"].get(h)
            if not rec or rec["exp"] < self.now():
                self._audit("health.enrol_refused", ip=ip)
                raise HealthError("That code is not valid, was already used, or has expired. Ask the administrator for a new one.", 403)
            c = self.st["computers"].get(rec["cid"])
            if not c:
                raise HealthError("That code is not valid, was already used, or has expired. Ask the administrator for a new one.", 403)
            if how == "public":                                 # (it could not get past the next line either, as long as the address it shows is its real one: this does not lean on that)
                raise HealthError("A computer is enrolled from your own network, straight to this server, not through the server's public address.", 403)
            if c["ip"] != ip:
                raise HealthError(f"This code was made for the computer at {c['ip']}, but this computer is at {ip}. Give it that address (or ask the administrator to make a code for this address).", 403)
            del self.st["codes"][h]
            secret = secrets.token_urlsafe(32)
            c.update(key=_sha(secret), enrolled=self.now(), host=str(host or "")[:60], agent=int(agent_v) if isinstance(agent_v, int) else 1)
            self._note(c, "Enrolled: the check-in program is installed.")
            self._save()
            out = {"id": c["id"], "secret": secret, "interval": INTERVAL, "name": c["name"]}
        self._audit("health.enrolled", computer=c["id"], name=c["name"], ip=ip)
        self._republish()
        return out

    def remove(self, admin_pw: str, cid: str):
        self.c.admin(admin_pw, "health.remove", computer=cid)
        with self.mu:
            c = self.st["computers"].pop(cid, None)
            if not c:
                raise KeyError(cid)
            self.st["codes"] = {h: v for h, v in self.st["codes"].items() if v["cid"] != cid}
            self._save()
        v = self._vuln()
        if v:
            v.outside_forget(cid)
        self._audit("health.removed", computer=cid, name=c["name"])
        self._republish()

    # ---- check-in --------------------------------------------------------------------------------------------------------------------------
    def _who(self, token: str) -> dict:
        cid, _, secret = str(token or "").partition(".")
        c = self.st["computers"].get(cid)
        if not c or not c.get("key") or not secret or not hmac.compare_digest(c["key"], _sha(secret)):
            raise HealthError("This computer is not recognised. Ask the administrator for a new one-time code.", 401)
        return c

    def known(self, token: str) -> str:
        """The id of the computer this key belongs to, or 401. For the door, which asks before it reads a single byte of what was sent."""
        with self.mu:
            return self._who(token)["id"]

    def _moved(self, c: dict, ip: str, how: str):
        """A check-in came from another address than the one on record. Called with the lock held. how: the way it reached this server (visitor.arrival).

        The record follows the computer (it was given another address by the network, say), because the address is what the firewall cuts off. But not anywhere:
          * only to an address the firewall can use. One it cannot (IPv6, this server's own) would make its helper refuse the whole cut-off list, for every computer;
          * never for a check-in that came in through the public address ("public"): that is from somewhere on the Internet, whatever address it shows;
          * and for one that some other program handed on ("passed": the address is what that program said) only to an address on a local network.
        A computer that an administrator cut off could otherwise let itself out with one check-in sent through the public address: its record would move to an address on the Internet, and
        its real one would leave the cut-off list. The check-in itself counts either way: what a computer reports is believed because of its key, never because of where it came from."""
        new = SC.usable(ip)
        if new and (how == "direct" or (how == "passed" and own_network(new))):
            self._note(c, f"Its address changed from {c['ip']} to {new}.")
            c["ip"] = new
            c.pop("odd", None)
            return
        seen, now, last = shown(ip), self.now(), c.get("odd_at")
        if c.get("odd") == seen or (isinstance(last, (int, float)) and 0 <= now - last < ODD_EVERY):
            return                                              # said once; not again at every check-in, and not a line for each of a thousand addresses
        c["odd"], c["odd_at"] = seen, now
        try:
            local = ipaddress.ip_address(seen).is_loopback
        except ValueError:
            local = False
        if how == "public":                                     # (said by what is known: the marks are on it. A computer on the network could have put them there itself)
            what = f"arrived marked as coming through the public address (Cloudflare), from {seen}"
        elif local:
            what = "came from this server itself"
        elif how == "passed":
            what = f"was handed on to this server by another program, from {seen}"
        else:
            what = f"came from {seen}, an address the firewall cannot use"
        self._note(c, f"A check-in with its key {what}. Its address here stays {c['ip']}.")
        self._audit("health.odd_address", computer=c["id"], name=c["name"], seen=seen, kept=c["ip"], how=how)

    def checkin(self, token: str, ip: str, body: dict, how: str = "direct") -> dict:
        """What the program on a computer says. Returns what it must show and do: {status, level, message, findings, directives, next_in}.
        ip is the address the check-in seems to come from; how is the way it reached this server (visitor.arrival), which says what that address is worth (see _moved). The door always
        says how; left out, it is taken for the connection's own address, which is right only for a caller that holds exactly that."""
        if not isinstance(body, dict):
            raise HealthError("That is not a check-in.")
        with self.mu:
            c = self._who(token)
        self._limit("in:" + c["id"], 200, 3600)
        report, hl = body.get("report"), body.get("health") if isinstance(body.get("health"), dict) else {}
        exposure = None
        if isinstance(report, dict):
            v = self._vuln()
            if v:
                try:
                    exposure = v.outside_ingest(c["id"], c["name"], report)
                except ValueError as e:
                    raise HealthError(f"The report was not understood: {e}") from None
        with self.mu:
            c = self._who(token)
            now, pol = self.now(), self.st["policy"]
            if ip and ip != c["ip"]:
                self._moved(c, ip, how if how in ("direct", "passed", "public") else "passed")
            elif c.get("odd"):
                del c["odd"]                                    # back at the address on record: a later odd one is said again
            c["seen"] = now
            a = body.get("agent") if isinstance(body.get("agent"), dict) else {}
            c["agent"] = a.get("v") if isinstance(a.get("v"), int) else c.get("agent", 1)
            c["host"] = str(a.get("host") or c.get("host") or "")[:60]
            if isinstance(report, dict) and isinstance(report.get("os"), dict):
                c["os"] = str(report["os"].get("name") or "")[:80]
            if exposure is not None:
                c["exposure"] = exposure
            self._results(c, body.get("results"))
            c["health"] = {"av": hl.get("av") if isinstance(hl.get("av"), dict) else {}, "fw": hl.get("fw") if isinstance(hl.get("fw"), dict) else {}}
            found = PO.findings(c["health"], c.get("exposure") or {}, pol, now)
            self._apply(c, PO.decide(found, c["warn_since"], pol, now), now)
            self._autofix(c)
            self._save()
            out = self._reply(c)
        self._republish()
        return out

    def _results(self, c: dict, results):
        """What the computer says it did with the things it was asked to do."""
        done = {}
        for r in (results or [])[:20]:
            if isinstance(r, dict) and r.get("id") in {d["id"] for d in c["directives"]}:
                done[r["id"]] = (bool(r.get("ok")), str(r.get("msg") or "")[:200])
        if not done:
            return
        rem = c.get("remediation")
        for d in list(c["directives"]):
            if d["id"] in done:
                ok, msg = done[d["id"]]
                c["directives"].remove(d)
                self._note(c, f"{DIRECTIVE_TEXT.get(d['do'], d['do'])}: {'done' if ok else 'did not work'}" + (f" ({msg})" if msg and not ok else "."))
                if rem:
                    for s in rem["steps"]:
                        if s["do"] == d["do"] and s["state"] == "queued":
                            s.update(state="ok" if ok else "failed", msg=msg)
        if rem and not c["directives"]:
            rem["state"] = "failed" if any(s["state"] == "failed" for s in rem["steps"]) else "done"
            rem["ended"] = self.now()

    def _apply(self, c: dict, v: dict, now: float):
        """Puts a verdict into effect: cuts off, lets back in, or just records. Called with the lock held."""
        pol = self.st["policy"]
        c.update(level=v["level"], found=v["findings"], warn_since=v["warn_since"], due=v["due"])
        was = c.get("secluded")
        exempt = c.get("exempt_until", 0) > now
        if v["secluded"] and pol["auto"] and not exempt:
            if not was:
                c["secluded"] = {"at": now, "by": "auto", "why": v["why"], "manual": False}
                self._note(c, "Cut off from Yado One: " + " ".join(v["why"])[:160])
                self._audit("health.seclude", computer=c["id"], name=c["name"], why=" ".join(v["why"])[:300], by="auto")
            elif not was.get("manual"):
                was["why"] = v["why"]
        elif was and not was.get("manual") and not v["secluded"]:
            c["secluded"] = None
            if c.get("remediation") and c["remediation"]["state"] in ("queued", "running", "done"):
                c["remediation"]["state"] = "done"
            self._note(c, "Fixed. Let back in.")
            self._audit("health.release", computer=c["id"], name=c["name"], by="auto")
        if c.get("exempt_until") and c["exempt_until"] <= now:
            c["exempt_until"] = 0

    def _autofix(self, c: dict):
        """With 'fix by itself' on: a computer that is cut off, or whose problem is close to its deadline, is asked to fix what it can."""
        if self.st["auto_fix"] and c.get("secluded") and not c["directives"] and not (c.get("remediation") or {}).get("state") == "queued":
            try:
                self._queue(c, False, "auto")
            except HealthError:
                pass

    def _reply(self, c: dict) -> dict:
        s = c.get("secluded")
        status = self._status(c)
        if s:
            msg = "This computer is cut off from Yado One because: " + " ".join(s["why"]) + " It is let back in by itself as soon as that is fixed."
        elif c["level"] == "warn":
            due = c.get("due") or 0
            days = max(0, int((due - self.now()) // 86400)) if due else 0
            msg = "This computer needs attention" + (f": it will be cut off from Yado One in {days} day{'s' if days != 1 else ''} if this is not fixed." if due else ".")
        else:
            msg = "This computer is healthy."
        return {"ok": True, "status": status, "level": c["level"], "message": msg, "findings": [{"text": f["text"], "fix": f["fix"], "level": f["level"]} for f in c["found"]],
                "directives": [{"id": d["id"], "do": d["do"]} for d in c["directives"]], "next_in": FAST if (c["directives"] or s) else INTERVAL, "name": c["name"]}

    # ---- remediation, releasing, cutting off ------------------------------------------------------------------------------------------------
    @staticmethod
    def _wanted(found: list[dict], restart: bool) -> list[str]:
        ids = {f["id"] for f in found}
        want = []
        if "av-off" in ids:
            want.append("enable-av")
        if ids & {"av-old", "av-off"}:
            want.append("update-av")
        if "malware" in ids:
            want.append("scan-av")
        if "fw-off" in ids:
            want.append("enable-fw")
        if ids & {"exploited", "updates-critical", "updates-important", "updates-security", "restart"}:
            want.append("install-updates")
            if restart:
                want.append("restart")
        return want

    def _queue(self, c: dict, restart: bool, by: str):
        want = self._wanted(c["found"], restart)
        if not want:
            raise HealthError("Nothing on this computer needs fixing from here.")
        now = self.now()
        c["directives"] = [{"id": secrets.token_hex(4), "do": w, "at": now} for w in want]
        c["remediation"] = {"at": now, "by": by, "state": "queued", "restart": restart, "steps": [{"do": d["do"], "state": "queued", "msg": ""} for d in c["directives"]]}
        self._note(c, "Remediation started: " + ", ".join(DIRECTIVE_TEXT[w].lower() for w in want) + ".")

    def remediate(self, admin_pw: str, cid: str, restart: bool = False) -> dict:
        """Begin Remediation: the computer is asked to fix what is wrong (it picks this up at its next check-in, within two minutes while it is cut off or waiting)."""
        self.c.admin(admin_pw, "health.remediate", computer=cid, restart=bool(restart))
        with self.mu:
            c = self.st["computers"].get(cid)
            if not c:
                raise KeyError(cid)
            if not c.get("key"):
                raise HealthError("This computer has not been enrolled yet, so Yado One cannot ask it to do anything.")
            self._queue(c, bool(restart), "admin")
            self._save()
            view = self._view(c)
        self._audit("health.remediate", computer=cid, name=c["name"], steps=",".join(d["do"] for d in c["directives"]))
        return view

    def release(self, admin_pw: str, cid: str, hours: int = 24) -> dict:
        """Lets a computer back in now. If it is still unhealthy it stays let in for `hours` (up to a week); the next check after that decides again."""
        if isinstance(hours, bool) or not isinstance(hours, int) or not 1 <= hours <= 168:
            raise HealthError("Choose between 1 hour and 7 days.")
        self.c.admin(admin_pw, "health.release", computer=cid, hours=hours)
        with self.mu:
            c = self.st["computers"].get(cid)
            if not c:
                raise KeyError(cid)
            if not c.get("secluded"):
                raise HealthError("This computer is not cut off.")
            c["secluded"] = None
            c["exempt_until"] = self.now() + hours * 3600 if c["level"] != "ok" else 0
            self._note(c, "Let back in by the administrator" + (f" for {hours} hours." if c["exempt_until"] else "."))
            self._save()
            view = self._view(c)
        self._audit("health.release", computer=cid, name=c["name"], by="admin", hours=hours)
        self._republish()
        return view

    def seclude(self, admin_pw: str, cid: str, why: str = "") -> dict:
        """Cuts a computer off by hand. It stays cut off until an administrator lets it back in."""
        self.c.admin(admin_pw, "health.seclude", computer=cid)
        why = " ".join(str(why or "").split())[:160] or "The administrator cut it off."
        with self.mu:
            c = self.st["computers"].get(cid)
            if not c:
                raise KeyError(cid)
            c["secluded"] = {"at": self.now(), "by": "admin", "why": [why], "manual": True}
            c["exempt_until"] = 0
            self._note(c, "Cut off by the administrator: " + why)
            self._save()
            view = self._view(c)
        self._audit("health.seclude", computer=cid, name=c["name"], why=why, by="admin")
        self._republish()
        return view

    def set_policy(self, admin_pw: str, raw: dict) -> dict:
        try:
            pol = PO.clean_settings({k: v for k, v in (raw or {}).items() if k != "auto_fix"}, self.st["policy"])
        except ValueError as e:
            raise HealthError(str(e)) from None
        if "auto_fix" in (raw or {}) and not isinstance(raw["auto_fix"], bool):
            raise HealthError("A switch must be on or off.")
        self.c.admin(admin_pw, "health.settings", **{k: v for k, v in (raw or {}).items()})
        with self.mu:
            self.st["policy"] = pol
            if "auto_fix" in (raw or {}):
                self.st["auto_fix"] = raw["auto_fix"]
            self._save()
        return self.overview()

    # ---- time passing ----------------------------------------------------------------------------------------------------------------------
    def tick(self):
        """Every half minute: codes that ran out go; a lesser problem whose time ran out cuts the computer off even if it says nothing; one that has gone quiet is marked."""
        now = self.now()
        changed = False
        with self.mu:
            n = len(self.st["codes"])
            self.st["codes"] = {h: v for h, v in self.st["codes"].items() if v["exp"] > now}
            changed = n != len(self.st["codes"])
            for c in self.st["computers"].values():
                if not c.get("key") or not c.get("seen"):
                    continue
                found = [f for f in c.get("found", []) if f["id"] != "silent"]
                s = PO.silent(c.get("seen", 0), self.st["policy"], now)
                if s:
                    found.append(s)
                before = (c.get("secluded") or {}).get("at"), c["level"]
                self._apply(c, PO.decide(found, c["warn_since"], self.st["policy"], now), now)
                changed = changed or before != ((c.get("secluded") or {}).get("at"), c["level"])
            if changed:
                self._save()
        self._republish()

    # ---- what the pages show ----------------------------------------------------------------------------------------------------------------
    def _status(self, c: dict) -> str:
        if not c.get("key"):
            return "waiting"
        if c.get("secluded"):
            return "secluded"
        if c["level"] in ("warn", "severe"):
            return "warning"
        return "healthy" if c["level"] == "ok" else "waiting"

    def _view(self, c: dict) -> dict:
        now = self.now()
        return {"id": c["id"], "name": c["name"], "ip": c["ip"], "kind": c["kind"], "host": c.get("host", ""), "status": self._status(c), "level": c["level"], "enrolled": c.get("enrolled", 0),
                "seen": c.get("seen", 0), "os": c.get("os", ""), "agent": c.get("agent", 0), "due": c.get("due", 0), "secluded": c.get("secluded"), "exempt_until": c.get("exempt_until", 0) if c.get("exempt_until", 0) > now else 0,
                "findings": [{k: f.get(k) for k in ("id", "level", "text", "fix", "due", "cves") if f.get(k)} for f in c.get("found", [])], "remediation": c.get("remediation"),
                "waiting": len(c["directives"]), "log": c.get("log", [])[:10], "exposure": {k: c.get("exposure", {}).get(k) for k in ("exploited", "critical", "important", "security_pending", "pending")},
                "code_pending": any(v["cid"] == c["id"] and v["exp"] > now for v in self.st["codes"].values())}

    def overview(self) -> dict:
        with self.mu:
            cs = sorted((self._view(c) for c in self.st["computers"].values()), key=lambda v: ({"secluded": 0, "warning": 1, "waiting": 2, "healthy": 3}[v["status"]], v["name"].lower()))
            n = {k: sum(1 for v in cs if v["status"] == k) for k in ("secluded", "warning", "waiting", "healthy")}
            return {"policy": dict(self.st["policy"], auto_fix=self.st["auto_fix"]), "computers": cs, "counts": n}

    def computer(self, cid: str) -> dict:
        with self.mu:
            c = self.st["computers"].get(cid)
            if not c:
                raise KeyError(cid)
            return self._view(c)

    def enrolled_ips(self) -> set[str]:
        with self.mu:
            return {c["ip"] for c in self.st["computers"].values() if c.get("key")}
