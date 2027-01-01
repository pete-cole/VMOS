"""Fingerprint approval from a paired phone: unlock the vault, or open an admin window, by answering a prompt on the phone (the Yado One VPN app). Manual sign-in always still works.

How it fits together (docs/VPN-APP.md has the long version):

  * The phone is switched on for approvals on the APP page (admin password), then in the app. The app makes two random secrets of its own, S_vol and S_adm, and keeps them in the Android
    keystore behind the phone's fingerprint. VMOS gets them once, wraps the vault's master key and the admin signing key under keys made from them (vault.py: phone_slots) and forgets them.
    A key pair is made on each side for this pairing, and the public halves are swapped (sealed.py). From then on the phone is tied to this VMOS and this VMOS to that install of the app.
  * A request (from the sign-in page, or from the admin window dialog) is a sealed message through the cloud hub's mailbox on the phone's own lane (hub/vmos_relay.py), which can read none of it.
    The phone shows a prompt with a number; the person picks the number that the VMOS screen shows (so a prompt nobody asked for cannot be approved by reflex), then touches the sensor. Only then does
    the phone release S_vol (to unlock) or S_adm (for an admin window), sealed back to VMOS, which opens its own wrapped copy with it.
  * This runs while the vault is LOCKED, which is the whole point, so it keeps its own small settings file next to the vault header (approvals.json): the hub address, the lane port, and the key
    pair made for each phone. Those keys alone open nothing: they only let someone send the phone a prompt (which the number check is for) and read the phone's reply, and a reply
    holds a secret only after a fingerprint and only for a request that VMOS made.

Nothing here is a second password: S_vol and S_adm are 256-bit random values on the phone. Taking a phone away from VMOS (APP page, Remove, or turning approvals off) deletes its two wrapped copies."""
from __future__ import annotations

import json
import os
import random
import secrets
import socket
import threading
import time
from pathlib import Path

from . import hubproto as P
from . import sealed as S
from .vault import AuthError

TTL = 120                                   # seconds a request waits for the phone
HELLO_EVERY = 25                            # how often VMOS tells the hub it is listening (also keeps the way back through the router open)
ARM_TTL = 300                               # seconds between "switch it on" in VMOS and the tap in the app
MAX_KEEP = 24                               # requests remembered (finished ones are only kept long enough to be read)
WINDOW_MINUTES = (15, 30, 60, 1440)         # the same choices as the admin window (adminwin.py)
PURPOSES = ("unlock", "admin", "lock", "dev")            # dev: open the Developers page (the phone app must say it knows how: CAPS below)
CAPS = ("dev", "upd")                                     # what an app can say it understands, in its state call (app 1.3 knows "dev"; app 1.4 also "upd": an "update is ready" notice)
NOTICE_EVERY = 300                          # seconds between tries of an update notice that the phone has not acknowledged (a message waits at the hub only 150 seconds)
NOTICE_FOR = 86400                          # after a day of trying, the app's own daily check is left to do it
NOTICE_TTL = 150


class ApprovalError(Exception):
    """Something to say to the person in plain words."""

    def __init__(self, message: str, status: int = 400, code: str = "error"):
        super().__init__(message)
        self.status, self.code = status, code


def _vtuple(v: str) -> tuple:
    try:
        return tuple(int(x) for x in str(v).split("."))
    except ValueError:
        return (0,)


class Approvals:
    def __init__(self, core, now=time.time, mono=time.monotonic):
        self.c, self.now, self.mono = core, now, mono
        self.path = Path(core.cfg.vault_dir) / "approvals.json"
        self.mu = threading.RLock()
        self.conf = self._load()
        self.reqs: dict[str, dict] = {}                 # browser token -> request
        self.by_rid: dict[bytes, tuple] = {}            # request id (one per phone) -> (request, device id, one-time private key)
        self.armed: dict[str, dict] = {}                # device id -> {"key": admin key, "exp": time}
        self.peer: dict[str, dict] = {}                 # device id -> {"cookie", "hello_at", "ok_at"}
        self.starts: list[float] = []
        self.sock: socket.socket | None = None
        self.thread: threading.Thread | None = None
        self.stop_ev = threading.Event()
        self.t0 = mono()                                # when this started: a phone is not judged "not answering" in its first minute
        self.notices: dict[bytes, tuple] = {}           # request id of an update notice -> (device id, app code it told about, its answer key, when sent)
        self.notice_state: dict[str, dict] = {}         # device id -> {"code", "first", "last"} of the notice being tried
        self.template_path = None                       # the phone app file this server offers (the VPN one); tests point it elsewhere
        self._tmpl: tuple = (None, None)
        self._upd_at = 0.0
        self._resolved: tuple[float, str, str] = (0.0, "", "")   # (when, host, address)

    # ------------------------------------------------------------------------------------------------------------------ settings (readable while the vault is locked)
    def _load(self) -> dict:
        try:
            doc = json.loads(self.path.read_text())
        except (OSError, ValueError):
            doc = {}
        phones = doc.get("phones") if isinstance(doc.get("phones"), dict) else {}
        return {"v": 1, "phones": {k: v for k, v in phones.items() if isinstance(v, dict) and all(isinstance(v.get(f), (str, int)) for f in ("name", "vp", "VP", "PP", "wg_phone", "host", "port"))}}

    def _save(self):
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.conf, f, indent=1)
        os.replace(tmp, self.path)

    def available(self) -> bool:
        return False        # Phone approval (fingerprint / number-match) is retired: TOTP two-factor (authenticator app) plus the password is now the only way to unlock the vault or approve admin actions. This turns the feature off everywhere at once -- the sign-in "Unlock with my phone" option, the admin-window and Developers-page phone options, and the /api/approve/* endpoints (which already refuse when this is False). The phone app itself (pairing, VPN, console) does not use this, so it keeps working. The approval code stays for now and is removed in a later pass.

    def phones_for(self, purpose: str) -> list[str]:
        """The phones that can be asked for this: all of them, except that a newer kind of request goes only to an app that has said it understands it (an older app would drop it unanswered)."""
        with self.mu:
            return [d for d, p in self.conf["phones"].items() if purpose not in CAPS or purpose in (p.get("caps") or [])]

    def can(self, purpose: str) -> bool:
        return self.available() and bool(self.phones_for(purpose))

    def set_caps(self, did: str, caps=None, ver=None, name=None) -> None:
        """What the app says it understands and which version it is (from its state call). Kept with the phone's settings so that it is known while the vault is locked."""
        with self.mu:
            p = self.conf["phones"].get(did)
            if p is None:
                return
            changed = False
            if caps is not None:
                keep = sorted({c for c in (caps if isinstance(caps, list) else []) if isinstance(c, str) and c in CAPS})
                if (p.get("caps") or []) != keep:
                    p["caps"], changed = keep, True
            if isinstance(ver, int) and not isinstance(ver, bool) and 0 < ver < 2 ** 31 and p.get("ver") != ver:
                p["ver"], changed = ver, True
            if isinstance(name, str):
                nm = "".join(ch for ch in name if ch.isalnum() or ch in ".-")[:20]
                if nm and p.get("ver_name") != nm:
                    p["ver_name"], changed = nm, True
            if changed:
                self._save()

    # ------------------------------------------------------------------------------------------------------------------ telling a phone that its app can be updated
    def latest(self) -> dict | None:
        """The newest Yado One VPN app this server offers ({code, name}), read from the app file itself (it does not need the vault)."""
        from .phoneapp.service import TEMPLATE_VPN, template_meta
        path = Path(self.template_path or TEMPLATE_VPN)
        try:
            key = (str(path), path.stat().st_mtime)
        except OSError:
            return None
        if self._tmpl[0] != key:
            self._tmpl = (key, template_meta(path))
        return self._tmpl[1]

    def app_info(self, did: str, ver_hint: int = 0, name_hint: str = "") -> dict:
        """What the APP page says about the app on one phone: which version, whether a newer one is on this server, and whether the phone has been told. (The hints are what the phone's
        own record knows when approval is off and this has no entry for it.)"""
        meta = self.latest()
        with self.mu:
            p = self.conf["phones"].get(did)
            ver, caps = max(int((p or {}).get("ver") or 0), ver_hint), (p or {}).get("caps") or []
            name = (p or {}).get("ver_name") or name_hint
            acked = int((p or {}).get("upd_acked") or 0)
        out = {"ver": ver, "ver_name": name, "latest": meta["code"] if meta else 0, "latest_name": meta["name"] if meta else "", "can_notice": False}
        if not meta:
            return dict(out, state="unknown")
        if ver >= meta["code"]:
            return dict(out, state="current")
        if p is None:
            return dict(out, state="unlistened" if ver else "unknown")       # approval is off: nothing on the phone listens, so only its own daily check can tell it
        if "upd" not in caps:
            return dict(out, state="too-old" if ver else "unknown")          # an app that cannot be told learns of the update itself, once a day
        st = "told" if acked >= meta["code"] else "ready"
        return dict(out, state=st, can_notice=True)

    def notify_update(self, did: str) -> dict:
        """The button: tell this phone now that an update is ready (again, if it was told before)."""
        meta = self.latest()
        self.ensure_hub_version()
        with self.mu:
            p = self.conf["phones"].get(did)
            if p is None or self.c.cfg.staging:
                raise ApprovalError("Fingerprint approval is not on for that phone, so Yado One has no way to send it a notice.", 404, "unknown")
            if not meta:
                raise ApprovalError("This Yado One has no phone app to offer.", 409, "no-app")
            if int(p.get("ver") or 0) >= meta["code"]:
                raise ApprovalError("This phone's app is already up to date.", 409, "current")
            if "upd" not in (p.get("caps") or []):
                raise ApprovalError("The app on this phone is too old to be told. It offers the update itself once a day, the first time it connects.", 409, "old-app")
            why = self.hub_ready()
            if why:
                raise ApprovalError(why, 409, "hub")
            p.pop("upd_acked", None)
            self._save()
            now = self.mono()
            self.notice_state[did] = {"code": meta["code"], "first": now, "last": now}
            self._send_notice(did, meta)
        self.ensure_running()
        return {"ok": True}

    def _send_notice(self, did: str, meta: dict):
        p = self.conf["phones"][did]
        rid = os.urandom(16)
        plain = {"p": "update", "v": meta["code"], "name": meta["name"], "ttl": NOTICE_TTL, "t": int(self.now())}
        msg, re = S.seal_request(rid, plain, S.unb64(p["vp"], 32), S.unb64(p["VP"], 32), S.unb64(p["PP"], 32))
        self.notices[rid] = (did, meta["code"], re, self.mono())
        self._send(did, P.MB_MSG, msg)

    def _update_tick(self):
        """Every few seconds: a phone whose app can be told about updates and is older than the one on this server is told, again every five minutes until it says it has heard, for up to a day."""
        now = self.mono()
        if now - self._upd_at < 20:
            return
        self._upd_at = now
        meta = self.latest()
        if not meta:
            return
        with self.mu:
            for rid in [r for r, n in self.notices.items() if now - n[3] > NOTICE_TTL + 30]:
                self.notices.pop(rid, None)
            for did, p in list(self.conf["phones"].items()):
                if "upd" not in (p.get("caps") or []) or max(int(p.get("ver") or 0), int(p.get("upd_acked") or 0)) >= meta["code"]:
                    continue
                st = self.notice_state.get(did)
                if not st or st["code"] != meta["code"]:
                    st = self.notice_state[did] = {"code": meta["code"], "first": now, "last": -1e9}
                if now - st["first"] > NOTICE_FOR or now - st["last"] < NOTICE_EVERY or now - self.peer.get(did, {}).get("ok_at", -1e9) > 120:
                    continue                                                    # (the last one: the hub is not answering VMOS right now, so a message would only wait)
                st["last"] = now
                self._send_notice(did, meta)

    def names(self) -> list[str]:
        return [p["name"] for p in self.conf["phones"].values()]

    def is_on(self, did: str) -> bool:
        return did in self.conf["phones"]

    # ------------------------------------------------------------------------------------------------------------------ switching a phone on and off
    def arm(self, did: str, admin_key):
        """The administrator has typed the admin password for this phone: for five minutes the app may finish switching approvals on."""
        with self.mu:
            self.armed = {k: v for k, v in self.armed.items() if v["exp"] > self.now()}
            self.armed[did] = {"key": admin_key, "exp": self.now() + ARM_TTL}

    def armed_for(self, did: str) -> bool:
        a = self.armed.get(did)
        return bool(a and a["exp"] > self.now())

    def hub_ready(self) -> str:
        """Empty when the hub can carry approvals, else a sentence about what is missing."""
        hub = getattr(self.c, "hub", None)
        if not hub:
            return "The cloud hub is not set up. Set it up first (VPN page, Cloud hub)."
        hc = hub.conf()
        if not (hc.get("trusted") and hc.get("enabled") and hc.get("host")):
            return "The cloud hub is not switched on. Do that first (VPN page, Cloud hub)."
        st = getattr(hub, "st", None) or {}
        v = st.get("version") or ""
        if not v:                                                            # right after VMOS starts, before the first check of the hub: do not guess (a hub that was never updated would pass)
            if st.get("state") == "down" and st.get("error"):
                return f"Yado One cannot reach the cloud hub right now ({str(st['error']).rstrip('. ')[:160]}), so it cannot tell if the hub is new enough. Fix that first (VPN page, Cloud hub card, Test the hub now)."
            return "Yado One has not read the cloud hub's version yet. It reads it by itself a moment after it starts; if this stays, open the VPN page, Cloud hub card, press Test the hub now, then try again."
        return self._version_verdict(v)

    def ensure_hub_version(self):
        """Before something that needs the hub's version (and before any lock is taken): read it now if Yado One does not have it yet, which is the case in the first moments after it starts."""
        hub = getattr(self.c, "hub", None)
        learn = getattr(hub, "learn_version", None)
        if callable(learn):
            try:
                learn()
            except Exception:                                                # asking is a courtesy: the check that follows says what is wrong
                pass

    def _version_verdict(self, v: str) -> str:
        if _vtuple(v) < _vtuple(P.MAILBOX_MIN_VERSION):
            return f"The cloud hub runs version {v}; approvals need {P.MAILBOX_MIN_VERSION} or newer. Update the hub: run its install command again on the cloud machine (VPN page, Cloud hub)."
        return ""

    def hub_hint(self, tail: str = "Sign in with the password instead.") -> str:
        """What to tell the person when the hub does not confirm VMOS's messages: what is known about the hub's version, and the usual cause."""
        v = ((getattr(getattr(self.c, "hub", None), "st", None) or {}).get("version")) or ""
        if v and _vtuple(v) < _vtuple(P.MAILBOX_MIN_VERSION):
            return f"The cloud hub runs version {v} and phone approval needs {P.MAILBOX_MIN_VERSION}. Update the hub: run its install command again on the cloud machine. {tail}"
        return f"Yado One cannot reach the cloud hub's phone mailbox right now. The usual cause is a hub that has not been updated to version {P.MAILBOX_MIN_VERSION}. {tail}"

    def mailbox_note(self, did: str) -> str:
        """For the APP page, for a phone that is switched on: empty while the hub answers VMOS's hellos, else why the phone would not hear a request."""
        with self.mu:
            if did not in self.conf["phones"] or self.c.cfg.staging:
                return ""
            if not (self.thread and self.thread.is_alive()) or self.mono() - self.t0 < 60:
                return ""
            ok_at = (self.peer.get(did) or {}).get("ok_at") or 0.0
            if ok_at and self.mono() - ok_at < 3 * HELLO_EVERY:
                return ""
        return self.hub_hint("Until then the passwords still work.")

    def enable(self, dev: dict, body: dict) -> dict:
        """The app finishes switching approvals on. `body`: chan_pub (the app's public key for this pairing), s_vol and s_adm (its two new secrets), each base64 of 32 bytes."""
        did = dev["id"]
        self.ensure_hub_version()                                           # (outside the lock: it may have to ask the hub)
        with self.mu:
            a = self.armed.get(did)
            if not a or a["exp"] < self.now():
                raise ApprovalError("Fingerprint approval is not switched on in Yado One for this phone yet. In Yado One open the APP page, find this phone, choose Switch on fingerprint approval and type the admin password. Then tap the button in the app within five minutes.", 403, "not-armed")
            why = self.hub_ready()
            if why:
                raise ApprovalError(why, 409, "hub")
            lane = dev.get("lane") or {}
            if not lane.get("vmos_port") or dev.get("app") != "vpn" or not dev.get("wg_pub"):
                raise ApprovalError("This phone has no lane on the cloud hub. Pair it again with the Yado One VPN app.", 409, "no-lane")
            try:
                PP, s_vol, s_adm = S.unb64(body.get("chan_pub"), 32), S.unb64(body.get("s_vol"), 32), S.unb64(body.get("s_adm"), 32)
                vp, VP = S.new_pair()
                S._dh(vp, PP)                                                   # refuses a key that is not a usable public key
            except S.SealError as e:
                raise ApprovalError(f"The app sent something that is not valid ({e}).", 400, "bad-request") from None
            if s_vol == s_adm:
                raise ApprovalError("The app sent two equal secrets.", 400, "bad-request")
            hc = self.c.hub.conf()
            try:
                self.c.vault.add_phone_slot(did, s_vol, s_adm, a["key"])
            except AuthError as e:
                raise ApprovalError(str(e), 409, "vault") from None
            self.conf["phones"][did] = {"name": dev["name"], "vp": S.b64(vp), "VP": S.b64(VP), "PP": S.b64(PP), "wg_phone": dev["wg_pub"], "host": hc["host"], "port": int(lane["vmos_port"]), "at": int(self.now())}
            self._save()
            del self.armed[did]
            self.peer.pop(did, None)
        if self.c.audit:
            self.c.audit.log("phone.approvals-on", device=did, name=dev["name"])
        self.ensure_running()
        return {"ok": True, "vmos_pub": S.b64(VP), "name": self._me(), "hub_host": hc["host"], "ttl": TTL}

    def remove(self, did: str, why: str = "off") -> bool:
        """Switch a phone's approvals off: its two wrapped copies leave the vault header and its settings leave this file."""
        with self.mu:
            had = self.conf["phones"].pop(did, None) is not None
            self.armed.pop(did, None)
            self.peer.pop(did, None)
            self.notice_state.pop(did, None)
            if had:
                self._save()
            slot = self.c.vault.remove_phone_slot(did)
            for t, r in list(self.reqs.items()):                              # anything waiting for that phone is dropped
                if did in r["phones"]:
                    r["phones"].discard(did)
                    if not r["phones"] and r["state"] == "waiting":
                        r["state"], r["why"] = "failed", "That phone was switched off."
        if (had or slot) and self.c.audit:
            self.c.audit.log("phone.approvals-off", device=did, why=why)
        return had or slot

    def sync(self, lanes: dict[str, dict], host: str):
        """The hub's lanes or address changed: keep the settings file (which VMOS reads while locked) in step."""
        with self.mu:
            changed = False
            for did, p in self.conf["phones"].items():
                ln = (lanes or {}).get(did) or {}
                if ln.get("vmos_port") and int(ln["vmos_port"]) != p["port"]:
                    p["port"], changed = int(ln["vmos_port"]), True
                if host and host != p["host"]:
                    p["host"], changed = host, True
            if changed:
                self._save()

    @staticmethod
    def _me() -> str:
        try:
            return socket.gethostname()[:40]
        except OSError:
            return "Yado One"

    # ------------------------------------------------------------------------------------------------------------------ requests
    def start_request(self, purpose: str, ip: str = "", tok: str = "", minutes: int = 0) -> dict:
        if purpose not in PURPOSES:
            raise ApprovalError("That is not something a phone can approve.", 400, "bad-purpose")
        if purpose in ("admin", "lock") and minutes not in WINDOW_MINUTES:
            raise ApprovalError("Choose 15 minutes, 30 minutes, 1 hour or 24 hours.", 400, "bad-minutes")
        if purpose in ("unlock", "dev"):
            minutes = 0
        if not self.available():
            raise ApprovalError("No phone is set up for fingerprint approval.", 409, "none")
        who = self.phones_for(purpose)
        if not who:
            raise ApprovalError("The Yado One VPN app on your phone does not know how to do this yet. Open the app so that it can update itself (it offers the update once a day), then try again. The password works now.", 409, "old-app")
        with self.mu:
            t = self.mono()
            self.starts = [x for x in self.starts if t - x < 600]
            if len(self.starts) >= 12 or (self.starts and t - self.starts[-1] < 4):
                raise ApprovalError("Too many requests in a short time. Wait a minute, or sign in with the password.", 429, "too-many")
            self.starts.append(t)
            for r in self.reqs.values():                                        # a new request replaces any earlier one of the same kind
                if r["state"] == "waiting" and r["purpose"] == purpose and r["tok"] == tok:
                    self._close(r, "cancelled", "Replaced by a newer request.")
            code = f"{random.SystemRandom().randint(10, 99)}"
            decoys = set()
            while len(decoys) < 2:
                d = f"{random.SystemRandom().randint(10, 99)}"
                if d != code:
                    decoys.add(d)
            choices = sorted(decoys | {code})
            btok = secrets.token_urlsafe(24)
            req = {"token": btok, "purpose": purpose, "code": code, "minutes": minutes, "tok": tok, "ip": ip[:45], "state": "waiting", "why": "", "created": self.now(), "exp": self.now() + TTL,
                   "phones": set(who), "did": None, "secret": None, "acked": False, "sent_at": self.mono(), "rids": []}
            self.reqs[btok] = req
            plain = {"p": purpose, "code": code, "choices": choices, "min": minutes, "ip": ip[:45], "host": self._me(), "ttl": TTL, "t": int(self.now())}
            for did, p in ((d, self.conf["phones"][d]) for d in who):
                rid = os.urandom(16)
                msg, re = S.seal_request(rid, plain, S.unb64(p["vp"], 32), S.unb64(p["VP"], 32), S.unb64(p["PP"], 32))
                self.by_rid[rid] = (req, did, re)
                req["rids"].append(rid)
                self._send(did, P.MB_MSG, msg)
            self._tidy()
        self.ensure_running()
        return self.view(req)

    def _close(self, r: dict, state: str, why: str = ""):
        r["state"], r["why"] = state, why
        if r.get("secret"):
            for i in range(len(r["secret"])):
                r["secret"][i] = 0
        r["secret"] = None
        for rid in r["rids"]:
            self.by_rid.pop(rid, None)

    def _tidy(self):
        now = self.now()
        for r in list(self.reqs.values()):
            if r["state"] == "waiting" and r["exp"] < now:
                self._close(r, "expired", "No answer came from the phone in time.")
            if r["exp"] + 60 < now:
                self._close(r, r["state"], r["why"])
                self.reqs.pop(r["token"], None)
        while len(self.reqs) > MAX_KEEP:
            self.reqs.pop(next(iter(self.reqs)), None)

    def view(self, r: dict) -> dict:
        with self.mu:
            self._tidy()
            wait = max(0, int(r["exp"] - self.now()))
            return {"token": r["token"], "state": r["state"], "why": r["why"], "code": r["code"], "purpose": r["purpose"], "minutes": r["minutes"], "phones": sorted(self.conf["phones"][d]["name"] for d in r["phones"] if d in self.conf["phones"]),
                    "reached": bool(r["acked"]), "expires_in": wait if r["state"] == "waiting" else 0,
                    "hint": "" if r["acked"] or self.mono() - r["sent_at"] < 8 or r["state"] != "waiting" else self.hub_hint()}

    def get(self, token: str, purpose: str | None = None) -> dict:
        with self.mu:
            r = self.reqs.get(token or "")
            want = None if purpose is None else ("unlock",) if purpose == "unlock" else ("dev",) if purpose == "dev" else ("admin", "lock")
            if not r or (want and r["purpose"] not in want):
                raise ApprovalError("That request is not known any more. Ask again.", 404, "unknown")
            return r

    def take(self, r: dict) -> tuple[str, bytes]:
        """The approved phone and its secret, once. The request is finished with."""
        with self.mu:
            if r["state"] != "approved" or not r["secret"]:
                raise ApprovalError("This request has not been approved.", 409, "not-approved")
            did, secret = r["did"], bytes(r["secret"])
            self._close(r, "done", "")
            return did, secret

    def cancel(self, r: dict):
        with self.mu:
            if r["state"] in ("waiting", "approved"):
                self._close(r, "cancelled", "Cancelled.")

    # ------------------------------------------------------------------------------------------------------------------ the conversation with the hub
    def ensure_running(self):
        with self.mu:
            if not self.conf["phones"] or self.c.cfg.staging or (self.thread and self.thread.is_alive()):
                return
            self.stop_ev.clear()
            self.t0 = self.mono()
            self.thread = threading.Thread(target=self._run, name="approvals", daemon=True)
            self.thread.start()

    def stop(self):
        self.stop_ev.set()
        t = self.thread
        if t and t.is_alive():
            t.join(3)
        with self.mu:
            if self.sock:
                try:
                    self.sock.close()
                except OSError:
                    pass
                self.sock = None

    def _address(self, host: str) -> str:
        at, h, ip = self._resolved
        if h == host and self.mono() - at < 300:
            return ip
        try:
            ip = socket.gethostbyname(host)
        except OSError:
            ip = ""
        self._resolved = (self.mono(), host, ip)
        return ip

    def _ensure_socket(self):
        if self.sock is None:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(1.0)
            s.bind(("0.0.0.0", 0))
            self.sock = s

    def _to(self, did: str):
        p = self.conf["phones"].get(did)
        if not p:
            return None
        ip = self._address(p["host"])
        return (ip, int(p["port"])) if ip else None

    def _send(self, did: str, typ: int, body: bytes):
        p = self.conf["phones"].get(did)
        dest = self._to(did)
        if not p or not dest:
            return
        try:
            self._ensure_socket()
            self.sock.sendto(P.mb_pack(typ, body, S.unb64(p["wg_phone"], 32)), dest)
        except (OSError, S.SealError):
            pass

    def _hello(self, did: str):
        st = self.peer.setdefault(did, {"cookie": b"", "hello_at": 0.0, "ok_at": 0.0})
        st["hello_at"] = self.mono()
        self._send(did, P.MB_HELLO, st["cookie"])

    def _run(self):
        while not self.stop_ev.is_set():
            try:
                if not self.conf["phones"]:
                    time.sleep(1)
                    continue
                self._ensure_socket()
                for did in list(self.conf["phones"]):
                    st = self.peer.get(did)
                    if st is None or self.mono() - st["hello_at"] >= HELLO_EVERY:
                        self._hello(did)
                self._update_tick()
                try:
                    data, addr = self.sock.recvfrom(2048)
                except socket.timeout:
                    with self.mu:
                        self._tidy()
                    continue
                except OSError:
                    self.sock = None
                    time.sleep(1)
                    continue
                self._on_datagram(data, addr)
            except Exception:                                                  # one bad packet must never stop this
                time.sleep(0.2)

    def _who(self, addr) -> str | None:
        for did, p in self.conf["phones"].items():
            if int(p["port"]) == addr[1] and self._address(p["host"]) == addr[0]:
                return did
        return None

    def _on_datagram(self, data: bytes, addr):
        did = self._who(addr)
        got = P.mb_unpack(data, None)
        if did is None or got is None:
            return
        typ, body = got
        st = self.peer.setdefault(did, {"cookie": b"", "hello_at": 0.0, "ok_at": 0.0})
        if typ == P.MB_COOKIE and len(body) == 16:
            st["cookie"] = body
            self._hello(did)
        elif typ == P.MB_ACK:
            st["ok_at"] = self.mono()
            with self.mu:
                for r in self.reqs.values():
                    if r["state"] == "waiting" and did in r["phones"] and self.mono() - r["sent_at"] < 30:
                        r["acked"] = True
        elif typ == P.MB_MSG:
            self.on_reply(did, body)
            self._send(did, P.MB_DROP, P.mb_tag(body))

    def on_reply(self, did: str, msg: bytes):
        """A sealed message from a phone. Only a valid reply to an open request of this VMOS, from the phone it was sent to, changes anything."""
        try:
            rid = S.request_id(msg)
        except S.SealError:
            return
        with self.mu:
            hit = self.by_rid.get(rid)
            if not hit:
                self._on_notice_reply(did, rid, msg)
                return
            r, d, re = hit
            if d != did or r["state"] != "waiting" or r["exp"] < self.now():
                return
            p = self.conf["phones"].get(did)
            if not p:
                return
            try:
                plain = S.open_reply(msg, re, S.unb64(p["PP"], 32), S.unb64(p["VP"], 32))
            except S.SealError:
                return
            if plain.get("ok") is True:
                try:
                    secret = S.unb64(plain.get("s"), 32)
                except S.SealError:
                    return
                self.by_rid.pop(rid, None)
                r["state"], r["did"], r["secret"] = "approved", did, bytearray(secret)
                r["acked"] = True
            else:
                why = {"denied": "You said no on the phone.", "wrong": "The number picked on the phone was not the one Yado One showed."}.get(str(plain.get("why")), "The phone did not approve it.")
                r["phones"].discard(did)
                self.by_rid.pop(rid, None)
                if not r["phones"]:
                    self._close(r, "denied", why)

    def _on_notice_reply(self, did: str, rid: bytes, msg: bytes):
        """The phone's answer to an update notice: it has heard (and says which version it runs). Called with the lock held."""
        n = self.notices.get(rid)
        p = self.conf["phones"].get(did)
        if not n or n[0] != did or not p:
            return
        try:
            plain = S.open_reply(msg, n[2], S.unb64(p["PP"], 32), S.unb64(p["VP"], 32))
        except S.SealError:
            return
        if plain.get("ok") is not True:
            return
        self.notices.pop(rid, None)
        p["upd_acked"] = max(int(p.get("upd_acked") or 0), n[1])
        ver = plain.get("ver")
        if isinstance(ver, int) and not isinstance(ver, bool) and 0 < ver < 2 ** 31:
            p["ver"] = ver
        self._save()
