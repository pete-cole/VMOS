"""Jobs: best-practice scheduled maintenance, each one switched on or off on its own and run on its own schedule (or right now, from the page).

Round one is a handful of built-in jobs (see CATALOG): clearing out old file edits the Find files index no longer needs and folding old backup
sets -- both already ran automatically before this page existed, and keep their old cadence here as their default schedule so publishing this
changes nothing about what already happens unless the administrator changes it -- a read-only check for server updates, and the flagship this
was built for: the Outside-In Pen Test, which boots the Kali Linux machine and runs a thorough, read-only recon against this server's own
public addresses over SSH -- subdomains, service/version scan, TLS, headers, CORS, HTTP methods, unauthenticated WebSocket endpoints, a gentle
directory guess, and a web/vulnerability scan -- e-mails a plain-English report, and shuts Kali back down. Nothing it runs writes, deletes,
floods or logs anyone out; it is deliberately a probe, not an attack, so it is safe to leave running on its own schedule, unattended, against
the live site. A step-by-step custom job builder, for anything else someone might want checked on a schedule, is for a later round.

How a job's own schedule and settings are kept: one small JSON document per job in the encrypted index's key/value store (kv_get/kv_set), the
same way the Developers Terminal keeps its own settings and key -- there is no new table, and nothing here is readable without the vault open.

How the Pen Test job reaches Kali: Kali is a machine the administrator made, not one Yado One built with its own guest agent, so the only
realistic way in is the same one the Developers Terminal already uses for this server itself -- an SSH key Yado One makes, with its public half
added to Kali's own login once -- except this key's own login is restricted, on Kali's side, to always run "bash -s" no matter what is asked for
(so there is nothing for it to do but read a script from the connection and run it) and never an interactive shell, forwarded port or agent.
Reaching Kali's address: every machine already has a fixed address on its own network zone (vmos/fw/store.py's Firewall.ensure), which the host
can always reach directly -- no port forwarding, no new firewall rule."""
from __future__ import annotations

import asyncio
import json
import re
import subprocess
import threading
import time

from . import pentestreport
from .core import VMOSError
from .dev import _fingerprint
from .mailer import ADDR_RE, MailError, Mailer

LOGIN_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\Z")
TIME_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")
WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
KEY_COMMENT = "vmos-jobs"
# restrict: no port/agent/X11 forwarding, no ~/.ssh/rc, no pty;  command=...: whatever the connection asks to run, this is what actually runs --
# so the key can only ever read a script from the connection and run it, never open a shell or do anything else.
KEY_OPTIONS = 'restrict,no-pty,command="bash -s"'
PENTEST_TARGETS = ("yado.one", "staging.yado.one")
MAX_OUTPUT = 60_000                                        # kept on the job and in the e-mail; a run can print a lot


def _parse_time(s):
    m = TIME_RE.match(str(s or ""))
    return (int(m.group(1)), int(m.group(2))) if m else (None, None)


def _scheduled_at(schedule, now):
    """The most recent moment at or before `now` that this schedule asks to fire, or None if it never does (off, or an incomplete schedule)."""
    freq = (schedule or {}).get("freq")
    if freq not in ("daily", "weekly", "monthly"):
        return None
    hh, mm = _parse_time((schedule or {}).get("time"))
    if hh is None:
        return None
    lt = time.localtime(now)
    today = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, hh, mm, 0, 0, 0, -1))
    if freq == "daily":
        return today if today <= now else today - 86400
    if freq == "weekly":
        wd = schedule.get("weekday")
        if not isinstance(wd, int) or isinstance(wd, bool) or not 0 <= wd <= 6:
            return None
        cand = today - ((lt.tm_wday - wd) % 7) * 86400
        return cand if cand <= now else cand - 7 * 86400
    day = schedule.get("day")
    if not isinstance(day, int) or isinstance(day, bool) or not 1 <= day <= 28:
        return None
    cand = time.mktime((lt.tm_year, lt.tm_mon, day, hh, mm, 0, 0, 0, -1))
    if cand <= now:
        return cand
    y, m = (lt.tm_year - 1, 12) if lt.tm_mon == 1 else (lt.tm_year, lt.tm_mon - 1)
    return time.mktime((y, m, day, hh, mm, 0, 0, 0, -1))


def is_due(schedule, now, last_run):
    t = _scheduled_at(schedule, now)
    return t is not None and (last_run or 0) < t


def describe_schedule(schedule):
    freq = (schedule or {}).get("freq")
    if freq not in ("daily", "weekly", "monthly"):
        return "Off"
    t = schedule.get("time", "")
    if freq == "daily":
        return f"Every day at {t}"
    if freq == "weekly":
        wd = schedule.get("weekday")
        return f"Every {WEEKDAYS[wd]} at {t}" if isinstance(wd, int) and 0 <= wd <= 6 else "Off"
    d = schedule.get("day")
    return f"Day {d} of every month at {t}" if isinstance(d, int) else "Off"


def _ssh_lib():
    try:
        import asyncssh
        return asyncssh
    except ImportError:
        return None


async def _ssh_run_async(ip, port, user, pem, script, timeout, on_line=None):
    asyncssh = _ssh_lib()
    if not asyncssh:
        raise VMOSError("The SSH library Yado One needs for this is not installed yet. Run the update command on the server once, and it will be.")
    key = asyncssh.import_private_key(pem)
    # known_hosts=None: this talks to a machine on Yado One's own internal network, by the fixed address the firewall gave it, not over the
    # open internet -- there is no meaningful host key to pin the way the Developers Terminal pins this server's own.
    async with asyncssh.connect(ip, port=port, username=user, client_keys=[key], known_hosts=None, connect_timeout=15) as conn:
        if on_line is None:
            r = await asyncio.wait_for(conn.run("bash -s", input=script, check=False), timeout=timeout)
            return r.exit_status, (r.stdout or "") + (r.stderr or "")

        # on_line is given: read the script's combined stdout/stderr as it arrives (not just once it is all over), calling on_line(text)
        # for each line, so a caller can show a live tail while this runs -- used for the Pen Test job, which can run for many minutes.
        chunks = []                                         # kept outside stream(): if the connection drops or the time runs out, what arrived so far is still returned

        async def stream():
            async with conn.create_process("bash -s", input=script, stderr=asyncssh.STDOUT) as proc:
                async for line in proc.stdout:
                    chunks.append(line)
                    on_line(line.rstrip("\n"))
                await proc.wait()
                return proc.exit_status
        try:
            status = await asyncio.wait_for(stream(), timeout=timeout)
        except (asyncssh.Error, OSError, asyncio.TimeoutError, EOFError) as e:
            chunks.append(f"\n[The connection to the machine ended before the scan did ({str(e) or type(e).__name__}). Everything above is what was collected up to that point.]\n")
            return None, "".join(chunks)
        return status, "".join(chunks)


def _real_ssh_run(ip, port, user, pem, script, timeout=120, on_line=None):
    return asyncio.run(_ssh_run_async(ip, port, user, pem, script, timeout, on_line))


def _pentest_script():
    targets = " ".join(PENTEST_TARGETS)
    base = PENTEST_TARGETS[0]
    # Recon and vulnerability scanning only -- nothing here writes, deletes, floods or logs anyone out, and nothing tries to exploit what it
    # finds. Each tool is skipped, with a note, if it is not installed on this copy of Kali; nothing is installed by this script. The
    # directory/endpoint guesser, where present, is run gently (a handful of threads, a modest wordlist) so it reads as ordinary traffic
    # rather than a flood -- and so it does not trip Yado One's own flood protection on the very server it is checking.
    return f"""#!/bin/sh
set -u
have() {{ command -v "$1" >/dev/null 2>&1; }}
section() {{ printf '\\n=== %s ===\\n' "$1"; }}
# A command piped over SSH (not a terminal) normally block-buffers its own stdout, so a slow scan's output would all arrive at once, right at
# the end -- exactly when someone watching it run wants to see the opposite. "run" asks for line buffering instead, when the tool to do that
# (stdbuf, from GNU coreutils) is there; otherwise it just runs the command as-is.
run() {{ if have stdbuf; then stdbuf -oL -eL "$@"; else "$@"; fi; }}

section "Subdomains on record (crt.sh, a public records lookup -- no traffic to {base} itself)"
if have curl; then
  curl -sS --max-time 20 "https://crt.sh/?q=%25.{base}&output=json" 2>/dev/null \\
    | (have jq && jq -r '.[].name_value' || grep -o '"name_value":"[^"]*"' | cut -d'"' -f4) \\
    | tr 'A-Z' 'a-z' | tr ',' '\\n' | sort -u || echo "crt.sh did not answer -- skipped."
else
  echo "curl is not installed -- skipped."
fi

for T in {targets}; do
  section "Service scan: $T"
  if have nmap; then run nmap -Pn -sV -sC --top-ports 200 -T4 "$T" 2>&1; else echo "nmap is not installed -- skipped."; fi

  section "TLS/certificate check: $T"
  if have testssl.sh; then run testssl.sh --quiet --color 0 "$T:443" 2>&1
  elif have testssl; then run testssl --quiet --color 0 "$T:443" 2>&1
  else echo | openssl s_client -connect "$T:443" -servername "$T" 2>/dev/null | openssl x509 -noout -dates -subject -issuer 2>&1 || echo "Could not check the certificate."
  fi

  section "HTTP security headers: $T"
  # Whether a cookie is set, and its own flags (Secure, HttpOnly, SameSite), are a real security question; the cookie's own value is not --
  # it can be a live session token, and this report is read on screen, e-mailed and kept on the Jobs page, so it is blanked out here, at the
  # one place it is captured, rather than trusted to be handled carefully by everything that later reads this output.
  curl -sS -I --max-time 15 "https://$T/" 2>&1 | sed -E 's/^([Ss]et-[Cc]ookie: *[^=]+)=[^;]*/\\1=[value not kept]/'

  section "CORS policy: $T"
  curl -sS -I --max-time 15 -H "Origin: https://evil-test-origin.example" "https://$T/" 2>&1 | grep -i '^access-control' \\
    || echo "No Access-Control-* headers seen (a closed CORS policy, or none set)."

  section "HTTP method handling: $T"
  for M in OPTIONS TRACE PUT DELETE PATCH; do
    code=$(curl -sS -o /dev/null -w '%{{http_code}}' --max-time 10 -X "$M" "https://$T/" 2>/dev/null)
    printf '%-8s -> %s\\n' "$M" "$code"
  done

  section "WebSocket endpoints without a session: $T"
  if have websocat; then
    for P in /api/console/ws /api/portal/console/ws; do
      out=$(printf '' | timeout 8 websocat --no-close "wss://$T$P" 2>&1 | head -c 300)
      [ -z "$out" ] && out="(closed immediately, as expected without a session)"
      printf '%s -> %s\\n' "$P" "$out"
    done
  else
    echo "websocat is not installed -- skipped."
  fi

  section "Directory and endpoint guesses: $T"
  WL=""
  for W in /usr/share/seclists/Discovery/Web-Content/common.txt /usr/share/wordlists/dirb/common.txt; do
    [ -f "$W" ] && WL="$W" && break
  done
  if [ -n "$WL" ] && have gobuster; then
    run gobuster dir -u "https://$T/" -w "$WL" -t 5 -q --no-error 2>&1
  elif [ -n "$WL" ] && have ffuf; then
    run ffuf -u "https://$T/FUZZ" -w "$WL" -t 5 -rate 10 -s 2>&1
  else
    echo "No directory guesser (gobuster or ffuf) and wordlist both present -- skipped."
  fi

  section "Web scan (nikto): $T"
  if have nikto; then run nikto -h "https://$T" -Tuning x456789a0 -maxtime 10m 2>&1; else echo "nikto is not installed -- skipped."; fi

  section "Vulnerabilities and misconfigurations (nuclei): $T"
  if have nuclei; then run nuclei -u "https://$T" -tags cve,exposure,misconfiguration,default-login,tech -silent -timeout 10 2>&1
  else echo "nuclei is not installed -- skipped."; fi
done
printf '\\n=== Done ===\\n'
"""


class Jobs:
    CATALOG = [
        {"id": "prune-overlay", "name": "Clear out old file edits", "os": "any", "kind": "host",
         "about": "Removes file edits the Find files index no longer needs: ones a later edit replaced, or that are already written into "
                  "their machine. Already ran automatically every day before this page existed; this is the same thing, just visible now.",
         "default_schedule": {"freq": "daily", "time": "03:10"}, "default_enabled": True},
        {"id": "tidy-backups", "name": "Fold old backup sets", "os": "any", "kind": "host",
         "about": "Folds the oldest kept backup set into the next one once there are more than the plan keeps, so backups never fill the "
                  "disk. Already ran automatically every hour before this page existed (checking, and doing nothing most of the time); "
                  "checking once a day is just as good, since nothing about folding sets is time-sensitive.",
         "default_schedule": {"freq": "daily", "time": "03:20"}, "default_enabled": True},
        {"id": "findfiles-cleanup", "name": "Clean up the Find files index", "os": "any", "kind": "host",
         "about": "A different kind of housekeeping than Clear out old file edits above (that one is only ever about edits waiting to be "
                  "written): clears out rows left behind by a machine that no longer exists at all, and any duplicate search-index entry, "
                  "then reclaims the space. Every way a machine is removed already cleans up after itself, so this normally finds nothing -- "
                  "it is a safety net for the one thing that could leave rows behind, an interrupted removal.",
         "default_schedule": {"freq": "weekly", "weekday": 6, "time": "03:30"}, "default_enabled": True},
        {"id": "host-updates", "name": "Check for server updates", "os": "linux", "kind": "host",
         "about": "Lists which of this server's own Ubuntu packages have an update waiting. A report only -- nothing is installed.",
         "default_schedule": {"freq": "daily", "time": "04:00"}, "default_enabled": False},
        {"id": "pentest-kali", "name": "Outside-In Pen Test (Kali Linux)", "os": "linux", "kind": "ssh-vm",
         "about": "Boots the Kali Linux machine and runs a thorough, read-only recon against yado.one and its staging copy, the way a real "
                  "attacker would scope a target before trying anything: subdomains on public record, a service and version scan, TLS/"
                  "certificate check, security headers, CORS policy, HTTP method handling, WebSocket endpoints without a session, a gentle "
                  "directory and endpoint guess, and a web and vulnerability/misconfiguration scan with whichever of nikto, nuclei, gobuster "
                  "and ffuf are installed. Nothing here writes, deletes, floods or logs anyone out. E-mails a plain-English report and shuts "
                  "Kali back down afterward. Needs a one-time setup below before it can be turned on.",
         "default_schedule": {"freq": "weekly", "weekday": 6, "time": "02:00"}, "default_enabled": False},
    ]
    BY_ID = {j["id"]: j for j in CATALOG}

    def __init__(self, core, ssh=None, proc_run=subprocess.run):
        self.c = core
        self.mail = Mailer(core)
        self.ssh = ssh or _real_ssh_run
        self.proc_run = proc_run
        self._running = set()
        self._mu = threading.Lock()
        self._live = {}                                    # jid -> last few lines of output seen so far, while it runs (see _note_line)
        self._live_mu = threading.Lock()

    # ---- storage (one small JSON document per job, in the encrypted index's kv store) -------------------------------------------
    def _kv(self, jid):
        raw = self.c.index.kv_get(f"job:{jid}") if self.c.index else None
        try:
            d = json.loads(raw) if raw else None
        except ValueError:
            return None
        return d if isinstance(d, dict) else None

    def _put(self, jid, **ch):
        d = self._kv(jid) or {}
        d.update(ch)
        self.c.index.kv_set(f"job:{jid}", json.dumps(d))
        self.c.index.save()

    def _vm_exists(self, vid):
        try:
            self.c.index.vm(vid)
            return True
        except KeyError:
            return False

    def _guess_kali_vid(self):
        for vm in self.c.index.vms():
            if "kali" in (vm.get("name") or "").lower():
                return vm["id"]
        return ""

    def get(self, jid):
        if jid not in self.BY_ID:
            raise VMOSError("There is no such job.")
        spec = self.BY_ID[jid]
        d = self._kv(jid) or {}
        out = {"id": jid, "name": spec["name"], "about": spec["about"], "os": spec["os"], "kind": spec["kind"],
               "enabled": bool(d.get("enabled", spec["default_enabled"])),
               "schedule": d.get("schedule") or dict(spec["default_schedule"]),
               "schedule_text": "", "notify": d.get("notify", ""),
               "running": jid in self._running, "last_run": d.get("last_run", 0), "last_status": d.get("last_status", ""),
               "last_summary": d.get("last_summary", ""), "last_output": d.get("last_output", "")}
        out["tail"] = self._live_tail(jid) if out["running"] else []
        out["schedule_text"] = describe_schedule(out["schedule"])
        if spec["kind"] == "ssh-vm":
            out["vm_id"] = d.get("vm_id", "")
            out["vm_gone"] = bool(out["vm_id"]) and not self._vm_exists(out["vm_id"])     # the Kali machine was destroyed: the page prompts for a new one
            out["suggested_vm_id"] = self._guess_kali_vid() if (not out["vm_id"] or out["vm_gone"]) else ""
            out["ssh_user"] = d.get("ssh_user", "")
            out["ssh_port"] = d.get("ssh_port", 22)
            out["checked"] = d.get("checked")
            out["ready"] = self._ssh_ready(jid, d)
        return out

    def list(self):
        return [self.get(j["id"]) for j in self.CATALOG]

    # ---- schedule, notify address, enable/disable ---------------------------------------------------------------------------
    @staticmethod
    def _validate_schedule(s):
        s = s or {}
        freq = s.get("freq", "off")
        if freq not in ("off", "daily", "weekly", "monthly"):
            raise VMOSError("Choose off, daily, weekly or monthly.")
        if freq == "off":
            return {"freq": "off"}
        hh, mm = _parse_time(s.get("time"))
        if hh is None:
            raise VMOSError("Give a time of day (for example 03:00).")
        out = {"freq": freq, "time": f"{hh:02d}:{mm:02d}"}
        if freq == "weekly":
            wd = s.get("weekday")
            if not isinstance(wd, int) or isinstance(wd, bool) or not 0 <= wd <= 6:
                raise VMOSError("Choose which day of the week.")
            out["weekday"] = wd
        if freq == "monthly":
            d = s.get("day")
            if not isinstance(d, int) or isinstance(d, bool) or not 1 <= d <= 28:
                raise VMOSError("Choose a day of the month from 1 to 28, so it falls in every month.")
            out["day"] = d
        return out

    def set_schedule(self, jid, admin_pw, schedule, notify=None):
        """`notify=None` (the default) leaves the stored e-mail address alone -- the pen test job keeps its own in its Set up/Connection
        dialog instead, and saving its schedule here must not silently blank that out. Pass a string (even "") to set or clear it."""
        self.c.admin(admin_pw, "jobs.schedule", job=jid)
        if jid not in self.BY_ID:
            raise VMOSError("There is no such job.")
        sched = self._validate_schedule(schedule)
        ch = {"schedule": sched}
        if notify is not None:
            notify = notify.strip()
            if notify and not ADDR_RE.match(notify):
                raise VMOSError("That is not an e-mail address.")
            ch["notify"] = notify
        self._put(jid, **ch)
        self.c.audit.log("jobs.schedule", job=jid, freq=sched["freq"], notify=bool(self.get(jid)["notify"]))
        return self.get(jid)

    def set_enabled(self, jid, admin_pw, on):
        self.c.admin(admin_pw, "jobs.enable" if on else "jobs.disable", job=jid)
        if jid not in self.BY_ID:
            raise VMOSError("There is no such job.")
        if on and self.BY_ID[jid]["kind"] == "ssh-vm" and not self._ssh_ready(jid):
            raise VMOSError("Set up and check the connection first (see Set up below).")
        self._put(jid, enabled=bool(on))
        self.c.audit.log("jobs.enable" if on else "jobs.disable", job=jid)
        return self.get(jid)

    # ---- the Pen Test job's one-time setup (same shape as the Developers Terminal's own) ------------------------------------
    def ssh_key_info(self):
        k = self._ssh_key()
        return None if not k else {"public": k["public"], "fingerprint": _fingerprint(k["public"]), "created": k.get("created"),
                                    "command": self._authorize_command(k["public"]), "lib": bool(_ssh_lib())}

    def _ssh_key(self):
        d = self._kv("jobs:sshkey")
        return d if d and d.get("private") and d.get("public") else None

    @staticmethod
    def _authorize_command(pub):
        return f"mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '{KEY_OPTIONS} {pub}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"

    def make_ssh_key(self, admin_pw):
        self.c.admin(admin_pw, "jobs.ssh.key.make")
        from cryptography.hazmat.primitives import serialization as S
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        k = Ed25519PrivateKey.generate()
        pem = k.private_bytes(S.Encoding.PEM, S.PrivateFormat.OpenSSH, S.NoEncryption()).decode()
        pub = k.public_key().public_bytes(S.Encoding.OpenSSH, S.PublicFormat.OpenSSH).decode() + " " + KEY_COMMENT
        self._put("jobs:sshkey", private=pem, public=pub, created=int(time.time()))
        if self._kv("pentest-kali"):
            self._put("pentest-kali", checked=None)        # a new key means the old "it works" check no longer means anything
        self.c.audit.log("jobs.ssh.key.created", fingerprint=_fingerprint(pub))
        return self.ssh_key_info()

    def set_pentest_setup(self, admin_pw, vm_id, user, port, notify=None):
        """The pentest job's one "Set up"/Connection dialog now also carries its e-mail address, so this is the only place that job's notify
        is set (its "Edit schedule" dialog no longer offers the field). `notify=None` (the default) leaves it untouched. Changing only the
        e-mail, with the same machine/login/port as before, does not force a fresh "Check connection" -- only an actual connection-detail
        change does that, same as before this field moved in."""
        self.c.admin(admin_pw, "jobs.ssh.setup")
        vm_id = (vm_id or "").strip()
        if vm_id and not self._vm_exists(vm_id):
            raise VMOSError("That machine does not exist.")
        user = (user or "").strip()
        if not LOGIN_RE.match(user):
            raise VMOSError("The login name is the one Kali uses to sign in (for example kali), in lower case.")
        if user == "root":
            raise VMOSError("Use a normal login, not root -- the script can use sudo inside Kali if a tool needs it.")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise VMOSError("The SSH port is a number from 1 to 65535 (normally 22).")
        prior = self._kv("pentest-kali") or {}
        changed = (prior.get("vm_id") or "") != vm_id or prior.get("ssh_user") != user or prior.get("ssh_port") != port
        ch = {"vm_id": vm_id, "ssh_user": user, "ssh_port": port, "exempt_vid": vm_id}
        if changed:
            ch.update(checked=None, enabled=False)
        if notify is not None:
            notify = notify.strip()
            if notify and not ADDR_RE.match(notify):
                raise VMOSError("That is not an e-mail address.")
            ch["notify"] = notify
        self._put("pentest-kali", **ch)
        # A pen-test machine behaves like an attacker on purpose (scanning, probing), so it must be left out of SmartSecurity.
        # Keep exactly the Kali this job now uses exempt: drop the exemption this job placed on the machine it used before (never
        # one the administrator set by hand), and exempt the new one. SmartSecurity trouble must never stop setting the job up.
        smart = getattr(self.c, "smart", None)
        if smart is not None:
            old = prior.get("exempt_vid") or ""
            if old and old != vm_id:
                try: smart.exempt(old, False)
                except Exception: pass  # noqa: BLE001,E722
            if vm_id:
                try: smart.exempt(vm_id, True)
                except Exception: pass  # noqa: BLE001,E722
        self.c.audit.log("jobs.ssh.setup", vm=vm_id, user=user, port=port, notify=bool(self.get("pentest-kali")["notify"]))
        return self.get("pentest-kali")

    def _ssh_login(self, d):
        user, port = d.get("ssh_user", ""), d.get("ssh_port", 22)
        if not LOGIN_RE.match(str(user or "")):
            return None
        return {"user": user, "port": port if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535 else 22}

    def _ssh_ready(self, jid, d=None):
        d = d if d is not None else (self._kv(jid) or {})
        chk = d.get("checked")
        return bool(self._ssh_key() and d.get("vm_id") and self._ssh_login(d) and chk and chk.get("ok"))

    def _wait_ssh(self, ip, port, user, pem, timeout=180):
        end, last_err = time.time() + timeout, "could not connect"
        while time.time() < end:
            try:
                self.ssh(ip, port, user, pem, "true", 15)
                return
            except Exception as e:
                last_err = str(e)[:200]
                time.sleep(3)
        raise VMOSError(f"Kali did not answer over SSH in time ({last_err}). Check it has finished booting and that its SSH server is running.")

    def check_pentest_connection(self, admin_pw):
        self.c.admin(admin_pw, "jobs.ssh.check")
        d = self._kv("pentest-kali") or {}
        vm_id = d.get("vm_id")
        if not vm_id:
            raise VMOSError("Choose which machine is Kali first.")
        login = self._ssh_login(d)
        if not login:
            raise VMOSError("Give the login name first.")
        key = self._ssh_key()
        if not key:
            raise VMOSError("Make the connection key first.")
        if not self._vm_exists(vm_id):
            raise VMOSError("That machine no longer exists. Choose it again.")
        was_running = self.c.is_running(vm_id)
        if not was_running:
            self.c.open_vm(vm_id)
        ok, message = True, "Connected."
        try:
            ip = self.c.fw.ensure(vm_id)["ip"]
            self._wait_ssh(ip, login["port"], login["user"], key["private"])
        except Exception as e:
            ok, message = False, str(e)[:300]
        finally:
            if not was_running:
                try:
                    self.c.shutdown_active(vm_id, timeout=90)
                except VMOSError:
                    self.c.audit.log("jobs.ssh.check_shutdown_failed", vm=vm_id)
        self._put("pentest-kali", checked={"ok": ok, "at": int(time.time()), "message": message})
        self.c.audit.log("jobs.ssh.checked", ok=ok)
        if not ok:
            raise VMOSError(f"Could not connect: {message}")
        return self.get("pentest-kali")

    # ---- running a job ------------------------------------------------------------------------------------------------------
    def tick(self, now):
        """Near-instant: only checks and kicks off a thread for each job that is due -- never runs one itself, since some take minutes."""
        if not self.c.index:
            return
        for j in self.list():
            if j["enabled"] and not j["running"] and is_due(j["schedule"], now, j["last_run"]):
                self._start(j["id"])

    def run_now(self, jid, admin_pw):
        self.c.admin(admin_pw, "jobs.run", job=jid)
        if jid not in self.BY_ID:
            raise VMOSError("There is no such job.")
        if jid in self._running:
            raise VMOSError("This job is already running.")
        if self.BY_ID[jid]["kind"] == "ssh-vm" and not self._ssh_ready(jid):
            raise VMOSError("Set up and check the connection first (see Set up below).")
        self._start(jid)
        return self.get(jid)

    def _start(self, jid):
        with self._mu:
            if jid in self._running:
                return
            self._running.add(jid)
        with self._live_mu:
            self._live[jid] = []

        def go():
            t0 = time.time()
            try:
                summary, output = self._execute(jid)
                self._finish(jid, t0, "ok", summary, output)
            except Exception as e:
                self._finish(jid, t0, "error", str(e)[:300], str(e))
            finally:
                with self._mu:
                    self._running.discard(jid)
                with self._live_mu:
                    self._live.pop(jid, None)
        threading.Thread(target=go, name=f"job-{jid}", daemon=True).start()

    def _note_line(self, jid, line):
        """Remembers the last few lines of a running job's output, for the Jobs page to show as a live tail while it runs."""
        with self._live_mu:
            lines = self._live.setdefault(jid, [])
            lines.append(line[:300])
            del lines[:-3]

    def _live_tail(self, jid):
        with self._live_mu:
            return list(self._live.get(jid, []))

    def _finish(self, jid, started, status, summary, output):
        self._put(jid, last_run=started, last_status=status, last_summary=(summary or "")[:300], last_output=(output or "")[-MAX_OUTPUT:])
        self.c.audit.log("jobs.ran", job=jid, status=status, summary=(summary or "")[:200])
        j = self.get(jid)
        if j["notify"]:
            verb = "finished" if status == "ok" else "failed"
            body = f"{j['name']}\n\n{summary}\n\n{'-' * 40}\n{(output or '').strip() or '(no further detail)'}"
            attachment = None
            if jid == "pentest-kali" and output:
                try:
                    # build the PDF first: only once it exists do body and attachment change together, so a failure here
                    # can never leave the e-mail claiming a PDF is attached when none is
                    pdf_bytes = pentestreport.build_pdf(j["name"], started, list(PENTEST_TARGETS), output)
                    headline, _flags, _per_target = pentestreport.overall_summary(pentestreport.parse(output, list(PENTEST_TARGETS)))
                    body = (f"{j['name']}: {verb}.\n\n{headline}\n\n"
                            "The attached PDF has the full plain-English, target-by-target report, with the raw technical output "
                            "underneath it.")
                    attachment = ("pen-test-report.pdf", "application/pdf", pdf_bytes)
                except Exception:
                    self.c.audit.log("jobs.pentest_report_failed")  # the plain e-mail above still goes out if the PDF itself fails
            try:
                self.mail.send(j["notify"], f"Yado One \u2014 {j['name']}: {verb}", body, attachment=attachment)
            except MailError:
                pass                                        # the result is still on the Jobs page even if the e-mail could not go out

    def _execute(self, jid) -> tuple[str, str]:
        if jid == "prune-overlay":
            r = self.c._prune_overlays()
            return (f"Removed {r['rows']} old file edit(s), freeing about {r['bytes']} bytes." if r["rows"] else "Nothing needed clearing.",
                    json.dumps(r))
        if jid == "tidy-backups":
            r = self.c.tidy_backups()
            return (f"Folded {len(r['removed'])} old backup set(s)." if r["removed"] else "Nothing needed folding.", json.dumps(r))
        if jid == "findfiles-cleanup":
            r = self.c._cleanup_findfiles()
            n = sum(r.values())
            return (f"Removed {n} stale row(s) from the Find files index." if n else "Nothing stale found.", json.dumps(r))
        if jid == "host-updates":
            return self._check_host_updates()
        if jid == "pentest-kali":
            return self._run_pentest()
        raise VMOSError("There is no such job.")

    def _check_host_updates(self):
        try:
            r = self.proc_run(["apt", "list", "--upgradable"], capture_output=True, text=True, timeout=30)
        except FileNotFoundError:
            return "This server does not use apt (not a Debian/Ubuntu system) -- nothing to check.", ""
        lines = [ln for ln in (r.stdout or "").splitlines() if ln and not ln.startswith("Listing...")]
        return (f"{len(lines)} package(s) have an update waiting." if lines else "The server is up to date.", "\n".join(lines))

    def _run_pentest(self):
        d = self._kv("pentest-kali") or {}
        vm_id = d.get("vm_id") or self._guess_kali_vid()
        if not vm_id:
            raise VMOSError("Choose which machine is Kali first (see Set up below).")
        if not self._vm_exists(vm_id):
            raise VMOSError("That machine no longer exists. Choose it again (see Set up below).")
        login = self._ssh_login(d)
        key = self._ssh_key()
        if not login or not key:
            raise VMOSError("Set up and check the connection first (see Set up below).")
        prior = set(self.c.running_ids())
        was_running = vm_id in prior
        if not was_running:
            self.c.open_vm(vm_id)
        notes = []
        try:
            ip = self.c.fw.ensure(vm_id)["ip"]
            self._wait_ssh(ip, login["port"], login["user"], key["private"])
            status, out = self.ssh(ip, login["port"], login["user"], key["private"], _pentest_script(), 1800,
                                    on_line=lambda ln: self._note_line("pentest-kali", ln))
        finally:
            if not was_running:
                try:
                    self.c.shutdown_active(vm_id, timeout=90)
                except VMOSError:
                    notes.append("Kali did not shut itself down afterwards -- check it by hand.")
                    self.c.audit.log("jobs.pentest_shutdown_failed", vm=vm_id)
        put_to_sleep = [vid for vid in prior if vid != vm_id and vid not in self.c.running_ids()]
        if put_to_sleep:
            names = ", ".join(self.c.index.vm(vid)["name"] for vid in put_to_sleep if self._vm_exists(vid))
            if names:
                notes.append(f"This put {names} to sleep while it ran; it is unaffected and will resume normally next time it is opened.")
        ok = status == 0
        summary = ("Scan finished." if ok else "The connection to Kali dropped before the scan finished -- the report below holds what was collected until then. Run it again for the rest."
                   if status is None else "The scan command reported an error -- see the report below.")
        if notes:
            summary += " " + " ".join(notes)
        return summary, out
