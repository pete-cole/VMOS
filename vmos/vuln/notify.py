"""Telling the administrator: the words of a notification, and the two ways out of the building (e-mail and a web hook).

Both are the administrator's own choice, set with the admin password, and both can be tried with a Test button. Nothing is sent that is not in the
notification itself: names of machines, software and public CVE numbers.
"""
from __future__ import annotations

import json
import re
import smtplib
import ssl
import urllib.error
import urllib.request
from email.message import EmailMessage

from . import plan as P

HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?\Z")
MAIL_RE = re.compile(r"^[^@\s<>,;\"'\\\x00-\x1f]{1,64}@[A-Za-z0-9.\-]{1,200}\.[A-Za-z]{2,24}\Z")
SEV_WORD = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "unknown": ""}


def join_names(names: list[str]) -> str:
    names = list(names)
    if len(names) <= 1:
        return "".join(names)
    return ", ".join(names[:-1]) + " and " + names[-1]


def describe(group: dict, limit_machines=6) -> str:
    """One CVE, in the words of the request: machines A, B and C have software X version Y, and CVE Z is out for it."""
    ms = group["machines"]
    by_sw: dict[tuple, list[str]] = {}
    for m in ms:
        by_sw.setdefault((m.get("base") or m["software"], m["have"]), []).append(m["name"])
    parts = []
    for (sw, ver), names in list(by_sw.items())[:3]:
        shown = names[:limit_machines]
        more = f" (and {len(names) - len(shown)} more)" if len(names) > len(shown) else ""
        parts.append(f"{join_names(shown)}{more} {'has' if len(names) == 1 else 'have'} {sw} {ver} installed")
    fixes = sorted({m["fixed"] for m in ms if m["fixed"]})
    tail = f" Fixed in {fixes[0]}." if len(fixes) == 1 else " Fixes are available." if fixes else " No fix has been published yet."
    flags = []
    if group.get("kev"):
        flags.append("attackers are already exploiting it")
    if group.get("published_today"):
        flags.append("published in the last two days")
    head = f"{group['cve']}" + (f" — {group['title']}" if group.get("title") else "")
    return f"{head}{' (' + '; '.join(flags) + ')' if flags else ''}: " + "; ".join(parts) + "." + tail


def compose(groups: list[dict], first_run: bool, machine_count: int) -> dict | None:
    """The notification for what a check found that was not known before. groups: CVE groups, most urgent first. None when there is nothing to say."""
    if not groups:
        return None
    names = {m["name"] for g in groups for m in g["machines"]}
    kev = sum(1 for g in groups if g.get("kev"))
    crit = sum(1 for g in groups if g["sev"] == "critical")
    top = {"sev": "critical" if (kev or crit) else groups[0]["sev"]}
    n = len(groups)
    if first_run:
        title = f"First check: {n} known weakness{'es' if n != 1 else ''} on {len(names)} machine{'s' if len(names) != 1 else ''}"
    else:
        title = f"{n} new weakness{'es' if n != 1 else ''} on {len(names)} machine{'s' if len(names) != 1 else ''}"
    if kev:
        title += f", {kev} being exploited in attacks"
    lines = [describe(g) for g in groups[:8]]
    if n > 8:
        lines.append(f"…and {n - 8} more. Open Security and Vulnerabilities to see them all and fix them.")
    else:
        lines.append("Open Security and Vulnerabilities to fix them with one click.")
    return {"title": title, "body": "\n".join(lines), "sev": top["sev"], "cves": [g["cve"] for g in groups[:50]], "machines": sorted(names)[:50]}


def describe_fix(g: dict, limit_machines=4) -> str:
    """One CVE that had no fix and now has one: where it is, what the fix is, and whether Yado One can install it."""
    parts = []
    for m in g["machines"][:limit_machines]:
        how = ("Yado One can install it" if m.get("auto") else "use the update commands shown for this server" if m.get("host") else "it has to be installed by hand")
        what = f"update {m['software']} to {m['fixed']}" if m.get("fixed") else f"install KB{m['kb']}" if m.get("kb") else "install the update"
        parts.append(f"{m['name']} has {m['software']} {m['have']}: {what} ({how})")
    more = f" and {len(g['machines']) - limit_machines} more" if len(g["machines"]) > limit_machines else ""
    flag = " Attackers are already exploiting it." if g.get("kev") else ""
    head = f"{g['cve']}" + (f" — {g['title']}" if g.get("title") and g["title"] != g["cve"] else "")
    return f"{head}: a fix is now published.{flag} " + "; ".join(parts) + more + "."


def compose_fixes(groups: list[dict]) -> dict | None:
    """The reminder for weaknesses that had no fix and now have one. groups: [{cve, title, sev, kev, machines: [{vid, name, software, have, fixed, how, kb, auto}]}]."""
    if not groups:
        return None
    names = {m["name"] for g in groups for m in g["machines"]}
    vids = sorted({m["vid"] for g in groups for m in g["machines"] if m.get("auto")})
    n = len(groups)
    title = f"A fix is now available for {n} weakness{'es' if n != 1 else ''} on {len(names)} machine{'s' if len(names) != 1 else ''}"
    lines = [describe_fix(g) for g in groups[:6]]
    if n > 6:
        lines.append(f"…and {n - 6} more.")
    lines.append("Open Security and Vulnerabilities and choose “Apply the fix” to install it." if vids else "These fixes have to be installed by hand; the details are under each machine.")
    top = "critical" if any(g.get("kev") or g["sev"] == "critical" for g in groups) else groups[0]["sev"]
    return {"title": title, "body": "\n".join(lines), "sev": top, "cves": [g["cve"] for g in groups[:50]], "machines": sorted(names)[:50], "vids": vids[:50]}


# ------------------------------------------------------------------------------------------------------------ settings
def clean_email(raw: dict, old: dict | None = None) -> dict:
    old = old or {}
    raw = raw if isinstance(raw, dict) else {}
    host = str(raw.get("host", "")).strip()
    if raw.get("on") and not HOST_RE.match(host):
        raise ValueError("Enter the mail server's name, for example smtp.example.com.")
    port = raw.get("port", 587)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("The mail server's port must be a number between 1 and 65535.")
    sec = raw.get("security", "starttls")
    if sec not in ("starttls", "ssl", "none"):
        raise ValueError("Choose how to protect the connection: STARTTLS, SSL or none.")
    to = [str(x).strip() for x in (raw.get("to") or []) if str(x).strip()]
    if raw.get("on") and not to:
        raise ValueError("Enter at least one address to send the notifications to.")
    if len(to) > 10 or any(not MAIL_RE.match(a) for a in to):
        raise ValueError("One of the e-mail addresses to notify does not look right.")
    sender = str(raw.get("from", "")).strip()
    if sender and not MAIL_RE.match(sender):
        raise ValueError("The 'from' address does not look right.")
    user = str(raw.get("user", ""))[:200]
    if re.search(r"[\x00-\x1f]", user):
        raise ValueError("The mail user name contains characters that are not allowed.")
    pw = raw.get("password")
    pw = old.get("password", "") if pw in (None, "") and not raw.get("clear_password") else ("" if raw.get("clear_password") else str(pw)[:200])
    if re.search(r"[\r\n\x00]", pw):
        raise ValueError("The mail password contains characters that are not allowed.")
    if raw.get("on") and not sender:
        sender = to[0]
    return {"on": bool(raw.get("on")), "host": host, "port": port, "security": sec, "user": user, "password": pw, "from": sender, "to": to}


def clean_hook(raw: dict) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    url = str(raw.get("url", "")).strip()
    if raw.get("on") and not re.match(r"^https?://[^\s\x00-\x1f]{3,480}\Z", url):
        raise ValueError("Enter the web hook address, starting with https://")
    if url and not re.match(r"^https?://[^\s\x00-\x1f]{3,480}\Z", url):
        raise ValueError("The web hook address does not look right.")
    return {"on": bool(raw.get("on")), "url": url}


def public_email(e: dict) -> dict:
    return {**{k: v for k, v in e.items() if k != "password"}, "password_set": bool(e.get("password"))}


# --------------------------------------------------------------------------------------------------------------- sending
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Notifier:
    def __init__(self, smtp=smtplib.SMTP, smtp_ssl=smtplib.SMTP_SSL, opener=None, timeout=20):
        self.smtp, self.smtp_ssl, self.timeout = smtp, smtp_ssl, timeout
        self.opener = opener or urllib.request.build_opener(_NoRedirect)

    def email(self, cfg: dict, subject: str, body: str) -> tuple[bool, str]:
        if not cfg.get("host") or not cfg.get("to"):
            return False, "E-mail is not set up."
        msg = EmailMessage()
        msg["Subject"] = re.sub(r"[\r\n]+", " ", subject)[:200]
        msg["From"] = cfg["from"] or cfg["to"][0]
        msg["To"] = ", ".join(cfg["to"])
        msg.set_content(body)
        try:
            if cfg["security"] == "ssl":
                s = self.smtp_ssl(cfg["host"], cfg["port"], timeout=self.timeout, context=ssl.create_default_context())
            else:
                s = self.smtp(cfg["host"], cfg["port"], timeout=self.timeout)
            with s:
                if cfg["security"] == "starttls":
                    s.starttls(context=ssl.create_default_context())
                if cfg.get("user"):
                    s.login(cfg["user"], cfg.get("password", ""))
                s.send_message(msg)
            return True, f"Sent to {join_names(cfg['to'])}."
        except smtplib.SMTPAuthenticationError:
            return False, "The mail server did not accept the user name and password."
        except (smtplib.SMTPException, OSError, ssl.SSLError) as e:
            return False, f"Could not send the e-mail: {str(e)[:160] or type(e).__name__}"

    def hook(self, cfg: dict, payload: dict) -> tuple[bool, str]:
        if not cfg.get("url"):
            return False, "The web hook is not set up."
        req = urllib.request.Request(cfg["url"], data=json.dumps(payload).encode(), headers={"Content-Type": "application/json", "User-Agent": "VMOS-vulnerability-check/1.0"}, method="POST")
        try:
            with self.opener.open(req, timeout=10) as r:
                return (200 <= r.status < 300), f"The web hook answered {r.status}."
        except urllib.error.HTTPError as e:
            return False, f"The web hook answered {e.code}."
        except (urllib.error.URLError, OSError, ValueError) as e:
            return False, f"Could not reach the web hook: {str(getattr(e, 'reason', e))[:120]}"

    def deliver(self, settings: dict, note: dict) -> dict:
        """Send a notification everywhere the administrator asked for. Returns {channel: message} for what was tried."""
        out = {}
        e, h = settings.get("email") or {}, settings.get("hook") or {}
        if e.get("on"):
            ok, msg = self.email(e, f"Yado One: {note['title']}", note["body"] + "\n\n— Yado One vulnerability check")
            out["email"] = {"ok": ok, "message": msg}
        if h.get("on"):
            ok, msg = self.hook(h, {"text": f"{note['title']}\n{note['body']}", "title": note["title"], "severity": note.get("sev", "info"), "cves": note.get("cves", []), "machines": note.get("machines", [])})
            out["hook"] = {"ok": ok, "message": msg}
        return out


__all__ = ["compose", "compose_fixes", "describe", "describe_fix", "Notifier", "clean_email", "clean_hook", "public_email", "join_names", "P"]
