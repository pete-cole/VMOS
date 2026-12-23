"""Sending e-mail (the Public Preview's sign-up links). The address of the mail server and the sender are kept in the encrypted index, and the password to the mail account in the same place;
nothing here ever returns the password. One message at a time, with a time limit, over TLS: STARTTLS (port 587) or SSL (port 465). A plain, unencrypted connection is not offered."""
from __future__ import annotations

import re
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
ADDR_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.[A-Za-z]{2,24}$")
SECURITY = ("starttls", "ssl")


class MailError(Exception):
    pass


def smtp_send(cfg: dict, password: str, msg: EmailMessage):
    ctx = ssl.create_default_context()
    if cfg["security"] == "ssl":
        s = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=20, context=ctx)
    else:
        s = smtplib.SMTP(cfg["host"], cfg["port"], timeout=20)
    try:
        if cfg["security"] != "ssl":
            s.starttls(context=ctx)
        if cfg["user"]:
            s.login(cfg["user"], password)
        s.send_message(msg)
    finally:
        try:
            s.quit()
        except Exception:
            pass


class Mailer:
    def __init__(self, core, transport=smtp_send):
        self.c, self.transport = core, transport

    def _cfg(self) -> dict:
        import json
        try:
            d = json.loads(self.c.index.kv_get("mail:cfg", "") or "{}")
        except ValueError:
            d = {}
        return {"host": d.get("host", ""), "port": int(d.get("port") or 587), "security": d.get("security") if d.get("security") in SECURITY else "starttls",
                "user": d.get("user", ""), "from_addr": d.get("from_addr", ""), "from_name": d.get("from_name", "Yado One")}

    def public(self) -> dict:
        """What the Developers page may see: everything but the password."""
        d = self._cfg()
        d["has_password"] = bool(self.c.index.kv_get("mail:pw", ""))
        d["ready"] = self.ready()
        return d

    def ready(self) -> bool:
        d = self._cfg()
        return bool(d["host"] and ADDR_RE.match(d["from_addr"]))

    def save(self, host: str, port: int, security: str, user: str, password: str | None, from_addr: str, from_name: str):
        host, user, from_addr = (host or "").strip(), (user or "").strip(), (from_addr or "").strip()
        from_name = " ".join((from_name or "Yado One").split())[:60] or "Yado One"
        if not HOST_RE.match(host):
            raise MailError("The mail server name is not a valid address.")
        if not 1 <= int(port) <= 65535:
            raise MailError("The port is a number from 1 to 65535.")
        if security not in SECURITY:
            raise MailError("Choose STARTTLS (port 587) or SSL (port 465).")
        if not ADDR_RE.match(from_addr):
            raise MailError("The sender is not a valid e-mail address.")
        if any(c in user for c in "\r\n\x00"):
            raise MailError("The user name has characters that are not allowed.")
        import json
        self.c.index.kv_set("mail:cfg", json.dumps({"host": host, "port": int(port), "security": security, "user": user, "from_addr": from_addr, "from_name": from_name}))
        if password:                                          # empty means: keep the one saved
            self.c.index.kv_set("mail:pw", password)
        self.c.index.save()

    def send(self, to: str, subject: str, text: str, attachment: tuple[str, str, bytes] | None = None):
        """attachment, if given, is (filename, mime type e.g. "application/pdf", the file's bytes)."""
        cfg = self._cfg()
        if not self.ready():
            raise MailError("Mail is not set up yet.")
        if not ADDR_RE.match(to or ""):
            raise MailError("That is not an e-mail address.")
        msg = EmailMessage()
        msg["From"] = f'{cfg["from_name"]} <{cfg["from_addr"]}>'
        msg["To"], msg["Subject"], msg["Date"] = to, subject, formatdate(localtime=False)
        msg["Message-ID"] = make_msgid(domain=cfg["from_addr"].split("@")[1])
        msg["Auto-Submitted"] = "auto-generated"
        msg.set_content(text)
        if attachment:
            filename, mime_type, data = attachment
            maintype, _, subtype = mime_type.partition("/")
            msg.add_attachment(data, maintype=maintype, subtype=subtype or "octet-stream", filename=filename)
        try:
            self.transport(cfg, self.c.index.kv_get("mail:pw", "") or "", msg)
        except MailError:
            raise
        except Exception as e:                                # the reason in plain words, never the password
            raise MailError(f"The mail server did not take the message ({type(e).__name__}).") from None
