"""The certificate VMOS presents over HTTPS, for the person who wants their browser to stop warning about it.

The certificates were made on this server (deploy/cert.sh), so no browser knows them. The page  /trust  (served without signing in, also while the vault is locked) gives the file to trust,
its fingerprint, and the steps to tell a Windows PC once. Only certificates are ever read: never a key.

What is made, and why it is shaped this way:
  ca.pem        a small certificate authority of this server (pathlen 0). Its key is readable by root only. This is the file a PC trusts.
  cert.pem      the server's own certificate, signed by it, naming this computer and its addresses. This is what VMOS presents and what the phone app checks by fingerprint.
Chrome and Edge do not accept a plain self-signed certificate as a trusted root unless it is an authority, and an authority whose key sits where the web server can read it could sign for
any website if the key leaked. So the key that signs stays with root, and the key the web server holds can only be a server's.

A server certificate from an older installer is its own authority (CA:TRUE, key readable by the service). The page says so and does not push it: it shows how to replace it."""
from __future__ import annotations

import hashlib
import html
import ipaddress
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

FILE_NAME = "vmos-trust.cer"
LIVE_CERT = "/etc/vmos/tls/cert.pem"
LIVE_CA = "/etc/vmos/tls/ca.pem"
NEW = "cd ~/VMOS &amp;&amp; sudo ./deploy/install.sh --lan --new-cert"


def load(path) -> x509.Certificate | None:
    """The first certificate in the file, or None when there is no file or it holds none."""
    try:
        return x509.load_pem_x509_certificate(Path(path).read_bytes())
    except (OSError, ValueError, TypeError):
        return None


def _der(c: x509.Certificate) -> bytes:
    return c.public_bytes(serialization.Encoding.DER)


def _end(c) -> datetime:
    return getattr(c, "not_valid_after_utc", None) or c.not_valid_after.replace(tzinfo=timezone.utc)


def _is_ca(c) -> bool:
    try:
        return bool(c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def _colon(hexs: str) -> str:
    return ":".join(hexs[i:i + 2] for i in range(0, len(hexs), 2))


def host_of(header: str) -> str:
    """The name or address in a Host header, without the port: 'ubuntu.mshome.net:8443' -> 'ubuntu.mshome.net', '[::1]:8443' -> '::1'."""
    h = (header or "").strip().lower()
    if h.startswith("["):
        return h[1:].split("]", 1)[0]
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def resolve(path):
    """(the server certificate, the certificate a PC should trust, kind), or None. The authority next to the server certificate is the one to trust when it really signed it; otherwise the
    server certificate itself is (kind 'old' when it is an authority too, 'none' when it is not one, which Chrome and Edge will not accept as trusted)."""
    leaf = load(path)
    if leaf is None:
        return None
    ca = load(Path(path).with_name("ca.pem"))
    if ca is not None and _is_ca(ca):
        try:
            leaf.verify_directly_issued_by(ca)
            return leaf, ca, "ca"
        except Exception:
            pass
    return leaf, leaf, "old" if _is_ca(leaf) else "none"


def der(path) -> bytes | None:
    r = resolve(path)
    return _der(r[1]) if r else None


def info(path, host: str = "", now: datetime | None = None) -> dict | None:
    """What a person needs to know; None when VMOS has no certificate (no HTTPS).
    kind: 'ca' (the normal arrangement: trust the authority), 'old' (the server certificate is its own authority: an older installer) or 'none' (see resolve)."""
    r = resolve(path)
    if r is None:
        return None
    leaf, t, kind = r
    digest = hashlib.sha256(_der(t)).hexdigest().upper()
    names, ips = [], []
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [n.lower() for n in san.get_values_for_type(x509.DNSName)]
        ips = [str(a) for a in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    cn = t.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    now = now or datetime.now(timezone.utc)
    end = _end(leaf)
    h = host_of(host)
    covers = None
    if h:
        try:
            covers = ipaddress.ip_address(h) in {ipaddress.ip_address(i) for i in ips}
        except ValueError:
            covers = any(n == h or (n.startswith("*.") and "." in h and h.split(".", 1)[1] == n[2:]) for n in names)
    return {"kind": kind, "fingerprint": _colon(digest), "hex": digest, "subject": cn[0].value if cn else "", "server_fingerprint": _colon(hashlib.sha256(_der(leaf)).hexdigest().upper()),
            "names": names, "ips": ips, "expires": end.date().isoformat(), "days_left": (end - now).days, "covers": covers, "host": h}


def powershell(hexfp: str, store: str = "CurrentUser") -> str:
    """The Windows commands: check the downloaded file is the certificate whose fingerprint is shown here, then trust it."""
    return ("$f = Join-Path $env:USERPROFILE \"Downloads\\" + FILE_NAME + "\"\n"
            "if ((Get-FileHash $f -Algorithm SHA256).Hash -ne '" + hexfp + "') { throw 'This file is not the certificate shown on the Yado One page.' }\n"
            "Import-Certificate -FilePath $f -CertStoreLocation Cert:\\" + store + "\\Root")


_CSS = ("main.trust{max-width:780px;margin:0 auto;padding:28px 18px 60px;display:grid;gap:16px}main.trust h1{font:600 28px/1.2 var(--display)}"
        "main.trust pre{background:var(--bg2);border:1px solid var(--line);border-radius:12px;padding:12px 14px;overflow:auto;font:13px/1.5 var(--mono);white-space:pre-wrap;word-break:break-all;margin:8px 0}"
        "main.trust .note{border-radius:14px;padding:12px 14px;border:1px solid var(--line);background:var(--surface2)}"
        "main.trust .note.warn{border-color:#c9922e;background:color-mix(in srgb,#c9922e 14%,transparent)}main.trust ol{margin:8px 0 0 20px;display:grid;gap:6px}"
        "main.trust h2{font:600 18px/1.3 var(--display);margin-bottom:6px}main.trust .btnrow{display:flex;gap:10px;flex-wrap:wrap;margin:10px 0 4px}main.trust details>summary{cursor:pointer;font-weight:600}"
        "main.trust .card p+p{margin-top:8px}")


def _e(x) -> str:
    return html.escape(str(x), quote=True)


def _steps(i: dict) -> str:
    """The download, its fingerprint, and the Windows steps."""
    what = ("This is the small certificate authority Yado One made on this server (<code>" + _e(i["subject"]) + "</code>). It stands behind the server's certificate; its key stays on the server, "
            "where only the administrator account (root) can use it." if i["kind"] == "ca" else
            "This is the server's own certificate (<code>" + _e(i["subject"]) + "</code>).")
    ps = powershell(i["hex"])
    return ("<div class=\"card\"><h2>1. Download the certificate</h2>"
            f"<div class=\"btnrow\"><a class=\"btn primary\" href=\"/trust/{FILE_NAME}\" download>Download {FILE_NAME}</a></div><p>{what}</p>"
            "<p>Check that its fingerprint is this one. The installer printed it, or on the server run "
            f"<code>openssl x509 -in {LIVE_CA if i['kind'] == 'ca' else LIVE_CERT} -noout -fingerprint -sha256</code></p>"
            f"<pre>{_e(i['fingerprint'])}</pre>"
            "<p class=\"muted\">It vouches for: " + ", ".join(f"<code>{_e(n)}</code>" for n in i["names"] + i["ips"]) + ". The server's certificate is valid until " + _e(i["expires"]) + ".</p></div>"
            "<div class=\"card\"><h2>2. Tell Windows to trust it</h2><p><b>Quickest.</b> Open PowerShell (no administrator needed) and paste this. It checks that the downloaded file is the certificate "
            "above, then trusts it for you. Windows asks you to confirm: choose <b>Yes</b>.</p>"
            f"<pre id=\"ps\">{_e(ps)}</pre><div class=\"btnrow\"><button class=\"btn\" type=\"button\" data-copy=\"ps\">Copy</button></div>"
            "<p class=\"muted\">For every user of this PC, run PowerShell as administrator and change <code>CurrentUser</code> to <code>LocalMachine</code>.</p>"
            "<p><b>Or with the mouse.</b></p><ol><li>Double-click the downloaded file, then <b>Install Certificate…</b></li><li>Choose <b>Current User</b> and <b>Next</b>.</li>"
            "<li>Choose <b>Place all certificates in the following store</b>, <b>Browse…</b>, pick <b>Trusted Root Certification Authorities</b>, then <b>Next</b> and <b>Finish</b>.</li>"
            "<li>Confirm with <b>Yes</b>.</li></ol><p>Then close every browser window and open Yado One again. Chrome and Edge now show the padlock.</p>"
            "<p class=\"muted\">Firefox keeps its own list. Either choose Advanced, then Accept the Risk once, or open <code>about:config</code> and set "
            "<code>security.enterprise_roots.enabled</code> to <code>true</code> to use the Windows list.</p></div>"
            "<div class=\"card\"><h2>What this does, and how to undo it</h2><p>This PC then accepts certificates from this server's authority. The installer makes exactly one with it: "
            "this server's, for the names above. To undo it, press Windows+R, type <code>certmgr.msc</code>, open <b>Trusted Root Certification Authorities</b> then <b>Certificates</b>, "
            "find <code>" + _e(i["subject"]) + "</code>, and delete it.</p>"
            "<p class=\"muted\">The Yado One phone app does not use this: it checks the server's own certificate by its fingerprint.</p></div>")


def page(i: dict | None) -> str:
    """The page, as plain HTML (no script needed to read it; trust.js only adds the Copy buttons)."""
    head = ("<!doctype html><html lang=\"en\" data-theme=\"dark\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>Trust this server - Yado One</title><meta name=\"color-scheme\" content=\"dark light\"><link rel=\"stylesheet\" href=\"/static/css/app.css\">"
            "<style>" + _CSS + "</style><script src=\"/static/js/theme.js\"></script><script src=\"/static/js/trust.js\" defer></script></head><body><main class=\"trust\">"
            "<p><a href=\"/\">&larr; Back to Yado One</a></p><h1>Trust this server on your PC</h1>")
    tail = "</main></body></html>"
    if i is None:
        return head + ("<div class=\"card\"><p>Yado One is not using HTTPS here, so there is no certificate to trust. It is set to be opened from this computer only.</p>"
                       "<p class=\"muted\">To open Yado One from other computers over HTTPS, run  <code>sudo ./deploy/install.sh --lan</code>  in the Yado One folder on the server.</p></div>") + tail
    out = [head, "<p class=\"muted\">Your browser warns about this page because Yado One made its own HTTPS certificate on this server, instead of buying one from a company your browser knows. "
           "Tell this PC once that the certificate is yours, and the warning goes away. Your passwords are encrypted either way: the warning is about <i>who</i> you are talking to.</p>"]
    if i["covers"] is False:
        extra = _e(i["host"])
        out.append(f"<div class=\"note warn\"><b>You opened Yado One as <code>{extra}</code>, and this certificate does not list that name.</b> The warning would stay even after you trust it. "
                   "Open Yado One with one of the names listed below, or add this one when making a new server certificate: "
                   f"<pre>cd ~/VMOS &amp;&amp; sudo VMOS_CERT_NAMES=\"{extra}\" ./deploy/install.sh --lan --new-cert</pre></div>")
    if i["days_left"] < 0:
        out.append("<div class=\"note warn\"><b>The server's certificate has expired</b> (" + _e(i["expires"]) + "). Make a new one on the server: <pre>" + NEW + "</pre>"
                   "PCs that already trust this server keep trusting it. Phones paired earlier must be paired again.</div>")
    elif i["days_left"] < 30:
        out.append("<div class=\"note\">The server's certificate runs out on " + _e(i["expires"]) + " (" + str(i["days_left"]) + " days). Make a new one before then: <code>sudo ./deploy/install.sh --lan --new-cert</code>. "
                   "PCs that already trust this server keep trusting it. Phones paired earlier must be paired again.</div>")
    if i["kind"] == "ca":
        out.append(_steps(i))
    elif i["kind"] == "old":
        out.append("<div class=\"note warn\"><b>Not recommended: this certificate comes from an older installer.</b> It is its own certificate authority, and its key sits where the web server can read it. "
                   "A PC that trusted it would trust anything signed with that key, for any website. Make a new one first, on the server: <pre>" + NEW + "</pre>"
                   "Phones paired earlier must be paired again afterwards, because the phone app checks the server certificate's fingerprint.</div>"
                   "<details class=\"card\"><summary>I understand, show me the steps for this certificate anyway</summary><div style=\"display:grid;gap:16px;margin-top:14px\">" + _steps(i) + "</div></details>")
    else:
        out.append("<div class=\"note warn\"><b>Chrome and Edge will not accept this certificate as trusted, even if it is imported.</b> It is self-signed but not an authority. Make a new one on the server: <pre>"
                   + NEW + "</pre>Phones paired earlier must be paired again afterwards.</div>")
    out.append(tail)
    return "".join(out)
