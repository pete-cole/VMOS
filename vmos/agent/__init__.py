"""The check-in programs that run on computers outside VMOS (see health.py), one per kind of computer, as templates with a few values filled in when an administrator makes a one-time code.

  windows  PowerShell 5.1 (as it comes with Windows 10, 11 and Server): registry, Windows Update, Defender, firewall
  linux    Python 3 (Debian, Ubuntu, Fedora, RHEL and similar): dpkg or rpm, apt or dnf, ufw or firewalld
  mac      bash and curl (as they come with macOS): softwareupdate, the application firewall

Each talks only to the VMOS server, over a connection checked against the server's own certificate (the pin), and each can do only the fixed things in health.DIRECTIVES.
"""
from __future__ import annotations

import base64
import hashlib
import re
import ssl
from pathlib import Path

VERSION = 1
HERE = Path(__file__).resolve().parent
FILES = {"windows": ("windows.ps1.tpl", "vmos-health.ps1"), "linux": ("linux.py.tpl", "vmos-health.py"), "mac": ("mac.sh.tpl", "vmos-health.sh")}
URL_RE = re.compile(r"^https?://[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:\d{1,5})?\Z")
CODE_RE = re.compile(r"^[A-Z0-9]{4}(-[A-Z0-9]{4}){3}\Z")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}\Z")                       # the domain (bulk) enrolment secret: what secrets.token_urlsafe makes
PIN_RE = re.compile(r"^[0-9A-Fa-f]{64}\Z")


def pins(cert_path) -> dict:
    """The two pins of a certificate file: the SHA-256 of the certificate (PowerShell and Python check it) and the public-key pin curl uses. {} if there is no certificate."""
    try:
        pem = Path(cert_path).read_text()
        der = ssl.PEM_cert_to_DER_cert(re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S).group(0))
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        spki = x509.load_der_x509_certificate(der).public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    except (OSError, AttributeError, ValueError, TypeError):
        return {}
    return {"sha256": hashlib.sha256(der).hexdigest().upper(), "spki": "sha256//" + base64.b64encode(hashlib.sha256(spki).digest()).decode()}


def render(kind: str, url: str, code: str, pin: dict | None) -> str:
    """The program for one computer. url and code are checked first: they go into a program that will run with full rights."""
    if kind not in FILES:
        raise ValueError("Unknown kind of computer.")
    if not URL_RE.match(url or "") or not CODE_RE.match(code or ""):
        raise ValueError("The address or the code is not valid.")
    pin = pin or {}
    text = (HERE / FILES[kind][0]).read_text()
    for k, v in (("@@VERSION@@", str(VERSION)), ("@@URL@@", url), ("@@CODE@@", code), ("@@PIN_SHA256@@", pin.get("sha256", "")), ("@@PIN_SPKI@@", pin.get("spki", ""))):
        text = text.replace(k, v)
    return text


PS_PIN = ("Add-Type 'using System.Net;using System.Security.Cryptography;public class VP{public static void On(string f){ServicePointManager.ServerCertificateValidationCallback=(s,c,h,e)=>"
          "System.BitConverter.ToString(SHA256.Create().ComputeHash(c.GetRawCertData())).Replace(\"-\",\"\").Equals(f,System.StringComparison.OrdinalIgnoreCase);}}'; ")


def commands(kind: str, url: str, code: str, pin: dict | None) -> dict:
    """What the administrator types on the computer: download the program (checked against the server's certificate), then run it. {steps: [{title, text, code}], file}"""
    pin = pin or {}
    fname = FILES[kind][1]
    u = f"{url}/agent/script/{kind}/{code}"
    if kind == "windows":
        fp = pin.get("sha256", "")
        get = (PS_PIN + f"[VP]::On('{fp}'); " if fp else "") + "[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; " + f"Invoke-WebRequest -UseBasicParsing '{u}' -OutFile \"$env:TEMP\\{fname}\""
        run = f"powershell -NoProfile -ExecutionPolicy Bypass -File \"$env:TEMP\\{fname}\""
        where = "Open PowerShell as Administrator (right-click Start, then Windows PowerShell (Admin) or Terminal (Admin))."
    else:
        pinned = f" -k --pinnedpubkey '{pin['spki']}'" if pin.get("spki") else ""
        get = f"curl -fsS{pinned} -o /tmp/{fname} '{u}'"
        run = f"sudo {'python3' if kind == 'linux' else 'bash'} /tmp/{fname}"
        where = "Open a terminal on the computer." if kind == "linux" else "Open Terminal on the Mac, signed in as an administrator."
    note = " by its certificate." if pin else ". The server has no certificate, so this is not checked: use it only on a network you trust."
    return {"file": fname, "steps": [
        {"title": "Open a window", "text": where, "code": ""},
        {"title": "Download the program", "text": "This fetches the program from your VMOS server and checks that it really is your server" + note, "code": get},
        {"title": "Run it", "text": "It enrols this computer with the one-time code (the code works once and stops working after a day), then checks in by itself from then on.", "code": run}]}


def gpo_deploy_script(url: str, pin: str, domain: str) -> str:
    """The Windows computer-startup script an administrator deploys by Group Policy to install the check-in program on many
    pre-existing domain computers. It enrols each one with the domain (bulk) secret, and does nothing on a computer that
    already has the program. url, pin and the secret are checked first: this runs as SYSTEM on every domain computer."""
    if not URL_RE.match(url or ""):
        raise ValueError("The server address is not valid.")
    if pin and not PIN_RE.match(pin):
        raise ValueError("The certificate pin is not valid.")
    if not DOMAIN_RE.match(domain or ""):
        raise ValueError("The domain enrolment secret is not valid.")
    text = (HERE / "gpo-deploy.ps1.tpl").read_text()
    for k, v in (("@@URL@@", url), ("@@PIN_SHA256@@", pin or ""), ("@@DOMAIN@@", domain), ("@@PS_PIN@@", PS_PIN)):
        text = text.replace(k, v)
    return text


def domain_deploy(kind: str, url: str, pins: dict | None, domain: str) -> dict:
    """A one-computer installer that uses the domain (bulk) secret instead of a per-computer code, so the same file works on
    every computer and every time, and can repair a broken install (it skips a computer that already has the program, unless
    forced). Reaches the server on its local-network address, where the pinned certificate matches. {kind, filename, run, script}."""
    pins = pins or {}
    if kind == "windows":
        return {"kind": "windows", "filename": "Yado-One-health-deploy.ps1",
                "run": "powershell -ExecutionPolicy Bypass -File .\\Yado-One-health-deploy.ps1", "repair": "add  -Force  to repair",
                "script": gpo_deploy_script(url, pins.get("sha256", ""), domain)}
    if kind not in ("linux", "mac"):
        raise ValueError("Unknown kind of computer.")
    if not URL_RE.match(url or ""):
        raise ValueError("The server address is not valid.")
    if not DOMAIN_RE.match(domain or ""):
        raise ValueError("The domain enrolment secret is not valid.")
    fname = "vmos-health-install.sh"
    text = (HERE / "domain-deploy.sh.tpl").read_text()
    for k, v in (("@@URL@@", url), ("@@PIN_SHA256@@", pins.get("sha256", "")), ("@@PIN_SPKI@@", pins.get("spki", "")), ("@@DOMAIN@@", domain), ("@@KIND@@", kind), ("@@FILE@@", fname)):
        text = text.replace(k, v)
    return {"kind": kind, "filename": fname, "run": f"sudo sh ./{fname}", "repair": f"sudo sh ./{fname} force", "script": text}
