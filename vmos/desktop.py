"""The Yado One apps for computers: a Windows installer and an Ubuntu package, made on this server, for this server.

Why this way: an app that shows the console and the user portal must only ever talk to this one server, and trust only this server's own certificate authority (the same small
authority the "Trust this server on your PC" page offers; vmos/trust.py). So the server builds the apps itself, writing into each one its own addresses, that authority and a key
that signs its update notices (the key lives in the encrypted vault, like the phone app's signer). Nothing large is kept in the repository: Electron, the program that shows the
window, is downloaded from its official address only after its SHA-256 matches the one written in vmos/desktopapp/runtime.json (vmos/desktopbuild.py).

What the open pages give (they work while the vault is locked, like /trust; they hold no secret, only what every visitor is shown anyway):
  /desktop/info              what is ready, how big, the command for Ubuntu, the certificate fingerprint
  /desktop/download/win      the Windows installer      /desktop/download/deb   the Ubuntu package
  /desktop/install.sh        the Ubuntu install command's script, made for this server and checked against its public key
  /desktop/api/latest        the signed notice an installed app asks for now and then (the update, the way the phone app gets one)
An installed app trusts the notice only if this server's key signed it, and installs only a file whose size and SHA-256 are in that notice."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from . import desktopbuild as B
from . import trust
from .vuln.store import Store

PLATFORMS = {"win": {"file": "Yado-One-Setup.exe", "label": "Windows"}, "linux": {"file": "yado.deb", "label": "Ubuntu"}}
RETRY_S, CHECK_S = 3600, 600
MIN_FREE = int(2.5 * 1024 ** 3)
SAFE_HOST = re.compile(r"^[A-Za-z0-9.\-]+(:\d{1,5})?$|^\[[0-9A-Fa-f:]+\](:\d{1,5})?$")
HIDE_NETS = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "10.77.0.0/24", "10.78.0.0/16", "224.0.0.0/4")]
RUNTIME_URL = "https://github.com/electron/electron/releases/download/"


class DesktopError(Exception):
    pass


# ---- what anyone may be told (no vault needed) ------------------------------------------------------------------------------

def read_manifest(folder) -> dict | None:
    try:
        m = json.loads((Path(folder) / "build" / "manifest.json").read_text())
    except (OSError, ValueError):
        return None
    return m if isinstance(m, dict) and isinstance(m.get("platforms"), dict) else None


def ready_file(folder, plat: str) -> tuple[Path, dict] | None:
    """The installer for this system and what the manifest says about it, only if the file is really there at the size that was signed."""
    m = read_manifest(folder)
    e = (m or {}).get("platforms", {}).get(plat)
    if not e:
        return None
    p = Path(folder) / "build" / PLATFORMS[plat]["file"]
    try:
        if p.stat().st_size != e["size"]:
            return None
    except (OSError, KeyError):
        return None
    return p, e


def _spki_pin(leaf) -> str:
    return base64.b64encode(hashlib.sha256(leaf.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()


def good_host(host: str, tls_path: str) -> str:
    """The address to put in front of the person: the one their browser used when the certificate is for it, else the first name the certificate has."""
    h = (host or "").strip()
    i = trust.info(tls_path, h) if tls_path else None
    if h and SAFE_HOST.match(h) and i and i.get("covers"):
        return h
    if i:
        first = (i["names"] or i["ips"] or [""])[0]
        port = h.rsplit(":", 1)[1] if SAFE_HOST.match(h) and h.count(":") == 1 else ""
        return first + (":" + port if port else "")
    return ""


def public_info(folder, tls_path: str, host: str = "", staging: bool = False) -> dict:
    """The answer to /desktop/info."""
    i = trust.info(tls_path, host) if tls_path else None
    out = {"https": bool(i), "fingerprint": i["fingerprint"] if i else "", "kind": i["kind"] if i else "", "platforms": {}, "building": False, "error": ""}
    if staging:                                                                                    # the Hot Staging Zone shows how it will look, with nothing behind it
        out.update(https=True, fingerprint="3F:9A:D1:07:5C:E2:88:41:BB:60:12:AF:7D:C4:09:E6:55:21:8E:3A:F0:6B:92:1D:C7:44:A8:0E:73:B9:26:5D", building=False)
        out["platforms"] = {"win": {"ready": True, "size": 21 << 20, "version": "1.0.0", "url": "/desktop/download/win"}, "linux": {"ready": True, "size": 92 << 20, "version": "1.0.0", "url": "/desktop/download/deb",
                            "command": "curl -fsSk --pinnedpubkey 'sha256//EXAMPLE=' https://" + (host or "yado.local:8443") + "/desktop/install.sh | sudo sh"}}
        return out
    m = read_manifest(folder)
    st = _state(folder)
    out["building"] = bool(st.get("building"))
    out["error"] = st.get("error", "") if not m else ""
    if m and i:
        for plat in PLATFORMS:
            r = ready_file(folder, plat)
            if r:
                p, e = r
                d = {"ready": True, "size": e["size"], "version": m.get("version", ""), "url": "/desktop/download/" + ("win" if plat == "win" else "deb")}
                if plat == "linux":
                    h = good_host(host, tls_path)
                    leaf = trust.resolve(tls_path)[0]
                    if h:
                        d["command"] = "curl -fsSk --pinnedpubkey 'sha256//" + _spki_pin(leaf) + "' https://" + h + "/desktop/install.sh | sudo sh"
                out["platforms"][plat] = d
    return out


def install_script(folder, tls_path: str, host: str) -> str | None:
    r = ready_file(folder, "linux")
    h = good_host(host, tls_path)
    res = trust.resolve(tls_path) if tls_path else None
    if not (r and h and res):
        return None
    _, e = r
    return f"""#!/bin/sh
# Yado One for Ubuntu, made by your Yado One server ({h}) for that server only. It downloads one package from the server, checks it, and installs it with apt.
# To remove it again:  sudo apt remove yado
set -eu
SERVER='https://{h}'
PIN='sha256//{_spki_pin(res[0])}'
SHA='{e["sha256"]}'
if [ "$(id -u)" -ne 0 ]; then echo "Run this with sudo (see the command on your Yado One sign-in page)." >&2; exit 1; fi
command -v curl >/dev/null 2>&1 || {{ echo "curl is needed first:  sudo apt install curl" >&2; exit 1; }}
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT; chmod 755 "$d"
echo "Downloading Yado One from $SERVER ..."
curl -fsSk --pinnedpubkey "$PIN" -o "$d/yado.deb" "$SERVER/desktop/download/deb"
echo "$SHA  $d/yado.deb" | sha256sum -c - >/dev/null || {{ echo "The download is not what your server announced. Nothing was installed." >&2; exit 1; }}
chmod 644 "$d/yado.deb"
apt-get install -y "$d/yado.deb"
echo "Yado One is installed. Open it from your applications, or run:  yado"
"""


def _state(folder) -> dict:
    try:
        return json.loads((Path(folder) / "build" / "state.json").read_text())
    except (OSError, ValueError):
        return {}


# ---- making them (needs the vault: the signing key) ----------------------------------------------------------------------------

def server_origins(leaf, port: int) -> list[str]:
    """The addresses an app may use: the names and the private-network addresses this server's certificate is for."""
    from cryptography import x509
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    names = [n.lower() for n in san.get_values_for_type(x509.DNSName) if n.lower() not in ("localhost",) and "*" not in n and re.fullmatch(r"[a-z0-9.\-]+", n.lower())]
    ips = []
    for a in san.get_values_for_type(x509.IPAddress):
        if a.version == 4 and not any(a in n for n in HIDE_NETS) and not a.is_unspecified:
            ips.append(str(a))
    return ["https://%s:%d" % (h, port) for h in (names + ips)[:8]]


class Desktop:
    def __init__(self, core, now=time.time, tls_cert: str | None = None, runner=None):
        self.c, self.now = core, now
        self.dir = Path(core.cfg.desktop_dir)
        self.tls_path = tls_cert if tls_cert is not None else os.environ.get("VMOS_TLS_CERT", "")
        self.store = Store(Path(core.cfg.vault_dir) / "desktop", core.vault.subkey("desktop"))
        self.mu = threading.Lock()
        self.busy = False
        self.runner = runner                                        # tests hand in a function that builds without the real tools
        self._checked = self._failed = 0.0

    # ---- the key that signs update notices
    def _signer(self) -> ed25519.Ed25519PrivateKey:
        doc = self.store.load("desktop", None) or {}
        if not doc.get("key"):
            k = ed25519.Ed25519PrivateKey.generate()
            doc = {"key": k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()}
            self.store.save("desktop", doc)
        return serialization.load_pem_private_key(doc["key"].encode(), None)

    def sign_key(self) -> str:
        return base64.b64encode(self._signer().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()

    # ---- what goes into the apps
    def config(self) -> dict:
        res = trust.resolve(self.tls_path) if self.tls_path else None
        if res is None:
            raise DesktopError("Yado One is not using HTTPS here, so there is no certificate for an app to trust.")
        leaf, t, kind = res
        servers = server_origins(leaf, int(getattr(self.c.cfg, "port", 8443)))
        if not servers:
            raise DesktopError("The server's certificate names no address an app could use.")
        der = lambda c: c.public_bytes(serialization.Encoding.DER)
        if kind == "ca":
            tr = {"kind": "ca", "ca": t.public_bytes(serialization.Encoding.PEM).decode(), "fp": hashlib.sha256(der(t)).hexdigest()}
        else:
            tr = {"kind": "leaf", "fp": hashlib.sha256(der(leaf)).hexdigest()}
        return {"v": 1, "name": "Yado One", "servers": servers, "trust": tr, "sign": self.sign_key()}

    def wanted(self) -> tuple[dict, str]:
        cfg = self.config()
        rt = B.runtime()
        h = hashlib.sha256(json.dumps([B.source_hash(), cfg, rt["electron"], rt["platforms"]], sort_keys=True).encode()).hexdigest()
        return cfg, h

    def up_to_date(self, h: str) -> bool:
        m = read_manifest(self.dir)
        return bool(m and m.get("input") == h and all(ready_file(self.dir, p) for p in PLATFORMS))

    def status(self) -> dict:
        return {**public_info(self.dir, self.tls_path, "", self.c.cfg.staging), "busy": self.busy}

    # ---- the work
    def tick(self):
        """Now and then (and once when the vault opens): make the apps if there are none or something they are made of changed. One build at a time, at low priority."""
        t = self.now()
        if self.busy or t - self._checked < CHECK_S or t - self._failed < RETRY_S:
            return
        self._checked = t
        try:
            cfg, h = self.wanted()
        except DesktopError as e:
            self._write_state(error=str(e))
            return
        if self.up_to_date(h):
            return
        self.busy = True
        threading.Thread(target=self._build, args=(cfg, h), name="desktop-build", daemon=True).start()

    def _write_state(self, **kw):
        try:
            p = self.dir / "build" / "state.json"
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(".tmp")
            tmp.write_text(json.dumps(kw))
            os.replace(tmp, p)
        except OSError:
            pass                                                              # only the page's note about what happened

    def _audit(self, event, **kw):
        if self.c.audit:
            self.c.audit.log(event, **kw)

    def _runtime_zip(self, plat: str, rt: dict) -> Path:
        e = rt["platforms"][plat]
        dest = self.dir / "runtime" / e["file"]
        if dest.exists() and dest.stat().st_size == e["size"] and B.sha256_file(dest) == e["sha256"]:
            return dest
        if not e["url"].startswith(RUNTIME_URL):
            raise DesktopError("runtime.json points somewhere that is not Electron's own download address")
        part = dest.with_suffix(".part")
        h = hashlib.sha256()
        got = 0
        req = urllib.request.Request(e["url"], headers={"User-Agent": "Yado-server"})
        with urllib.request.urlopen(req, timeout=60) as r, open(part, "wb") as f:
            while True:
                b = r.read(1 << 20)
                if not b:
                    break
                got += len(b)
                if got > e["size"]:
                    break
                h.update(b)
                f.write(b)
        if got != e["size"] or h.hexdigest() != e["sha256"]:
            part.unlink(missing_ok=True)
            raise DesktopError("Electron's download did not match the expected size and SHA-256, so it was thrown away.")
        os.replace(part, dest)
        return dest

    def _build(self, cfg: dict, h: str):
        t0 = self.now()
        self._write_state(building=True)
        work = self.dir / "work"
        try:
            for d in ("build", "runtime", "work"):
                (self.dir / d).mkdir(parents=True, exist_ok=True)
            try:
                os.nice(10)                                                     # this thread only: the console stays quick while it works
            except OSError:
                pass
            if shutil.disk_usage(self.dir).free < MIN_FREE:
                raise DesktopError("There is not enough free space to make the apps (about 2.5 GB is needed for a little while).")
            rt = B.runtime()
            serial = int(self.now())
            version = rt["app_version"]
            full = {**cfg, "serial": serial, "version": version, "build": h[:12]}
            made = {}
            shutil.rmtree(work, ignore_errors=True)
            for plat in PLATFORMS:
                w = work / plat                                              # each system in its own folder: what one makes is not cleared by the next
                w.mkdir(parents=True)
                out = work / PLATFORMS[plat]["file"]
                if self.runner:
                    self.runner(plat, full, out, w)
                else:
                    z = self._runtime_zip(plat, rt)
                    st = B.stage(plat, z, full, w / "stage")
                    if plat == "win":
                        B.build_windows(st, out, version)
                    else:
                        B.build_linux(st, out, "%s-%d" % (version, serial), w)
                shutil.rmtree(w, ignore_errors=True)
                made[plat] = {"size": out.stat().st_size, "sha256": B.sha256_file(out), "tmp": out}
            key = self._signer()
            entries = {}
            for plat, e in made.items():
                body = json.dumps({"v": 1, "serial": serial, "version": version, "platform": plat, "file": PLATFORMS[plat]["file"], "size": e["size"], "sha256": e["sha256"],
                                   "built": datetime.fromtimestamp(serial, timezone.utc).isoformat(timespec="seconds"), "notes": "A newer Yado One for your computer."}).encode()
                entries[plat] = {"file": PLATFORMS[plat]["file"], "size": e["size"], "sha256": e["sha256"],
                                 "notice": {"p": base64.b64encode(body).decode(), "s": base64.b64encode(key.sign(body)).decode()}}
                os.replace(e["tmp"], self.dir / "build" / PLATFORMS[plat]["file"])
            m = {"input": h, "serial": serial, "version": version, "built_at": serial, "platforms": entries}
            tmp = self.dir / "build" / "manifest.tmp"
            tmp.write_text(json.dumps(m))
            os.replace(tmp, self.dir / "build" / "manifest.json")
            self._write_state(building=False)
            keep = {e["file"] for e in rt["platforms"].values()}                  # an older Electron's zip is not kept once a newer one has been used
            for f in (self.dir / "runtime").glob("*"):
                if f.name not in keep:
                    f.unlink(missing_ok=True)
            self._audit("desktop.build", version=version, secs=round(self.now() - t0))
        except Exception as e:                                                  # whatever went wrong is shown on the page; the old apps (if any) stay
            self._failed = self.now()
            self._write_state(building=False, error=str(e)[:400])
            self._audit("desktop.build.failed", error=str(e)[:200])
        finally:
            shutil.rmtree(work, ignore_errors=True)
            self.busy = False
