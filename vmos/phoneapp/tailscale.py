"""Tailscale, as VMOS uses it: sign this server in to the administrator's Tailscale account, and see which devices are on that network.

VMOS never sees a Tailscale password. Signing in means opening an address that Tailscale itself gives out ("To authenticate, visit ...") in the administrator's own
browser, where Tailscale offers Google, Apple, Microsoft or GitHub sign-in. Or the administrator pastes an auth key made in their Tailscale account.

Everything goes through the `tailscale` command, which talks to the tailscaled service of the same computer. The command may only change things if the VMOS user is
Tailscale's "operator": one line, run once by the administrator (shown on the page when it is needed: `sudo tailscale set --operator=<the account VMOS runs as>`).
"""
from __future__ import annotations

import getpass
import ipaddress
import json
import re
import shutil
import subprocess
import threading
import time

def _me() -> str:
    try:
        return re.sub(r"[^A-Za-z0-9_.-]", "", getpass.getuser()) or "vmos"
    except Exception:
        return "vmos"


INSTALL_CMD = "curl -fsSL https://tailscale.com/install.sh | sh"
INSTALLER_CMD = "sudo ./deploy/install.sh --lan"          # the VMOS installer, run in the VMOS folder: installs Tailscale, lets VMOS control it, sets up HTTPS and the listening address
URL_RE = re.compile(r"https://[^\s\"'<>]{8,300}")
KEY_RE = re.compile(r"^tskey-[A-Za-z0-9_-]{8,200}\Z")
HOST_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}\Z")
TAILNET = ipaddress.ip_network("100.64.0.0/10")


def _real_run(argv, timeout=10):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except FileNotFoundError:
        return 127, "", "tailscale is not installed"
    except subprocess.TimeoutExpired:
        return 124, "", "tailscale did not answer in time"


def _real_spawn(argv):
    return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, stdin=subprocess.DEVNULL)


def tailnet_v4(ips) -> str:
    for i in ips or []:
        try:
            a = ipaddress.ip_address(str(i))
        except ValueError:
            continue
        if a.version == 4 and a in TAILNET:
            return str(a)
    return ""


class Tailscale:
    def __init__(self, run=_real_run, spawn=_real_spawn, which=shutil.which, now=time.time, user: str | None = None):
        self.run, self.spawn, self.which, self.now = run, spawn, which, now
        self.user = user or _me()                      # the account VMOS runs as: Tailscale must let it be the "operator", or every command here is refused
        self.operator_cmd = f"sudo tailscale set --operator={self.user}"
        self.mu = threading.Lock()
        self._proc = None
        self._out = ""
        self._began = 0.0

    # ---- reading
    def installed(self) -> bool:
        return bool(self.which("tailscale"))

    def status(self) -> dict:
        """What the page shows. state: missing | stopped | needs-login | needs-approval | running | no-access | error."""
        out = {"installed": self.installed(), "state": "missing", "message": "", "auth_url": "", "account": "", "tailnet": "", "me": None, "peers": [], "operator_cmd": self.operator_cmd, "install_cmd": INSTALL_CMD, "installer_cmd": INSTALLER_CMD}
        if not out["installed"]:
            out["message"] = "Tailscale is not installed on this server."
            return out
        rc, txt, err = self.run(["tailscale", "status", "--json"], 10)
        try:
            j = json.loads(txt) if txt.strip().startswith("{") else None
        except ValueError:
            j = None
        if j is None:
            low = (err + txt).lower()
            if "access denied" in low or "permission" in low:
                out["state"], out["message"] = "no-access", "VMOS is not allowed to control Tailscale yet."
            elif "doesn't appear to be running" in low or "failed to connect" in low or "no such file" in low or "connection refused" in low:
                out["state"], out["message"] = "stopped", "The Tailscale service is not running on this server (sudo systemctl enable --now tailscaled)."
            else:
                out["state"], out["message"] = "error", (err or txt).strip()[:200] or "Tailscale did not answer."
            out["auth_url"] = self._url()
            return out
        be = str(j.get("BackendState") or "")
        out["state"] = {"Running": "running", "NeedsLogin": "needs-login", "NeedsMachineAuth": "needs-approval", "Stopped": "stopped", "Starting": "stopped", "NoState": "stopped"}.get(be, "error")
        out["message"] = {"running": "Connected to your Tailscale network.", "needs-login": "Not signed in to Tailscale yet.", "needs-approval": "Waiting for you to approve this server in the Tailscale admin console.",
                          "stopped": "Tailscale is switched off on this server."}.get(out["state"], f"Tailscale reports: {be}")
        auth = str(j.get("AuthURL") or "") or self._url()
        out["auth_url"] = auth if auth.startswith("https://") else ""
        users = j.get("User") or {}
        me = j.get("Self") or {}
        if me:
            out["me"] = {"name": str(me.get("HostName") or ""), "dns": str(me.get("DNSName") or "").rstrip("."), "ips": [str(i) for i in me.get("TailscaleIPs") or []], "ip4": tailnet_v4(me.get("TailscaleIPs")), "user": str(me.get("UserID") or "")}
            out["account"] = str((users.get(str(me.get("UserID"))) or {}).get("LoginName") or "")
        out["tailnet"] = str((j.get("CurrentTailnet") or {}).get("Name") or "")
        for p in (j.get("Peer") or {}).values():
            out["peers"].append({"name": str(p.get("HostName") or ""), "dns": str(p.get("DNSName") or "").rstrip("."), "ips": [str(i) for i in p.get("TailscaleIPs") or []], "ip4": tailnet_v4(p.get("TailscaleIPs")),
                                 "os": str(p.get("OS") or ""), "online": bool(p.get("Online")), "user": str(p.get("UserID") or ""), "account": str((users.get(str(p.get("UserID"))) or {}).get("LoginName") or "")})
        out["peers"].sort(key=lambda p: (not p["online"], p["name"]))
        return out

    def _url(self) -> str:
        with self.mu:
            if self._proc and self.now() - self._began < 900:
                m = URL_RE.search(self._out)
                return m.group(0) if m else ""
        return ""

    # ---- changing
    def _stop_login(self):
        p = self._proc
        self._proc = None
        if p and p.poll() is None:
            try:
                p.terminate()
            except OSError:
                pass

    def _watch(self, proc):
        for line in proc.stdout:
            with self.mu:
                if proc is self._proc:
                    self._out = (self._out + line)[-4000:]

    def login(self, hostname: str = "vmos") -> dict:
        """Start signing in. The address to open appears in status()['auth_url'] within a few seconds."""
        if not self.installed():
            return {"ok": False, "error": "Tailscale is not installed on this server."}
        host = hostname if HOST_RE.match(hostname or "") else "vmos"
        with self.mu:
            self._stop_login()
            self._out, self._began = "", self.now()
            try:
                self._proc = self.spawn(["tailscale", "up", "--reset", "--accept-dns=false", f"--operator={self.user}", f"--hostname={host}"])
            except OSError as e:
                return {"ok": False, "error": f"Could not start Tailscale: {e}"}
            threading.Thread(target=self._watch, args=(self._proc,), daemon=True).start()
        return {"ok": True}

    def login_key(self, key: str, hostname: str = "vmos") -> dict:
        """Sign in with an auth key made in the Tailscale account (Settings, Keys). The key is used once and not kept."""
        if not KEY_RE.match(key or ""):
            return {"ok": False, "error": "That is not a Tailscale auth key (it starts with tskey-)."}
        host = hostname if HOST_RE.match(hostname or "") else "vmos"
        rc, out, err = self.run(["tailscale", "up", "--reset", "--accept-dns=false", f"--operator={self.user}", f"--hostname={host}", f"--auth-key={key}"], 60)
        if rc:
            return {"ok": False, "error": self._plain((err or out).replace(key, "tskey-…"))}
        return {"ok": True}

    def logout(self) -> dict:
        with self.mu:
            self._stop_login()
        rc, out, err = self.run(["tailscale", "logout"], 20)
        return {"ok": True} if not rc else {"ok": False, "error": self._plain(err or out)}

    def _plain(self, text: str) -> str:
        low = text.lower()
        if "access denied" in low or "operator" in low:
            return f"VMOS is not allowed to control Tailscale. Run this once on the server: {self.operator_cmd}"
        return (text.strip().splitlines() or ["Tailscale refused."])[-1][:200]
