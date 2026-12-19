"""The cloud hub: a small program on a cloud machine (for example an Ubuntu ARM instance in Oracle Cloud) that phones reach with the "Connect to Yado One VPN" app, and that VMOS reaches back
into, so no port has to be opened on the network VMOS lives in.

The hub is an UNTRUSTED relay (hub/vmos_relay.py). It passes encrypted WireGuard packets between a phone and VMOS and holds no key that could open one: the tunnel is between the phone
and VMOS, and VMOS alone decides who gets in. Someone who took over the hub could cut the connection and see that packets flow; they could not read them, change them or enter VMOS.
This module is VMOS's half of the arrangement:

  * how VMOS talks to the hub: over SSH, with a key made here (kept in the encrypted index, written to a private file in RAM for the seconds a command needs it), to a login on the
    hub that can run exactly one command (hub/vmos_hub_ctl.py). The hub's SSH identity is pinned: VMOS shows its fingerprint, the administrator compares it with what the installer
    on the hub printed, and only then is it trusted. If it ever changes, VMOS refuses to talk to whatever answered.
  * what VMOS tells the hub: public keys only (which phone keys belong to which lane), and "I am here" every two minutes, which is how the hub knows which Internet address may speak for
    VMOS. It never sends a private key, a pre-shared key or anything that was inside a tunnel.
  * the self-test: a made-up phone and a made-up VMOS (random keys, used once) send WireGuard-shaped packets through the hub's real UDP ports and check they come out the other side. It
    tells apart "the hub is fine" from "the cloud network rule or the hub's firewall is blocking UDP".
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from . import hubproto as P
from .core import VMOSError

KV = "hub:conf"
KV_LANES = "hub:lanes"
BEAT_S = 120                 # "I am here", to the hub
RECONCILE_EVERY = 5          # every fifth beat the lanes the hub has are compared with the lanes VMOS wants (a reinstalled hub starts empty)
CHECK_GAP_S = 8              # a person pressing the test button twice
SSH_USER = "vmoshub"
REPO_URL = "https://github.com/pete-cole/VMOS"
HOST_RE = re.compile(r"^(?=.{1,253}\Z)(?!-)([A-Za-z0-9-]{1,63}(?<!-)\.)*[A-Za-z0-9-]{1,63}(?<!-)\Z")


class HubError(VMOSError):
    """A problem in words that can be shown as they are."""


def fingerprint_of(blob: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def parse_hostkey(line: str) -> tuple[str, bytes]:
    """("ssh-ed25519 AAAA...", the key's bytes) from a known_hosts style line (host, type, key) or a bare "type key"."""
    parts = (line or "").split()
    if len(parts) == 3:
        parts = parts[1:]
    if len(parts) != 2 or parts[0] != "ssh-ed25519" or not re.fullmatch(r"[A-Za-z0-9+/]{68}", parts[1]):
        raise HubError("The hub did not show an ed25519 host key. Is the SSH server on it running and reachable at that address and port?")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        raise HubError("The hub's host key could not be read.") from None
    if blob[:19] != b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" or len(blob) != 51:
        raise HubError("The hub's host key is not an ed25519 key.")
    return f"ssh-ed25519 {parts[1]}", blob


def check_host(host: str) -> str:
    host = (host or "").strip().lower()
    if not host or ":" in host or " " in host:
        raise HubError("Give the hub's public IPv4 address (for example 203.0.113.9) or its name. IPv6 is not used.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if not HOST_RE.match(host) or host.isdigit() or re.fullmatch(r"[0-9.]+", host):
            raise HubError("That is not a valid address or name for the hub.") from None
        return host
    if ip.version != 4 or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        raise HubError("The hub needs an ordinary IPv4 address.")
    return str(ip)


def check_port(port) -> int:
    try:
        p = int(port)
    except (TypeError, ValueError):
        raise HubError("The SSH port must be a number.") from None
    if not 1 <= p <= 65535:
        raise HubError("The SSH port must be between 1 and 65535.")
    return p


class Hub:
    def __init__(self, core, run=subprocess.run, now=time.time, transport=None, udp_wait=1.0):
        self.c, self.run, self.now = core, run, now
        self.transport = transport                      # tests give a stand-in that runs the control command directly; nothing in production does
        self.udp_wait = udp_wait
        self.mu = threading.RLock()                     # the settings
        self.io = threading.Lock()                      # one conversation with the hub at a time
        self.busy = False
        self.beats = 0
        self.last_beat = 0.0
        self.last_check = 0.0
        self.st = {"state": "off", "at": 0, "last_ok": 0, "error": "", "relay_active": None, "version": "", "ports": None, "max_lanes": None, "seen_ip": "", "stats": None}
        self.selftest_result: dict | None = None

    # ---- settings ------------------------------------------------------------------------------------------------------------------
    def need_live(self, what):
        if self.c.cfg.staging:
            raise HubError(f"{what} only works on the live site. This is the Hot Staging Zone: a preview, with no connection to the cloud hub.")

    def conf(self) -> dict:
        raw = self.c.index.kv_get(KV) if self.c.index else None
        try:
            d = json.loads(raw) if raw else {}
        except ValueError:
            d = {}
        return d if isinstance(d, dict) else {}

    def _save(self, conf: dict):
        with self.mu:
            self.c.index.kv_set(KV, json.dumps(conf))
            self.c.index.save()

    def desired_lanes(self) -> list[dict]:
        try:
            d = json.loads(self.c.index.kv_get(KV_LANES) or "[]")
            return P.check_lanes([{"id": x.get("id"), "phone_pub": x.get("phone_pub"), "vmos_pub": x.get("vmos_pub")} for x in d])
        except (ValueError, P.ProtoError, AttributeError, TypeError):
            return []

    def _ssh_key(self, conf: dict) -> dict:
        """VMOS's SSH key for the hub, made the first time it is needed. Only its public half is ever shown."""
        if conf.get("ssh_private") and conf.get("ssh_public"):
            return conf
        from cryptography.hazmat.primitives import serialization as S
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        k = Ed25519PrivateKey.generate()
        conf["ssh_private"] = k.private_bytes(S.Encoding.PEM, S.PrivateFormat.OpenSSH, S.NoEncryption()).decode()
        conf["ssh_public"] = k.public_key().public_bytes(S.Encoding.OpenSSH, S.PublicFormat.OpenSSH).decode() + " vmos-hub"
        conf["ssh_created"] = int(self.now())
        return conf

    def vmos_pub(self) -> str:
        """The one WireGuard public key VMOS uses towards every phone that comes through the hub (made on first use; the private half stays in the encrypted index)."""
        with self.mu:
            conf = self.conf()
            if not conf.get("wg_pub"):
                from .fw import vpn
                conf["wg_private"], conf["wg_pub"] = vpn.new_keypair()
                self._save(conf)
            return conf["wg_pub"]

    def _repo(self) -> str:
        try:
            from .dev import parse_remote
            slug = parse_remote(json.loads((Path(self.c.cfg.devops_dir) / "conf.json").read_text()).get("origin", ""))
            if slug:
                return f"https://github.com/{slug[0]}/{slug[1]}"
        except (OSError, ValueError, AttributeError):
            pass
        return REPO_URL

    def install_command(self, conf: dict | None = None) -> str:
        conf = conf or self.conf()
        key = conf.get("ssh_public", "")
        return f'git clone {self._repo()} && cd {self._repo().rsplit("/", 1)[1]} && sudo ./hub/install.sh --vmos-key "{key}"' if key else ""

    # ---- what the Firewall page shows ------------------------------------------------------------------------------------------------
    def overview(self) -> dict:
        if self.c.cfg.staging:
            return {"available": False, "reason": "This is the Hot Staging Zone, a preview. It never connects to the cloud hub; use the live site."}
        conf = self.conf()
        trusted = bool(conf.get("trusted"))
        pend = conf.get("pending")
        out = {"available": True, "configured": bool(conf.get("host")), "trusted": trusted, "enabled": bool(conf.get("enabled")) and trusted, "host": conf.get("host", ""), "ssh_port": conf.get("ssh_port", 22),
               "hostkey_fpr": conf.get("hostkey_fpr", "") if trusted else "", "ssh_public": conf.get("ssh_public", ""), "install_command": self.install_command(conf),
               "ssh_fpr": fingerprint_of(base64.b64decode(conf["ssh_public"].split()[1])) if conf.get("ssh_public") else "",
               "pending": {"host": pend["host"], "ssh_port": pend["ssh_port"], "fingerprint": pend["fpr"]} if isinstance(pend, dict) else None,
               "vmos_pub": conf.get("wg_pub", ""), "lanes": len(self.desired_lanes()), "status": dict(self.st), "selftest": self.selftest_result}
        if not trusted:
            out["status"]["state"] = "untrusted" if pend else ("unconfigured" if not conf.get("host") else "untrusted")
        elif not out["enabled"]:
            out["status"]["state"] = "off"
        return out

    # ---- first set-up: the key to put on the hub, then the hub's identity for the person to confirm --------------------------------
    def prepare(self, admin_pw) -> dict:
        """Step 0: make VMOS's SSH key for the hub, so the install command (which carries its public half) can be shown before the hub exists."""
        self.need_live("Preparing the hub")
        self.c.admin(admin_pw, "hub.prepare")
        with self.mu:
            conf = self.conf()
            if not conf.get("ssh_public"):
                conf = self._ssh_key(conf)
                self._save(conf)
                self.c.audit.log("hub.key.created", fingerprint=fingerprint_of(base64.b64decode(conf["ssh_public"].split()[1])))
        return self.overview()


    def setup(self, host, ssh_port, admin_pw) -> dict:
        """Step 1 of two: find out what the hub's SSH identity is. Nothing is trusted yet."""
        self.need_live("Setting up the hub")
        host, port = check_host(host), check_port(ssh_port or 22)
        self.c.admin(admin_pw, "hub.setup", host=host)
        try:
            r = self.run(["ssh-keyscan", "-4", "-t", "ed25519", "-p", str(port), "-T", "10", host], capture_output=True, text=True, timeout=25, env=self._env())
        except FileNotFoundError:
            raise HubError("OpenSSH is not installed on this server.  sudo apt install openssh-client") from None
        except subprocess.TimeoutExpired:
            raise HubError("The hub did not answer. Check the address and that the SSH port (TCP) is open in the cloud network rules.") from None
        line = next((ln for ln in r.stdout.splitlines() if ln.strip() and not ln.startswith("#")), "")
        if not line:
            raise HubError("The hub did not answer on that address and SSH port. Check the address, that the machine is running, and that TCP port " + str(port) + " is open in the cloud network rules.")
        key, blob = parse_hostkey(line)
        with self.mu:
            conf = self._ssh_key(self.conf())
            conf["pending"] = {"host": host, "ssh_port": port, "key": key, "fpr": fingerprint_of(blob), "at": int(self.now())}
            self._save(conf)
        self.c.audit.log("hub.hostkey.shown", host=host, fingerprint=conf["pending"]["fpr"])
        return self.overview()

    def trust(self, fingerprint, admin_pw) -> dict:
        """Step 2: the administrator compared the fingerprint with the one the installer printed on the hub. From now on only that key is accepted."""
        self.need_live("Trusting the hub")
        conf = self.conf()
        pend = conf.get("pending")
        if not isinstance(pend, dict) or not hmac.compare_digest(str(fingerprint or ""), pend["fpr"]):
            raise HubError("That is not the fingerprint VMOS is waiting for. Press Find the hub again and compare the fingerprint it shows now.")
        self.c.admin(admin_pw, "hub.trust", host=pend["host"], fingerprint=pend["fpr"])
        with self.mu:
            conf = self.conf()
            conf.update(host=pend["host"], ssh_port=pend["ssh_port"], hostkey=pend["key"], hostkey_fpr=pend["fpr"], trusted=True, enabled=True, trusted_at=int(self.now()))
            conf.pop("pending", None)
            self._save(conf)
        self.c.audit.log("hub.trusted", host=conf["host"], fingerprint=conf["hostkey_fpr"])
        self.st.update(state="down", error="", at=0)
        return self.check(force=True)

    def set_enabled(self, on, admin_pw) -> dict:
        self.need_live("Switching the hub")
        conf = self.conf()
        if not conf.get("trusted"):
            raise HubError("Set the hub up first.")
        self.c.admin(admin_pw, "hub.enable" if on else "hub.disable")
        with self.mu:
            conf["enabled"] = bool(on)
            self._save(conf)
        self.c.audit.log("hub.enabled" if on else "hub.disabled")
        if not on:
            self.st.update(state="off", error="")
        return self.overview()

    def forget(self, admin_pw) -> dict:
        """Remove the hub from VMOS (its address, the pinned identity, the SSH key). The hub itself is not touched: uninstall it there with  sudo ./hub/install.sh --uninstall"""
        self.need_live("Removing the hub")
        self.c.admin(admin_pw, "hub.forget", strict=True)
        with self.mu:
            conf = self.conf()
            keep = {k: conf[k] for k in ("wg_private", "wg_pub") if k in conf}                  # phones already paired through the hub keep working against the same VMOS key
            self._save(keep)
        self.c.audit.log("hub.forgotten")
        self.st.update(state="off", error="", seen_ip="", stats=None)
        self.selftest_result = None
        return self.overview()

    def rotate_key(self, admin_pw) -> dict:
        """A new SSH key for the hub (if the old one may have leaked). The hub has to be given the new one: run the install command again."""
        self.need_live("Making a new hub key")
        self.c.admin(admin_pw, "hub.key.rotate", strict=True)
        with self.mu:
            conf = self.conf()
            for k in ("ssh_private", "ssh_public", "ssh_created"):
                conf.pop(k, None)
            conf = self._ssh_key(conf)
            conf["enabled"] = False
            self._save(conf)
        self.c.audit.log("hub.key.rotated")
        self.st.update(state="off", error="needs the new key")
        return self.overview()

    # ---- talking to the hub ---------------------------------------------------------------------------------------------------------
    def _env(self) -> dict:
        return {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "LC_ALL": "C", "HOME": str(Path(self.c.cfg.ram_dir))}

    @contextmanager
    def _keyfiles(self, conf):
        base = Path(self.c.cfg.ram_dir) / "hub"
        base.mkdir(parents=True, exist_ok=True)
        os.chmod(base, 0o700)
        d = Path(tempfile.mkdtemp(prefix="k-", dir=base))
        try:
            kf, kh = d / "key", d / "known_hosts"
            fd = os.open(kf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(conf["ssh_private"] if conf["ssh_private"].endswith("\n") else conf["ssh_private"] + "\n")
            name = conf["host"] if conf["ssh_port"] == 22 else f"[{conf['host']}]:{conf['ssh_port']}"
            kh.write_text(f"{name} {conf['hostkey']}\n")
            yield kf, kh
        finally:
            try:
                (d / "key").write_bytes(b"\0" * 512)
            except OSError:
                pass
            shutil.rmtree(d, ignore_errors=True)

    def ssh_command(self, conf, kf, kh) -> list[str]:
        """The whole command line (a method of its own so a test can look at every option)."""
        return ["ssh", "-4", "-T", "-p", str(conf["ssh_port"]), "-i", str(kf), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh}",
                "-o", "GlobalKnownHostsFile=/dev/null", "-o", "HashKnownHosts=no", "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "PubkeyAuthentication=yes", "-o", "PasswordAuthentication=no",
                "-o", "KbdInteractiveAuthentication=no", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=5",
                "-o", "ServerAliveCountMax=2", "-o", "LogLevel=ERROR", "-o", "RequestTTY=no", f"{SSH_USER}@{conf['host']}"]

    @staticmethod
    def _explain(msg: str) -> str:
        m = msg or ""
        if re.search(r"REMOTE HOST IDENTIFICATION|Host key verification failed|host key for .* has changed", m, re.I):
            return ("The machine that answered is not the hub VMOS trusted: its SSH identity is different. Nothing was sent. If you reinstalled the hub's operating system this is expected: "
                    "remove the hub here and set it up again, comparing the new fingerprint.")
        if re.search(r"Permission denied|publickey", m, re.I):
            return "The hub did not accept VMOS's key. On the hub, run the install command shown here again (it carries VMOS's current key)."
        if re.search(r"Connection refused|timed out|No route to host|Network is unreachable|Could not resolve|Connection closed|Connection reset", m, re.I):
            return "VMOS could not reach the hub over SSH. Check that the machine is running, and that TCP port {port} is open in the cloud network rules."
        return re.sub(r"\s+", " ", m).strip()[:200] or "The hub did not answer."

    def _call(self, req: dict, timeout=25) -> dict:
        """One request to the hub's control command. Raises HubError with something readable."""
        conf = self.conf()
        if not (conf.get("trusted") and conf.get("hostkey") and conf.get("ssh_private")):
            raise HubError("The hub is not set up yet.")
        raw = json.dumps(req)
        if self.transport:                                                      # (tests only)
            out = self.transport(req, conf)
        else:
            with self._keyfiles(conf) as (kf, kh):
                try:
                    r = self.run(self.ssh_command(conf, kf, kh), input=raw, capture_output=True, text=True, timeout=timeout, env=self._env())
                except FileNotFoundError:
                    raise HubError("OpenSSH is not installed on this server.  sudo apt install openssh-client") from None
                except subprocess.TimeoutExpired:
                    raise HubError("The hub did not answer in time.") from None
            if r.returncode != 0 and not r.stdout.strip():
                raise HubError(self._explain(r.stderr).replace("{port}", str(conf["ssh_port"])))
            out = r.stdout
        try:
            d = json.loads(out.strip().splitlines()[-1]) if isinstance(out, str) else out
        except (ValueError, IndexError):
            raise HubError("The hub's answer could not be understood. Is the hub program installed, and is its version up to date?") from None
        if not isinstance(d, dict) or "ok" not in d:
            raise HubError("The hub's answer could not be understood.")
        if not d["ok"]:
            raise HubError(str(d.get("error") or "The hub refused.")[:300])
        return d

    def _hello(self) -> dict:
        d = self._call({"cmd": "hello"})
        if d.get("proto") != P.PROTO:
            raise HubError(f"The hub speaks version {d.get('proto')} and this VMOS needs version {P.PROTO}. Update the hub: on it, run  git pull && sudo ./hub/install.sh")
        return d

    def _learn(self, hello: dict):
        """Keep what the hub said about itself: its version (what fingerprint approval needs to know), its port range and how many lanes it has room for."""
        self.st.update(version=str(hello.get("version", ""))[:20], ports=hello.get("ports"), max_lanes=hello.get("max_lanes"))

    def learn_version(self) -> str:
        """The hub's version. When nothing has read it yet (Yado One has just started: it is kept in memory only) the hub is asked now, for a few seconds at most. The periodic beat reads it too, so
        this is for a person who is quicker than the first beat. Empty when the hub cannot be asked or does not answer."""
        v = self.st.get("version") or ""
        conf = self.conf()
        if v or self.c.cfg.staging or not (conf.get("trusted") and conf.get("enabled")):
            return v
        if not self.io.acquire(timeout=8):                                       # the hub is in the middle of another conversation
            return ""
        try:
            self._learn(self._hello())
        except HubError:
            return ""
        finally:
            self.io.release()
        return self.st.get("version") or ""

    def _note(self, **kw):
        was = self.st["state"]
        self.st.update(kw, at=int(self.now()))
        if was == "ok" and self.st["state"] == "down":
            self.c.audit.log("hub.down", error=str(self.st["error"])[:120])
        elif was == "down" and self.st["state"] == "ok":
            self.c.audit.log("hub.up")

    @staticmethod
    def _ports(answer: dict) -> dict:
        """The port pairs the hub chose, checked (the hub is not trusted: what it says is data)."""
        out = {}
        raw = answer.get("lanes")
        if not isinstance(raw, dict):
            raise HubError("The hub's answer about its lanes could not be understood.")
        for lid, v in raw.items():
            ok = isinstance(v, dict) and all(isinstance(v.get(k), int) and not isinstance(v.get(k), bool) and 1024 <= v[k] <= 65535 for k in ("phone_port", "vmos_port"))
            if not ok or not P.LANE_ID.match(str(lid)):
                raise HubError("The hub's answer about its lanes could not be understood.")
            out[lid] = {"phone_port": v["phone_port"], "vmos_port": v["vmos_port"]}
        return out

    def _lane_list(self, extra=None) -> list[dict]:
        lanes = self.desired_lanes() + list(extra or [])
        return P.check_lanes(lanes)

    # ---- phone lanes (used when a phone is paired through the hub) ------------------------------------------------------------------
    def set_lanes(self, phones: dict[str, str]) -> dict:
        """The phones that may come through the hub: {lane name: the phone's WireGuard public key}. Public keys only. Returns {lane name: {"phone_port", "vmos_port"}}."""
        vp = self.vmos_pub()
        lanes = P.check_lanes([{"id": k, "phone_pub": v, "vmos_pub": vp} for k, v in phones.items()])
        if any(x["id"] == P.SELFTEST for x in lanes):
            raise HubError("That lane name is reserved.")
        with self.mu:
            self.c.index.kv_set(KV_LANES, json.dumps(lanes))
            self.c.index.save()
        if not self.conf().get("trusted"):
            return {}
        with self.io:
            return self._ports(self._call({"cmd": "set-lanes", "lanes": lanes}))

    # ---- the periodic part ------------------------------------------------------------------------------------------------------------
    def tick(self):
        """Called every few seconds by the scheduler: tells the hub "I am here" every two minutes, and now and then makes sure the hub still has the lanes VMOS wants."""
        conf = self.conf()
        if not (conf.get("trusted") and conf.get("enabled")) or self.busy or self.now() - self.last_beat < BEAT_S:
            return
        self.busy = True
        self.last_beat = self.now()
        threading.Thread(target=self._beat, daemon=True).start()

    def _beat(self):
        try:
            with self.io:
                self.beats += 1
                try:
                    d = self._call({"cmd": "heartbeat"})
                    self._note(state="ok", error="", last_ok=int(self.now()), relay_active=bool(d.get("relay_active")), seen_ip=d.get("ip", ""))
                    if not self.st.get("version") or self.beats % RECONCILE_EVERY == 1:      # the first beat after Yado One starts reads the hub's version (nobody has to press "Test the hub now" for it), and now and then again, so a hub that was updated is noticed
                        try:
                            self._learn(self._hello())
                        except HubError:
                            pass
                    if self.beats % RECONCILE_EVERY == 1:
                        self._reconcile()
                except HubError as e:
                    self._note(state="down", error=str(e))
        except Exception as e:                                                   # nothing here may stop the scheduler's thread of work
            self.st.update(state="down", error="The hub check failed unexpectedly.")
            if self.c.audit:
                self.c.audit.log("hub.error", err=str(e)[:120])
        finally:
            self.busy = False

    def _reconcile(self):
        want = {x["id"] for x in self.desired_lanes()}
        s = self._call({"cmd": "status"})
        have = set(((s.get("stats") or {}).get("lanes") or {}))
        have.discard(P.SELFTEST)
        self.st["stats"] = self._brief(s.get("stats"))
        if want != have and s.get("relay_active") is not False:
            self._call({"cmd": "set-lanes", "lanes": self._lane_list()})

    @staticmethod
    def _brief(stats) -> dict | None:
        """What the page may show of the relay's counters: per lane, packets and bytes and how long ago each side was heard. No addresses."""
        if not isinstance(stats, dict):
            return None
        out = {}
        for lid, v in (stats.get("lanes") or {}).items():
            if isinstance(v, dict) and lid != P.SELFTEST:
                out[lid] = {k: v.get(k) for k in ("phone_in", "phone_out", "vmos_in", "vmos_out", "bytes_up", "bytes_down", "junk", "limited", "foreign", "phone_age", "vmos_age")}
        return {"uptime": stats.get("uptime"), "lanes": out}

    # ---- the check: hello, "I am here", and a real packet through the hub both ways ------------------------------------------------------
    def check(self, force=False) -> dict:
        self.need_live("Checking the hub")
        conf = self.conf()
        if not conf.get("trusted"):
            raise HubError("Set the hub up first.")
        if not force and self.now() - self.last_check < CHECK_GAP_S:
            raise HubError("A check was made a moment ago. Wait a few seconds.")
        self.last_check = self.now()
        with self.io:
            try:
                hello = self._hello()
                beat = self._call({"cmd": "heartbeat"})
            except HubError as e:
                self._note(state="down", error=str(e))
                self.selftest_result = {"at": int(self.now()), "ok": False, "steps": [{"name": "Reach the hub over SSH", "ok": False, "detail": str(e)}], "hint": ""}
                return self.overview()
            self._note(state="ok", error="", last_ok=int(self.now()), relay_active=bool(beat.get("relay_active")), version=str(hello.get("version", ""))[:20], ports=hello.get("ports"),
                       max_lanes=hello.get("max_lanes"), seen_ip=beat.get("ip", ""))
            self.selftest_result = self._selftest(conf, hello, beat)
        return self.overview()

    def _selftest(self, conf, hello, beat) -> dict:
        steps = [{"name": "Reach the hub over SSH and check its identity", "ok": True, "detail": f"hub version {hello.get('version')}, speaks the same language as VMOS"},
                 {"name": "The relay program is running", "ok": bool(beat.get("relay_active")), "detail": "" if beat.get("relay_active") else "On the hub:  systemctl status vmos-hub-relay"}]
        result = {"at": int(self.now()), "ok": False, "steps": steps, "hint": ""}
        if not beat.get("relay_active"):
            result["hint"] = "The relay is not running on the hub. On the hub run  sudo systemctl status vmos-hub-relay  and  sudo journalctl -u vmos-hub-relay -n 30."
            return result
        phone_priv, vmos_priv = os.urandom(32), os.urandom(32)                   # made up for this test, used once, never a real key
        a, b = base64.b64encode(phone_priv).decode(), base64.b64encode(vmos_priv).decode()
        # (a public key is any 32 bytes as far as the relay is concerned: it only hashes them. Random values stand in for the two.)
        try:
            lanes = self._ports(self._call({"cmd": "set-lanes", "lanes": self._lane_list([{"id": P.SELFTEST, "phone_pub": a, "vmos_pub": b}])}))
            if P.SELFTEST not in lanes:
                raise HubError("The hub did not make the test lane.")
            ports = lanes[P.SELFTEST]
            try:
                ip = socket.getaddrinfo(conf["host"], None, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
            except (socket.gaierror, IndexError):
                steps.append({"name": "Find the hub's address", "ok": False, "detail": f"“{conf['host']}” could not be looked up."})
                return result
            res = self._probe(ip, ports, phone_priv, vmos_priv)
            steps += res["steps"]
            result["ok"] = all(s["ok"] for s in steps)
            if not result["ok"]:
                try:
                    status = self._call({"cmd": "status"})                          # (while the test lane still exists: its counters say whether packets arrived from the wrong address)
                except HubError:
                    status = {}
                result["hint"] = self._hint(res, beat, status, hello)
        except HubError as e:
            steps.append({"name": "Set up a test lane on the hub", "ok": False, "detail": str(e)})
        finally:
            try:
                self._call({"cmd": "set-lanes", "lanes": self._lane_list()})
            except HubError:
                pass
        return result

    def _hint(self, res, beat, status, hello) -> str:
        lo, hi = (hello.get("ports") or P.DEFAULT_PORTS)
        stats = (((status or {}).get("stats") or {}).get("lanes") or {}).get(P.SELFTEST) or {}
        if stats.get("foreign"):
            return (f"The hub received the test packets, but not from the address your SSH connection came from ({beat.get('ip')}). VMOS must reach the hub's SSH and UDP ports through the same "
                    "Internet connection, with the same public address.")
        if res["phone_to_vmos"] is False and res["vmos_to_phone"] is False:
            return (f"No UDP packet reached the hub. This is almost always the cloud network rule: in Oracle Cloud, add an ingress rule to the network's Security List "
                    f"(source 0.0.0.0/0, protocol UDP, destination ports {lo}-{hi}). The hub's own firewall is opened by the installer; check it with  sudo iptables -S INPUT.")
        if res["phone_to_vmos"] is False:
            return "A packet sent to the phone side of the hub did not come out on the VMOS side. Check the cloud rule allows UDP to both ports of a lane, and that the hub's relay log shows no errors."
        return "A packet sent from VMOS did not reach the phone side. Check the relay log on the hub:  sudo journalctl -u vmos-hub-relay -n 30."

    def _probe(self, ip, ports, phone_priv, vmos_priv) -> dict:
        """Packets with the outside of WireGuard messages, sent from a pretend phone and a pretend VMOS, both on this server, through the hub's real UDP ports."""
        init = P.with_mac1(bytes([1, 0, 0, 0]) + os.urandom(112), P.HANDSHAKE_INIT, vmos_priv)
        resp = P.with_mac1(bytes([2, 0, 0, 0]) + os.urandom(56), P.HANDSHAKE_RESP, phone_priv)
        keepalive = bytes([4, 0, 0, 0]) + os.urandom(28)
        dest_p, dest_v = (ip, ports["phone_port"]), (ip, ports["vmos_port"])
        s1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)                          # the pretend phone
        s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)                          # the pretend VMOS
        r = {"phone_to_vmos": False, "vmos_to_phone": False, "ms": None, "steps": []}
        try:
            for s in (s1, s2):
                s.bind(("0.0.0.0", 0))
            s2.settimeout(self.udp_wait)
            t0 = time.monotonic()
            for _ in range(8):                                                         # the relay looks at its lane file once a second, so the first tries may meet a closed door
                s2.sendto(keepalive, dest_v)                                           # lets the relay learn where VMOS is
                s1.sendto(init, dest_p)
                if self._recv(s2, dest_v, init):
                    r["phone_to_vmos"], r["ms"] = True, round((time.monotonic() - t0) * 1000)
                    break
            for _ in range(3 if r["phone_to_vmos"] else 0):
                s2.sendto(resp, dest_v)
                s1.settimeout(self.udp_wait)
                if self._recv(s1, dest_p, resp):
                    r["vmos_to_phone"] = True
                    break
        finally:
            s1.close()
            s2.close()
        r["steps"] = [{"name": "A packet from a phone comes out on VMOS's side", "ok": r["phone_to_vmos"], "detail": f"through UDP {dest_p[1]}, in {r['ms']} ms" if r["phone_to_vmos"] else "it did not arrive"},
                      {"name": "A packet from VMOS comes out on the phone's side", "ok": r["vmos_to_phone"], "detail": f"through UDP {dest_v[1]}" if r["vmos_to_phone"] else ("it did not arrive" if r["phone_to_vmos"] else "not tried")}]
        return r

    @staticmethod
    def _recv(sock, peer, want) -> bool:
        end = time.monotonic() + (sock.gettimeout() or 1.0)
        while time.monotonic() < end:
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                return False
            except OSError:
                return False
            if addr == peer and data == want:
                return True
        return False
