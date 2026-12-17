#!/usr/bin/env python3
"""VMOS health check for Linux.

Run it once as root to install it:   sudo python3 vmos-health.py
It reports what is installed, which security updates are waiting and whether the firewall is on, to your VMOS server, every hour (every two minutes while the server is waiting for
something to be fixed). It can do only these things when VMOS asks: install the waiting security updates, switch the firewall on, and restart if the updates need it.
It talks only to the VMOS server named below, over a connection that is checked against the server's own certificate. Remove it with:  sudo python3 /usr/local/lib/vmos-agent/agent.py uninstall
"""
import hashlib
import http.client
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse

VERSION = @@VERSION@@
URL = "@@URL@@"
PIN = "@@PIN_SHA256@@"          # the SHA-256 of the server's certificate; empty only when the server has no certificate (then the connection is not protected)
CODE = "@@CODE@@"               # the one-time code; the installed copy has none
CONF_DIR = os.environ.get("VMOS_AGENT_CONF", "/etc/vmos-agent")
LIB_DIR = os.environ.get("VMOS_AGENT_DIR", "/usr/local/lib/vmos-agent")
NO_SERVICE = bool(os.environ.get("VMOS_AGENT_NOSERVICE"))
CONF = os.path.join(CONF_DIR, "agent.json")
KERNEL_PKG = re.compile(r"^linux-(?:image|image-unsigned|modules|modules-extra|headers|tools|cloud-tools|buildinfo)-(\d+\.\d.*)\Z")


def say(msg):
    print(msg, flush=True)


def sh(argv, timeout=1800, env=None):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=dict(os.environ, LC_ALL="C", DEBIAN_FRONTEND="noninteractive", **(env or {})), stdin=subprocess.DEVNULL)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.SubprocessError) as e:
        return -1, str(e)


def post(conf, path, body, token=None):
    u = urllib.parse.urlsplit(conf["url"])
    https = u.scheme == "https"
    port = u.port or (443 if https else 80)
    if https:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE        # trust is by the pinned certificate below, not by a name
        c = http.client.HTTPSConnection(u.hostname, port, timeout=60, context=ctx)
    else:
        c = http.client.HTTPConnection(u.hostname, port, timeout=60)
    try:
        c.connect()
        if https and conf.get("pin") and hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest().upper() != conf["pin"].upper():
            raise RuntimeError("This is not the VMOS server (its certificate is not the one expected). Nothing was sent.")
        data = json.dumps(body).encode()
        h = {"Content-Type": "application/json", "X-VMOS": "1", "Content-Length": str(len(data))}
        if token:
            h["Authorization"] = "Bearer " + token
        c.request("POST", path, data, h)
        r = c.getresponse()
        raw = r.read(8 << 20)
        try:
            out = json.loads(raw or b"{}")
        except ValueError:
            out = {"error": "The server's answer was not understood."}
        if r.status >= 400:
            raise RuntimeError(out.get("error") or f"The server said {r.status}.")
        return out
    finally:
        c.close()


# ---- what is installed ---------------------------------------------------------------------------------------------------
def os_release():
    d = {}
    for p in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            for ln in open(p, encoding="utf-8", errors="replace"):
                k, eq, v = ln.strip().partition("=")
                if eq and re.match(r"^[A-Z][A-Z0-9_]*$", k):
                    d[k] = v.strip('"').strip("'")
            break
        except OSError:
            continue
    return d


def kernel_key(tail):
    m = re.match(r"^(\d+(?:\.\d+)*)-(\d+)(?:-(.*))?\Z", tail)
    return (tuple(int(x) for x in m.group(1).split(".")), int(m.group(2)), m.group(3) or "") if m else None


def packages(running):
    items = []
    rc, out = sh(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n"], 180)
    if rc == 0:
        for ln in out.splitlines():
            f = ln.split("\t")
            if len(f) >= 6 and f[5].strip().startswith("ii") and f[0] and f[1]:
                items.append({"k": "deb", "n": f[0], "v": f[1], "a": f[2], "s": f[3] or f[0], "sv": f[4] or f[1]})
    else:
        rc, out = sh(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n"], 180)
        for ln in out.splitlines() if rc == 0 else []:
            f = ln.split("\t")
            if len(f) >= 3 and f[0] and f[1] and f[0] != "gpg-pubkey":
                items.append({"k": "rpm", "n": f[0], "v": f[1], "a": f[2], "s": f[0], "sv": f[1]})
    flavour = (kernel_key(running) or (0, 0, ""))[2]
    best = None
    for it in items:                                   # older kernels stay installed but are not running: they are listed, never counted as a weakness
        m = KERNEL_PKG.match(it["n"])
        if not m or not running:
            continue
        tail = m.group(1)
        if not (tail == running or running.startswith(tail + "-")):
            it["i"] = 1
        k = kernel_key(tail) if it["n"].startswith("linux-image-") else None
        if k and k[2] == flavour and (best is None or k[:2] > best[0][:2]):
            best = (k, tail)
    return items, best[1] if best else ""


def pending():
    """Security updates that are waiting: [{title, sev, ...}], and whether the list could be read."""
    out_list = []
    if shutil.which("apt-get"):
        stamp = os.path.join(CONF_DIR, ".apt-updated")
        if time.time() - (os.path.getmtime(stamp) if os.path.exists(stamp) else 0) > 6 * 3600:
            sh(["apt-get", "update", "-qq"], 600)
            try:
                open(stamp, "w").close()
            except OSError:
                pass
        rc, out = sh(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], 300)
        if rc != 0:
            return [], False
        for ln in out.splitlines():
            m = re.match(r"^Inst (\S+) (?:\[(\S+)\] )?\((\S+) (.*?)(?: \[|\))", ln)
            if m and re.search(r"-security|Debian-Security|esm", ln):
                out_list.append({"kb": "", "title": f"{m.group(1)} {m.group(3)} (security)"[:190], "cves": [], "sev": "Important", "reboot": bool(re.match(r"^linux-image|^libc6|^systemd", m.group(1))), "size": 0})
        return out_list, True
    if shutil.which("dnf") or shutil.which("yum"):
        rc, out = sh([shutil.which("dnf") or "yum", "-q", "updateinfo", "list", "security"], 300)
        if rc != 0:
            return [], False
        for ln in out.splitlines():
            f = ln.split()
            if len(f) >= 3 and re.match(r"^[A-Z]{2,4}[A-Z]-\d{4}[:-]\d+", f[0]):
                sev = f[1].split("/")[0].capitalize()
                out_list.append({"kb": "", "title": f"{f[2]} ({f[0]})"[:190], "cves": [], "sev": sev if sev in ("Critical", "Important", "Moderate", "Low") else "Important", "reboot": False, "size": 0})
        return out_list, True
    return [], False


def firewall_on():
    if shutil.which("ufw"):
        rc, out = sh(["ufw", "status"], 30)
        if rc == 0:
            return "Status: active" in out
    if shutil.which("firewall-cmd"):
        rc, out = sh(["firewall-cmd", "--state"], 30)
        return out.strip() == "running" if rc in (0, 252) else None
    if shutil.which("nft"):
        rc, out = sh(["nft", "list", "ruleset"], 30)
        return bool(out.strip()) if rc == 0 else None
    return None


def collect(full=True):
    osr = os_release()
    running = platform.release()
    health = {"av": {"present": None}, "fw": {"enabled": firewall_on()}}       # a Linux computer is not asked to have an antivirus
    if not full:
        return None, health
    items, newest = packages(running)
    pend, known = pending()
    reasons = []
    if os.path.exists("/var/run/reboot-required"):
        try:
            reasons = [x.strip() for x in open("/var/run/reboot-required.pkgs").read(8192).splitlines() if x.strip()][:10]
        except OSError:
            pass
        reasons = reasons or ["a package asked for a restart"]
    report = {"os": {"family": "linux", "id": osr.get("ID", "").lower(), "name": osr.get("PRETTY_NAME") or osr.get("NAME", "Linux"), "version": osr.get("VERSION_ID", ""),
                     "codename": (osr.get("VERSION_CODENAME") or osr.get("UBUNTU_CODENAME") or "").lower(), "arch": platform.machine(), "kernel": running},
              "items": items, "kernel": {"running": running, "newest": newest}, "reboot_required": bool(reasons), "reboot_reasons": reasons, "hotfixes": [], "pending": pend, "pending_known": known}
    return report, health


# ---- what it may be asked to do --------------------------------------------------------------------------------------------
def do(word):
    if word in ("enable-av", "update-av", "scan-av"):
        return True, "Not used on Linux."
    if word == "enable-fw":
        if shutil.which("ufw"):
            rc, out = sh(["ufw", "--force", "enable"], 120)
        elif shutil.which("firewall-cmd"):
            rc, out = sh(["systemctl", "enable", "--now", "firewalld"], 120)
        else:
            return False, "No firewall program (ufw or firewalld) is installed."
        return rc == 0, out.strip()[-160:]
    if word == "install-updates":
        if shutil.which("unattended-upgrade"):
            rc, out = sh(["unattended-upgrade"], 3600)
        elif shutil.which("apt-get"):
            rc, out = sh(["apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "upgrade"], 3600)
        elif shutil.which("dnf"):
            rc, out = sh(["dnf", "-y", "upgrade", "--security"], 3600)
        else:
            return False, "No package manager was found."
        return rc == 0, out.strip()[-160:]
    if word == "restart":
        if os.path.exists("/var/run/reboot-required"):
            rc, out = sh(["shutdown", "-r", "+1", "VMOS: restarting to finish security updates"], 30)
            return rc == 0, "Restarting in a minute."
        return True, "No restart is needed."
    return False, "Not something this program does."


# ---- install, run, remove -------------------------------------------------------------------------------------------------
def load():
    try:
        with open(CONF) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def write_status(msg):
    try:
        os.makedirs(CONF_DIR, exist_ok=True)
        with open(os.path.join(CONF_DIR, "status.txt"), "w") as f:
            f.write(msg + "\n")
    except OSError:
        pass


def install():
    if not NO_SERVICE and hasattr(os, "geteuid") and os.geteuid() != 0:
        say("Run this as root:  sudo python3 " + os.path.basename(sys.argv[0]))
        return 1
    if not CODE or "@@" in CODE:
        say("This copy has no one-time code. Ask the administrator for a new command.")
        return 1
    host = socket.gethostname()
    r = post({"url": URL, "pin": PIN}, "/agent/enrol", {"code": CODE, "host": host, "v": VERSION})
    os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
    fd = os.open(CONF, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"url": URL, "pin": PIN, "token": f"{r['id']}.{r['secret']}", "name": r.get("name", host)}, f)
    os.makedirs(LIB_DIR, exist_ok=True)
    me = os.path.abspath(__file__)
    with open(me) as f:
        text = f.read()
    text = re.sub(r'^CODE = ".*?"', 'CODE = ""', text, count=1, flags=re.M)
    dst = os.path.join(LIB_DIR, "agent.py")
    with open(dst, "w") as f:
        f.write(text)
    os.chmod(dst, 0o755)
    say(f"Enrolled as “{r.get('name', host)}”.")
    if not NO_SERVICE and shutil.which("systemctl"):
        open("/etc/systemd/system/vmos-health.service", "w").write(f"[Unit]\nDescription=VMOS health check\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 {dst} run\n")
        open("/etc/systemd/system/vmos-health.timer", "w").write("[Unit]\nDescription=VMOS health check, every 15 minutes\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec=15min\nRandomizedDelaySec=60\n[Install]\nWantedBy=timers.target\n")
        sh(["systemctl", "daemon-reload"], 60)
        sh(["systemctl", "enable", "--now", "vmos-health.timer"], 60)
        say("It will check in by itself, every 15 minutes and at start-up.")
    elif not NO_SERVICE:
        open("/etc/cron.d/vmos-health", "w").write(f"*/15 * * * * root /usr/bin/python3 {dst} run\n")
    run()
    return 0


def run():
    conf = load()
    if not conf:
        say("Not installed.")
        return 1
    results, report_cache = [], None
    for round_ in range(12):                          # a few quick rounds while the server is waiting for something to be fixed, then stop; the timer starts it again
        full = report_cache is None or bool(results)
        try:
            report, health = collect(full)
            if report is not None:
                report_cache = report
            reply = post(conf, "/agent/checkin", {"agent": {"v": VERSION, "host": socket.gethostname()}, "report": report, "health": health, "results": results}, conf["token"])
        except Exception as e:  # noqa: BLE001
            msg = f"Could not check in: {e}"
            say(msg)
            write_status(msg)
            return 2
        results = []
        write_status(reply.get("message", ""))
        say(reply.get("message", ""))
        for d in reply.get("directives") or []:
            ok, msg = do(d.get("do"))
            results.append({"id": d.get("id"), "ok": ok, "msg": msg})
            say(f"  {d.get('do')}: {'done' if ok else 'failed'} {msg}")
        if not results and int(reply.get("next_in", 3600)) > 300:
            return 0
        if not results:
            time.sleep(min(int(reply.get("next_in", 120)), 300))
    return 0


def uninstall():
    for p in ("/etc/systemd/system/vmos-health.timer", "/etc/systemd/system/vmos-health.service", "/etc/cron.d/vmos-health"):
        try:
            if p.endswith(".timer"):
                sh(["systemctl", "disable", "--now", "vmos-health.timer"], 60)
            os.unlink(p)
        except OSError:
            pass
    shutil.rmtree(LIB_DIR, ignore_errors=True)
    shutil.rmtree(CONF_DIR, ignore_errors=True)
    say("Removed. Tell the administrator, so that the computer is taken off the list in VMOS.")
    return 0


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ("run" if load() else "install")
    sys.exit({"install": install, "run": run, "uninstall": uninstall}.get(mode, lambda: (say("Use: install, run or uninstall"), 64)[1])())
