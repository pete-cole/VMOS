"""Which Ubuntu software archive this server can really reach, and why not when it cannot.

The directory server's system is built from Ubuntu packages, and its security watch compares them with Ubuntu's lists. Both used to assume one fixed address
(archive.ubuntu.com) straight from the Internet. Many servers are set up differently: the installer picked a country mirror (ua.archive.ubuntu.com), a company runs its own
mirror, or every download goes through a proxy. This looks at what the server's own package manager (apt) uses, tries those first, and says in plain words what is wrong.

Standard library only: this exact file is also kept in tools/directory/ (the root build script runs it), and tests/test_aptnet.py checks that the two are the same.

    python3 aptnet.py pick     prints the mirror to use on line 1 and the proxy (or nothing) on line 2; if nothing answers it prints why on stderr and exits 2
"""
from __future__ import annotations

import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT = "http://archive.ubuntu.com/ubuntu"
TEST_SUITE = "noble"                       # every Ubuntu mirror carries it for years to come
UA = "VMOS-aptnet/1"
_URL = re.compile(r"^https?://[A-Za-z0-9._~%+@:\[\]-]+(?:/[A-Za-z0-9._~%+/-]*)?\Z")


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(1 << 20)
    except OSError:
        return ""


def _files(root: str, sub: str, suffix: str) -> list[str]:
    d = os.path.join(root, sub)
    try:
        return [os.path.join(d, n) for n in sorted(os.listdir(d)) if n.endswith(suffix)]
    except OSError:
        return []


def _clean_url(u: str) -> str:
    u = (u or "").strip().rstrip("/")
    return u if _URL.match(u) else ""


def _is_ubuntu_archive(components: list[str], suites: list[str]) -> bool:
    """An Ubuntu archive (or a mirror of it) carries 'universe'; a third-party repository (Docker, a PPA) does not. The security-only entries are skipped: the main address has them too."""
    if "universe" not in components or "main" not in components:
        return False
    return not (suites and all(s.endswith("-security") for s in suites))


def configured_mirrors(root: str = "/etc/apt") -> list[str]:
    """The Ubuntu mirrors this server's apt is set up to use, in the order apt lists them (no duplicates, no trailing slash)."""
    found: list[str] = []
    for path in _files(root, "sources.list.d", ".sources"):             # the newer format (Ubuntu 24.04 and later): blocks of 'Key: value' lines
        for block in re.split(r"\n\s*\n", _read(path)):
            f: dict[str, list[str]] = {}
            for line in block.splitlines():
                if ":" in line and not line.startswith(("#", " ", "\t")):
                    k, v = line.split(":", 1)
                    f[k.strip().lower()] = v.split()
            if "deb" in f.get("types", []) and _is_ubuntu_archive(f.get("components", []), f.get("suites", [])):
                found += f.get("uris", [])
    for path in [os.path.join(root, "sources.list")] + _files(root, "sources.list.d", ".list"):   # the older one-line format
        for line in _read(path).splitlines():
            line = line.split("#", 1)[0].strip()
            if not line.startswith("deb "):
                continue
            parts = line.split()[1:]
            if parts and parts[0].startswith("["):                      # options such as [arch=amd64 signed-by=...]
                while parts and not parts[0].endswith("]"):
                    parts.pop(0)
                parts = parts[1:]
            if len(parts) >= 3 and _is_ubuntu_archive(parts[2:], [parts[1]]):
                found.append(parts[0])
    out: list[str] = []
    for u in found:
        u = _clean_url(u)
        if u and u not in out:
            out.append(u)
    return out


def candidates(root: str = "/etc/apt") -> list[str]:
    """What to try, best first: the server's own mirror(s), then the standard address."""
    out = configured_mirrors(root)
    if DEFAULT not in out:
        out.append(DEFAULT)
    return out


def proxy(root: str = "/etc/apt", env=None) -> str:
    """The web proxy downloads must go through, or '' for none. The environment first, then apt's own setting (the last file wins, as in apt)."""
    env = os.environ if env is None else env
    for k in ("http_proxy", "HTTP_PROXY"):
        if env.get(k):
            return _clean_url(env[k])
    p = ""
    for path in [os.path.join(root, "apt.conf")] + _files(root, "apt.conf.d", ""):
        for m in re.finditer(r'Acquire::http::Proxy\s+"([^"]*)"', _read(path)):
            p = "" if m.group(1).strip().upper() == "DIRECT" else _clean_url(m.group(1))
    return p


def probe(mirror: str, proxy_url: str = "", timeout: float = 8) -> tuple[bool, str]:
    """Asks the mirror for a small file the way a download would. (True, '') if it answers; otherwise (False, what is wrong, in plain words)."""
    host = urllib.parse.urlsplit(mirror).hostname or mirror
    via = f" through the proxy {proxy_url}" if proxy_url else ""
    try:
        if not proxy_url:                                               # a separate step, so that a missing name is told apart from a missing connection
            socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False, f"This server cannot look up the name {host}. Its name service (DNS) is not working, or something blocks that name."
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url} if proxy_url else {}))
    req = urllib.request.Request(f"{mirror}/dists/{TEST_SUITE}/InRelease", headers={"User-Agent": UA, "Range": "bytes=0-63"})
    try:
        with opener.open(req, timeout=timeout) as r:
            r.read(64)
        return True, ""
    except urllib.error.HTTPError as e:
        if e.code == 416:                                               # a server that answers is reachable
            return True, ""
        what = {403: "refused it (403). A firewall, a proxy rule or the mirror's own rules block this server.",
                407: "wants a sign-in first (407). The proxy needs a user name and password.",
                404: "answered, but does not have the Ubuntu files there (404). Check the mirror's address.",
                429: "asked this server to slow down (429). Try again in a few minutes."}.get(e.code, f"answered with an error ({e.code}).")
        return False, f"{host}{via} {what}"
    except urllib.error.URLError as e:
        r = e.reason
        if isinstance(r, socket.gaierror):
            return False, f"This server cannot look up the name of the proxy ({urllib.parse.urlsplit(proxy_url).hostname})." if proxy_url else f"This server cannot look up the name {host}."
        if isinstance(r, (socket.timeout, TimeoutError)) or "timed out" in str(r):
            return False, f"{host}{via} did not answer within {int(timeout)} seconds. A firewall that drops the connection, or a missing route to the Internet, is the usual cause."
        if isinstance(r, ConnectionRefusedError):
            return False, f"{host}{via} refused the connection. Nothing is listening there, or a firewall rejects it."
        if isinstance(r, (ssl.SSLError, ssl.CertificateError)):
            return False, f"The secure connection to {host} failed ({r}). The server's clock being wrong is a common cause."
        if isinstance(r, OSError) and r.errno in (101, 113):             # network / host unreachable
            return False, f"This server has no route to {host}{via}. It is not connected to the Internet, or its gateway is wrong."
        return False, f"This server could not connect to {host}{via} ({r})."
    except (socket.timeout, TimeoutError):
        return False, f"{host}{via} did not answer within {int(timeout)} seconds."
    except OSError as e:
        return False, f"This server could not connect to {host}{via} ({e})."


def reach(root: str = "/etc/apt", env=None, probe_fn=probe, timeout: float = 8) -> dict:
    """Finds a mirror that answers. {ok, mirror, proxy, why, tried}: `mirror` is the one to use; if none answers, `why` is the reason for the server's own mirror (the one that matters most)."""
    px = proxy(root, env)
    tried: list[tuple[str, str]] = []
    for m in candidates(root):
        ok, why = probe_fn(m, px, timeout)
        if ok:
            return {"ok": True, "mirror": m, "proxy": px, "why": "", "tried": tried}
        tried.append((m, why))
    return {"ok": False, "mirror": candidates(root)[0], "proxy": px, "why": tried[0][1] if tried else "", "tried": tried}


def _main(argv: list[str]) -> int:
    if argv[:1] != ["pick"]:
        print("usage: aptnet.py pick", file=sys.stderr)
        return 64
    r = reach()
    if not r["ok"]:
        print("; ".join(w for _, w in r["tried"]) or "No Ubuntu archive answered.", file=sys.stderr)
        return 2
    print(r["mirror"])
    print(r["proxy"])
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
