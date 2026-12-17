"""Live operating-system catalog.

Each source reads a vendor's own public listing (directory index, checksum file or JSON feed) and turns it into entries:
    family -> version -> edition -> download URL (+ SHA-256 when the vendor publishes one).
Sources run in parallel and fail independently: one vendor being down never hides the others, and the UI shows which source failed
and why. Results are cached on disk so the picker opens instantly.

Only https links are ever fetched, and never to private/loopback addresses.
"""
import concurrent.futures as cf
import hashlib
import ipaddress
import json
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

UA = "VMOS/0.3 (+https://github.com/pete-cole/VMOS)"
TTL = 12 * 3600
SOURCE_DEADLINE = 45          # seconds one vendor may take before its tile reports an error instead of spinning


class NetError(Exception):
    pass


# ---- safe fetching -----------------------------------------------------------------------------------------------------
def upgrade_https(url: str) -> str:
    """A server that sits behind another one often answers a redirect with http:// because it does not know the visitor came by https. VMOS never fetches over plain http,
    so the same address is asked for over https instead (a server that really has no https then fails with a clear 'could not reach')."""
    u = urllib.parse.urlsplit(url)
    if u.scheme != "http" or not u.hostname:
        return url
    host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    try:
        port = u.port
    except ValueError:
        return url
    return urllib.parse.urlunsplit(("https", host if port in (None, 80) else f"{host}:{port}", u.path, u.query, u.fragment))


def check_url(url: str):
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        shown = urllib.parse.urlunsplit((u.scheme, u.netloc.rpartition("@")[2], u.path, "", ""))[:100]
        raise NetError(f"Only https:// links are allowed (the link was {shown or 'empty'}).")
    try:
        infos = socket.getaddrinfo(u.hostname, None)
    except OSError:
        raise NetError(f"Cannot look up {u.hostname}. Check this computer's internet connection and DNS.")
    for i in infos:
        ip = ipaddress.ip_address(i[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            raise NetError(f"{u.hostname} points at a private address, so VMOS will not download from it.")


class _Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            check_url(newurl)
        except NetError:
            newurl = upgrade_https(newurl)             # plain http is never fetched: the same address is asked for over https instead
            check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_Redirect)


def open_url(url: str, timeout: float = 25, headers: dict | None = None):
    check_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    host = urllib.parse.urlsplit(url).hostname
    try:
        return _OPENER.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        raise NetError(f"{host} answered “{e.code} {e.reason}”.")
    except NetError:
        raise
    except (urllib.error.URLError, OSError) as e:
        raise NetError(f"Could not reach {host}: {getattr(e, 'reason', e)}")


def get_text(url: str, max_bytes: int = 8 << 20) -> str:
    with open_url(url) as r:
        data = r.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise NetError(f"{url} is unexpectedly large.")
    return data.decode("utf-8", "replace")


# ---- parsing helpers ---------------------------------------------------------------------------------------------------
def _hrefs(html: str):
    out = []
    for m in re.finditer(r'href\s*=\s*"([^"#?]+)"', html, re.I):
        h = urllib.parse.unquote(m.group(1))
        if h.startswith(("/", "http", "..", "mailto:")) or h == "./":
            continue
        out.append(h)
    return list(dict.fromkeys(out))


def dirs(html):
    return [h for h in _hrefs(html) if h.endswith("/")]


def files(html):
    return [h for h in _hrefs(html) if not h.endswith("/")]


def parse_sums(text: str) -> dict:
    """GNU style `hash  name` / `hash *name` and BSD style `SHA256 (name) = hash`."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
        if m:
            out[m.group(2).strip()] = m.group(1).lower()
            continue
        m = re.match(r"^SHA256\s*\((.+)\)\s*=\s*([0-9a-fA-F]{64})$", line)
        if m:
            out[m.group(1).strip()] = m.group(2).lower()
    return out


def vkey(v: str):
    return tuple(int(x) for x in re.findall(r"\d+", v)) or (0,)


def _id(url: str) -> str:
    return hashlib.sha1(url.encode()).hexdigest()[:12]


def entry(family, version, edition, url, sha256="", size=0, sha_url="", notes="", **kw):
    e = {"id": _id(url), "family": family, "version": str(version), "edition": edition, "url": url, "sha256": sha256,
         "size": int(size or 0), "sha_url": sha_url, "notes": notes, "guided": False}
    e.update(kw)
    return e


def _rec(edition: str, name: str = "") -> dict:
    s = f"{edition} {name}".lower()
    if any(w in s for w in ("desktop", "workstation", "gnome", "kde", "xfce", "cinnamon", "mate", "lxqt", "lxde", "live", "windows")):
        return {"mem_mb": 4096, "cpus": 2, "size_gb": 40}
    return {"mem_mb": 2048, "cpus": 2, "size_gb": 20}


# ---- sources -----------------------------------------------------------------------------------------------------------
def src_ubuntu():
    base = "https://releases.ubuntu.com/"
    vers = sorted({d.strip("/") for d in dirs(get_text(base)) if re.fullmatch(r"\d\d\.\d\d(\.\d+)?/", d)}, key=vkey, reverse=True)[:6]
    if not vers:
        raise NetError("No Ubuntu releases were listed.")

    def one(v):
        sums = parse_sums(get_text(f"{base}{v}/SHA256SUMS"))
        out = []
        for name, sha in sums.items():
            m = re.fullmatch(r"ubuntu-(\d\d\.\d\d(?:\.\d+)?)-(live-server|desktop)-amd64\.iso", name)
            if m:
                lts = " LTS" if m.group(1).split(".")[1] == "04" and int(m.group(1)[:2]) % 2 == 0 else ""
                ed = "Server" if m.group(2) == "live-server" else "Desktop"
                out.append(entry("ubuntu", m.group(1) + lts, ed, f"{base}{v}/{name}", sha, **_rec(ed)))
        return out
    return _par(vers, one)


def src_debian():
    out = []
    errs = []
    for base, rx, label in (
        ("https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/", r"debian-(\d+\.\d+\.\d+)-amd64-(netinst|DVD-1)\.iso", None),
        ("https://cdimage.debian.org/debian-cd/current-live/amd64/iso-hybrid/", r"debian-live-(\d+\.\d+\.\d+)-amd64-([a-z]+)\.iso", "live"),
    ):
        try:
            for name, sha in parse_sums(get_text(base + "SHA256SUMS")).items():
                m = re.fullmatch(rx, name)
                if not m:
                    continue
                if label:
                    ed = f"Live desktop – {m.group(2).upper() if m.group(2) in ('kde',) else m.group(2).capitalize()}" if m.group(2) != "standard" else "Live – no desktop"
                else:
                    ed = "Network installer (small)" if m.group(2) == "netinst" else "Full installer (DVD)"
                out.append(entry("debian", m.group(1), ed, base + name, sha, **_rec(ed, name)))
        except NetError as e:
            errs.append(e)
    if not out:
        raise errs[0] if errs else NetError("No Debian images were listed.")
    return out


def src_fedora():
    data = json.loads(get_text("https://fedoraproject.org/releases.json", 32 << 20))
    out, seen = [], set()
    for r in data:
        link = r.get("link", "")
        if r.get("arch") != "x86_64" or not link.endswith(".iso") or link in seen:
            continue
        seen.add(link)
        name = link.rsplit("/", 1)[-1]
        kind = "Network installer" if "netinst" in name.lower() else "Live" if "live" in name.lower() else "DVD" if "dvd" in name.lower() else "Boot" if "boot" in name.lower() else ""
        var, sub = r.get("variant", ""), r.get("subvariant", "")
        ed = var if not sub or sub == var else f"{var} – {sub}"
        if kind:
            ed += f" ({kind})"
        out.append(entry("fedora", r.get("version", "?"), ed, link, (r.get("sha256") or "").lower(), r.get("size") or 0, **_rec(ed, name)))
    if not out:
        raise NetError("The Fedora release feed held no ISO images.")
    return out


def _el_family(fam, base, major_rx, name_rx, label):
    majors = sorted({d.strip("/") for d in dirs(get_text(base)) if re.fullmatch(major_rx, d)}, key=vkey, reverse=True)[:4]
    if not majors:
        raise NetError(f"No {label} releases were listed.")

    def one(mj):
        d = f"{base}{mj}/isos/x86_64/"
        sums = parse_sums(get_text(d + "CHECKSUM"))
        found = []
        for n, s in sums.items():
            m = re.fullmatch(name_rx, n) if n.endswith(".iso") else None
            if m:
                found.append((m.group(1), m.group(2), n, s))
        dated = {kind for ver, kind, _, _ in found if "latest" not in ver}       # prefer a dated image over the moving "latest" alias
        out = []
        for ver, kind, n, s in found:
            if "latest" in ver and kind in dated:
                continue
            ed = {"dvd": "Full installer (DVD)", "minimal": "Minimal", "boot": "Network installer (boot)"}.get(kind, kind)
            out.append(entry(fam, ver.replace("-latest", " (latest)"), ed, d + n, s, **_rec(ed, n)))
        return out
    return _par(majors, one)


def src_rocky():
    return _el_family("rocky", "https://download.rockylinux.org/pub/rocky/", r"\d+/", r"Rocky-(\d+(?:\.\d+)?)-x86_64-(dvd|minimal|boot)\.iso", "Rocky Linux")


def src_alma():
    return _el_family("alma", "https://repo.almalinux.org/almalinux/", r"\d+/", r"AlmaLinux-(\d+(?:\.\d+)?(?:-latest)?)-x86_64-(dvd|minimal|boot)\.iso", "AlmaLinux")


def src_opensuse():
    base = "https://download.opensuse.org/distribution/leap/"

    def leap():
        vers = sorted({d.strip("/") for d in dirs(get_text(base)) if re.fullmatch(r"\d+\.\d+/", d)}, key=vkey, reverse=True)[:3]

        def one(v):
            d = f"{base}{v}/iso/"
            res = []
            for n in files(get_text(d)):
                if n.startswith("openSUSE-Leap-") and n.endswith(".iso") and "x86_64" in n and "Current" not in n:
                    ed = re.sub(r"^openSUSE-Leap-[\d.]+-?|-?x86_64|\.iso$|-Media\d*", "", n).strip("-.") or "Installer"
                    res.append(entry("opensuse", f"Leap {v}", ed.replace("-", " "), d + n, sha_url=d + n + ".sha256", **_rec(ed, n)))
            return res
        return _par(vers, one)

    def tumbleweed():
        d = "https://download.opensuse.org/tumbleweed/iso/"
        res = []
        for n in files(get_text(d)):
            if re.fullmatch(r"openSUSE-Tumbleweed-(DVD|NET)-x86_64-Current\.iso", n):
                ed = "Full installer (DVD)" if "DVD" in n else "Network installer"
                res.append(entry("opensuse", "Tumbleweed (rolling)", ed, d + n, sha_url=d + n + ".sha256", **_rec(ed, n)))
        return res
    out, errs = [], []
    with cf.ThreadPoolExecutor(max_workers=2) as ex:                  # the two halves are independent, so a slow one doesn't hold up the other
        for fut in [ex.submit(leap), ex.submit(tumbleweed)]:
            try:
                out += fut.result()
            except NetError as e:
                errs.append(e)
    if not out:
        raise errs[0] if errs else NetError("No openSUSE images were listed.")
    return out


def src_mint():
    base = "https://mirrors.edge.kernel.org/linuxmint/stable/"
    vers = sorted({d.strip("/") for d in dirs(get_text(base)) if re.fullmatch(r"\d+(\.\d+)?/", d)}, key=vkey, reverse=True)[:2]
    if not vers:
        raise NetError("No Linux Mint releases were listed.")

    def one(v):
        sums = parse_sums(get_text(f"{base}{v}/sha256sum.txt"))
        out = []
        for n, s in sums.items():
            m = re.fullmatch(r"linuxmint-(\d+(?:\.\d+)?)-([a-z]+)-64bit\.iso", n)
            if m:
                out.append(entry("mint", m.group(1), m.group(2).capitalize() if m.group(2) != "xfce" else "Xfce", f"{base}{v}/{n}", s, **_rec("desktop")))
        return out
    return _par(vers, one)


def src_kali():
    base = "https://cdimage.kali.org/current/"
    out = []
    for n, s in parse_sums(get_text(base + "SHA256SUMS")).items():
        m = re.fullmatch(r"kali-linux-(\d{4}\.\d+)-(installer|installer-netinst|live)-amd64\.iso", n)
        if m:
            ed = {"installer": "Installer (full)", "installer-netinst": "Network installer", "live": "Live"}[m.group(2)]
            out.append(entry("kali", m.group(1), ed, base + n, s, **_rec("desktop")))
    if not out:
        raise NetError("No Kali images were listed.")
    return out


def src_arch():
    base = "https://geo.mirror.pkgbuild.com/iso/latest/"
    sums = parse_sums(get_text(base + "sha256sums.txt"))
    out = []
    for n, s in sums.items():
        m = re.fullmatch(r"archlinux-(\d{4}\.\d\d\.\d\d)-x86_64\.iso", n)
        if m:
            out.append(entry("arch", f"{m.group(1)} (rolling)", "Installer (text mode)", base + n, s, **_rec("minimal")))
    if not out:
        raise NetError("No Arch Linux image was listed.")
    return out


def src_alpine():
    base = "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/"
    txt = get_text(base + "latest-releases.yaml")
    out, cur = [], {}

    def flush():
        f = cur.get("file", "")
        if f.endswith(".iso") and cur.get("flavor") in ("alpine-standard", "alpine-virt", "alpine-extended"):
            ed = {"alpine-standard": "Standard", "alpine-virt": "Virtual (smallest)", "alpine-extended": "Extended"}[cur["flavor"]]
            out.append(entry("alpine", cur.get("version", "?"), ed, base + f, (cur.get("sha256") or "").lower(), cur.get("size") or 0, **_rec("minimal")))
    for line in txt.splitlines():
        if re.match(r"^\s*-\s*$", line):                      # a bare "-" starts the next item
            flush()
            cur = {}
            continue
        m = re.match(r"^\s*(-\s+)?([a-z0-9_]+):\s*(.*?)\s*$", line)
        if not m:
            continue
        if m.group(1):                                         # "- key: value" starts the next item and carries its first key
            flush()
            cur = {}
        cur[m.group(2)] = m.group(3).strip("'\"")
    flush()
    if not out:
        raise NetError("No Alpine images were listed.")
    return out


WIN_NOTE_11 = ("Windows 11 normally refuses to install without a TPM chip, which VMOS machines don't have. The option on the last step attaches a small "
               "setup disc that switches those checks off for you. If you turn it off, at the “This PC can't run Windows 11” screen press Shift+F10, "
               "type regedit, create the key HKEY_LOCAL_MACHINE\\SYSTEM\\Setup\\LabConfig, add DWORD values BypassTPMCheck, BypassSecureBootCheck "
               "and BypassRAMCheck set to 1, close it, then click Back and Next. (Neither route is tested with a real Windows 11 yet.)")
SERVER_NOTE = ("A free 180-day evaluation from Microsoft. When Setup asks which edition to install, choose one marked “Desktop Experience” for a normal "
               "graphical Windows, or one without it for a text-only server.")
GUIDED_HOSTS = ["microsoft.com", "windowsupdate.com", "azureedge.net", "akamaized.net", "dsp.mp.microsoft.com"]


def src_windows():
    """Microsoft hands out ISO links that are generated per visit and expire after 24 hours, so there is no stable list to scan.
    These entries walk the user through getting a link and then download it with the same checks as everything else."""
    def w(ver, ed, page, notes="", **kw):
        return entry("windows", ver, ed, "guided:" + page, guided=True, info_url=page, accept_hosts=GUIDED_HOSTS, notes=notes,
                     mem_mb=4096, cpus=2, size_gb=64, profile="compat", **kw)
    return [
        w("Windows 11", "Home / Pro (multi-edition ISO)", "https://www.microsoft.com/software-download/windows11", WIN_NOTE_11, win11=True),
        w("Windows 10", "Home / Pro (multi-edition ISO)", "https://www.microsoft.com/software-download/windows10ISO"),
        # Microsoft's evaluation ISOs have permanent shortcut links, so these download directly (no checksum is published for them).
        entry("windows", "Windows Server 2025", "Evaluation, 180 days (English, US)", "https://go.microsoft.com/fwlink/?linkid=2345730&clcid=0x409&culture=en-us&country=us", notes=SERVER_NOTE,
              mem_mb=4096, cpus=2, size_gb=64, profile="compat"),
        entry("windows", "Windows Server 2022", "Evaluation, 180 days (English, US)", "https://go.microsoft.com/fwlink/p/?LinkID=2195280&clcid=0x409&culture=en-us&country=US", notes=SERVER_NOTE,
              mem_mb=4096, cpus=2, size_gb=64, profile="compat"),
    ]


def _par(items, fn):
    out, errs = [], []
    with cf.ThreadPoolExecutor(max_workers=4) as ex:
        for f in [ex.submit(fn, i) for i in items]:
            try:
                out += f.result()
            except NetError as e:
                errs.append(e)
    if not out and errs:
        raise errs[0]
    return out


FAMILIES = [
    # id, label, group, blurb, source function, local (no internet needed)
    ("ubuntu", "Ubuntu", "Linux", "Friendly and widely supported. Server or Desktop.", src_ubuntu, False),
    ("debian", "Debian", "Linux", "Rock-solid and minimal. Installers and live desktops.", src_debian, False),
    ("fedora", "Fedora", "Linux", "Up-to-date, sponsored by Red Hat. Server, Workstation and spins.", src_fedora, False),
    ("rocky", "Rocky Linux", "Linux", "Free enterprise Linux, compatible with Red Hat.", src_rocky, False),
    ("alma", "AlmaLinux", "Linux", "Free enterprise Linux, compatible with Red Hat.", src_alma, False),
    ("opensuse", "openSUSE", "Linux", "Leap (stable) and Tumbleweed (rolling).", src_opensuse, False),
    ("mint", "Linux Mint", "Linux", "A familiar desktop for people moving from Windows.", src_mint, False),
    ("kali", "Kali Linux", "Linux", "Security testing toolkit.", src_kali, False),
    ("arch", "Arch Linux", "Linux", "Rolling release, build it your way. For experts.", src_arch, False),
    ("alpine", "Alpine Linux", "Linux", "Tiny and fast. Great for servers and containers.", src_alpine, False),
    ("windows", "Windows", "Windows", "Microsoft Windows. VMOS guides you to Microsoft's own download.", src_windows, True),
]
LABEL = {f[0]: f[1] for f in FAMILIES}


class Catalog:
    def __init__(self, cache_file: Path, extra_file: Path | None = None):
        self.cache_file, self.extra_file = Path(cache_file), (Path(extra_file) if extra_file else None)
        self.mu = threading.Lock()
        self.entries: dict[str, list] = {}
        self.status: dict[str, dict] = {f[0]: {"status": "idle", "count": 0, "error": "", "at": 0} for f in FAMILIES}
        self.scanning = False
        self._load()
        for f in FAMILIES:                                   # sources that need no internet (Windows) are ready at once and never "scan"
            if f[5]:
                self.entries[f[0]] = f[4]()
                self.status[f[0]] = {"status": "ok", "count": len(self.entries[f[0]]), "error": "", "at": time.time()}

    def _load(self):
        try:
            j = json.loads(self.cache_file.read_text())
            for fid, v in j.get("sources", {}).items():
                if fid in self.status and v.get("status") == "ok":
                    self.entries[fid] = v["entries"]
                    self.status[fid] = {"status": "ok", "count": len(v["entries"]), "error": "", "at": v["at"]}
        except (OSError, ValueError, KeyError, TypeError):
            pass

    def _save(self):
        try:
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.cache_file.with_suffix(".tmp")
            tmp.write_text(json.dumps({"sources": {k: {"entries": self.entries[k], "at": self.status[k]["at"], "status": "ok"} for k in self.entries
                                                   if self.status[k]["status"] == "ok"}}))
            tmp.replace(self.cache_file)
        except OSError:
            pass

    def scan(self, force: bool = False) -> bool:
        """Start a background scan of every stale source. Returns False if one is already running."""
        with self.mu:
            if self.scanning:
                return False
            due = [f for f in FAMILIES if not f[5] and (force or time.time() - self.status[f[0]]["at"] > TTL or self.status[f[0]]["status"] != "ok")]
            if not due:
                return False
            self.scanning = True
            for f in due:
                st = self.status[f[0]]
                if f[0] in self.entries:                     # keep showing what we have while it refreshes
                    st["refreshing"] = True
                else:
                    st["status"] = "loading"
        threading.Thread(target=self._run, args=(due,), daemon=True, name="vmos-catalog").start()
        return True

    def _run(self, due):
        def one(f):
            fid = f[0]
            try:
                inner = cf.ThreadPoolExecutor(max_workers=1)          # not a `with` block: leaving one would wait for the slow request to end
                try:
                    ents = inner.submit(f[4]).result(timeout=SOURCE_DEADLINE)
                except cf.TimeoutError:
                    raise NetError(f"{LABEL[fid]}'s download site did not answer within {SOURCE_DEADLINE} seconds.")
                finally:
                    inner.shutdown(wait=False, cancel_futures=True)
                ents.sort(key=lambda e: (vkey(re.sub(r"[^\d.]", "", e["version"].split()[0])) if re.search(r"\d", e["version"]) else (0,), e["edition"]), reverse=True)
                with self.mu:
                    self.entries[fid] = ents
                    self.status[fid] = {"status": "ok", "count": len(ents), "error": "", "at": time.time(), "refreshing": False}
            except Exception as e:                                                  # any parser surprise stays inside its own source
                msg = str(e) if isinstance(e, NetError) else f"Unexpected format ({type(e).__name__}: {e})"
                with self.mu:
                    if fid in self.entries:                  # a refresh failed but older results are still good: keep them, say so
                        self.status[fid] = {**self.status[fid], "refreshing": False, "note": f"Could not refresh: {msg}"}
                    else:
                        self.status[fid] = {**self.status[fid], "status": "error", "error": msg, "at": time.time(), "refreshing": False}
        try:
            with cf.ThreadPoolExecutor(max_workers=max(1, len(due))) as ex:        # all at once: no source waits behind another
                list(ex.map(one, due))
        finally:
            with self.mu:
                self.scanning = False
            self._save()

    def extras(self) -> list:
        """Entries the owner added by hand in a JSON file: [{family,label,version,edition,url,sha256}]"""
        if not self.extra_file or not self.extra_file.is_file():
            return []
        try:
            out = []
            for r in json.loads(self.extra_file.read_text()):
                if str(r.get("url", "")).startswith("https://") and r.get("family") and r.get("version") and r.get("edition"):
                    out.append(entry("x-" + re.sub(r"[^a-z0-9]+", "-", str(r["family"]).lower()), r["version"], r["edition"], r["url"], str(r.get("sha256", "")).lower(),
                                     label=str(r.get("label") or r["family"]), **_rec(r["edition"])))
            return out
        except (OSError, ValueError, AttributeError):
            return []

    def snapshot(self) -> dict:
        with self.mu:
            fams = [{"id": f[0], "label": f[1], "group": f[2], "blurb": f[3], **{k: self.status[f[0]][k] for k in ("status", "count", "error", "at")},
                     "refreshing": bool(self.status[f[0]].get("refreshing")), "note": self.status[f[0]].get("note", "")} for f in FAMILIES]
            ents = {k: list(v) for k, v in self.entries.items()}
            scanning = self.scanning
        for e in self.extras():
            ents.setdefault(e["family"], []).append(e)
            if not any(f["id"] == e["family"] for f in fams):
                fams.append({"id": e["family"], "label": e.get("label", e["family"]), "group": "Other", "blurb": "Added by you in the catalog extras file.", "status": "ok", "count": 0, "error": "", "at": time.time()})
            for f in fams:
                if f["id"] == e["family"]:
                    f["count"] = len(ents[e["family"]])
        return {"scanning": scanning, "families": fams, "entries": ents}

    def get(self, eid: str):
        for lst in self.snapshot()["entries"].values():
            for e in lst:
                if e["id"] == eid:
                    return e
        return None
