"""Watching the directory server for trouble, the way an attacker with a new tool would find it:

  * is the boot disc still the one VMOS accepted (nothing swapped it);
  * is anything in it older than what Ubuntu now offers, and does Ubuntu list a flaw in a program inside it that has no fix yet (the "exposure window");
  * did anyone join a powerful group, or switch on a risky setting, since VMOS last looked;
  * does the sign-in / change log of Samba show a password-guessing run, or a change of the kind a known takeover flaw makes?

Every network fetch goes through one function that tests replace, so the logic is tested without the Internet."""
import json
import lzma
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from . import aptnet
from . import dirmodel as D

UBUNTU_API = "https://ubuntu.com/security/cves.json"
UA = "VMOS-directory/1"
WATCH_SOURCES = ("samba", "krb5", "openssl", "gnutls28", "linux", "systemd", "glibc", "python3.14", "python3.12", "ldb", "talloc", "tdb", "tevent", "chrony", "nftables", "openldap", "cyrus-sasl2", "bind9")
SAMBA_FAMILY = re.compile(r"^(samba|python3-samba|libldb|libtalloc|libtdb|libtevent|krb5|libkrb5|libgssapi-krb5|libk5crypto|libwbclient|smbclient|ldb-tools)")
MIRROR = "http://archive.ubuntu.com/ubuntu"
POCKETS = ("-security", "-updates")
COMPONENTS = ("main", "universe")


def fetch(url: str, limit=64 << 20, timeout=40, tries=3) -> bytes:
    """The only place that touches the network. Plain HTTPS/HTTP GET, size-limited. A momentary timeout or
    connection blip (Ubuntu's security API is sometimes slow) is retried a couple of times with a short
    backoff before giving up, so a single slow answer doesn't raise "check the server's Internet connection"."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    px = aptnet.proxy()                                                          # the proxy this server's apt uses, if any (the environment's own proxy is used otherwise)
    open_ = urllib.request.build_opener(urllib.request.ProxyHandler({"http": px, "https": px})).open if px else urllib.request.urlopen
    last = None
    for i in range(tries):
        try:
            with open_(req, timeout=timeout) as r:                        # noqa: S310 (fixed hosts: the Ubuntu archive and ubuntu.com)
                data = r.read(limit + 1)
            if len(data) > limit:
                raise ValueError("answer too large")
            return data
        except urllib.error.HTTPError as e:                                      # a 4xx is a real answer from the server, not a blip: don't retry
            if 400 <= e.code < 500:
                raise
            last = e
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:      # DNS, connection or read timeout: worth another try
            last = e
        if i < tries - 1:
            time.sleep(min(2 * (i + 1), 5))
    raise last


class Monitor:
    watch = WATCH_SOURCES                    # the source packages whose open flaws are looked up
    urgent_re = SAMBA_FAMILY                 # an update to one of these that carries a security fix is "urgent"

    def __init__(self, fetcher=None, now=time.time):
        self.fetch = fetcher or fetch
        self.mirrors = [MIRROR] if fetcher else aptnet.candidates()                # the mirror this server's own apt uses first, then the standard address
        self.now = now
        self.last_update_check = 0.0
        self.updates = {"checked": 0, "outdated": [], "urgent": [], "error": ""}
        self.exposures = {"checked": 0, "items": [], "error": ""}
        self.seen_events = 0.0

    # ---- updates: compare the image's packages with Ubuntu's archive ---------------------------------------------------------------
    def newest_versions(self, suite: str) -> dict:
        newest, sec = {}, {}
        for pocket in POCKETS:
            for comp in COMPONENTS:
                text = None
                for base in self.mirrors:
                    try:
                        text = lzma.decompress(self.fetch(f"{base}/dists/{suite}{pocket}/{comp}/binary-amd64/Packages.xz", limit=64 << 20)).decode("utf-8", "replace")
                        self.mirrors = [base] + [m for m in self.mirrors if m != base]    # the one that answered goes first next time
                        break
                    except Exception:  # noqa: BLE001
                        continue
                if text is None:
                    continue
                idx = D.parse_packages_index(text)
                for n, v in idx.items():
                    if n not in newest or D.deb_compare(v, newest[n]) > 0:
                        newest[n] = v
                    if pocket == "-security" and (n not in sec or D.deb_compare(v, sec[n]) > 0):
                        sec[n] = v
        return {"all": newest, "security": sec}

    def check_updates(self, manifest: dict) -> dict:
        suite = manifest.get("suite") or "resolute"
        try:
            nv = self.newest_versions(suite)
            if not nv["all"]:
                raise ValueError("The Ubuntu package lists could not be read.")
            out = D.outdated(manifest.get("packages", []), nv["all"])
            sec = {o["name"] for o in D.outdated(manifest.get("packages", []), nv["security"])}
            urgent = [o for o in out if o["name"] in sec and self.urgent_re.match(o["name"])]
            self.updates = {"checked": int(self.now()), "outdated": out[:200], "count": len(out), "security_count": len(sec), "urgent": urgent[:40], "error": ""}
        except Exception as e:  # noqa: BLE001
            self.updates = {**self.updates, "checked": int(self.now()), "error": f"Could not check for updates: {str(e)[:120]}"}
        return self.updates

    # ---- the exposure window: flaws Ubuntu lists for the image's programs that have no fix yet -------------------------------------------
    def check_exposure(self, manifest: dict) -> dict:
        suite = manifest.get("suite") or "resolute"
        have = manifest.get("cves") or {}
        srcs = {p["s"] for p in manifest.get("packages", [])}
        items, err = [], ""
        for src in self.watch:
            if src not in srcs:
                continue
            q = urllib.parse.urlencode([("package", src), ("version", suite), ("status", "needed"), ("status", "pending"), ("limit", "30"), ("sort_by", "published"), ("order", "descending")])
            try:
                j = json.loads(self.fetch(f"{UBUNTU_API}?{q}", limit=4 << 20, timeout=30))
            except Exception as e:  # noqa: BLE001
                err = f"Could not read Ubuntu's security list: {str(e)[:100]}"
                continue
            for c in (j.get("cves") or [])[:30]:
                cid = str(c.get("id") or "")
                if not re.match(r"^CVE-\d{4}-\d{4,7}$", cid) or cid in set(have.get(src, [])):
                    continue
                st = ""
                for p in c.get("packages") or []:
                    if p.get("name") == src:
                        for s in p.get("statuses") or []:
                            if s.get("release_codename") == suite:
                                st = s.get("status") or ""
                if st not in ("needed", "pending"):
                    continue
                a = D.exposure_alert(cid, c.get("priority"), re.sub(r"\s+", " ", str(c.get("description") or ""))[:400], st, src)
                if a:
                    items.append({**a, "package": src, "status": st, "published": str(c.get("published") or "")[:10], "cvss": c.get("cvss3")})
        items.sort(key=lambda a: a["published"], reverse=True)               # newest first, then the worst on top (the sort keeps that order inside a level)
        items.sort(key=lambda a: -D.SEVERITY[a["level"]])
        self.exposures = {"checked": int(self.now()), "items": items[:25], "error": err}
        return self.exposures

    # ---- what changed in the domain ---------------------------------------------------------------------------------------------------
    @staticmethod
    def judge_events(auth: list[dict], changes: list[dict], since: str = "") -> list[dict]:
        """Alerts from the Samba audit log: password guessing, and changes from the network that only an attack makes."""
        out = []
        fails = {}
        for e in auth:
            if since and str(e.get("t", "")) <= since:
                continue
            if e.get("event") == 4625 and e.get("remote"):
                key = e["remote"]
                fails.setdefault(key, []).append(e.get("user"))
        for ip, users in fails.items():
            if len(users) >= 10:
                out.append(D.alert(f"guess:{ip}", "high", f"{len(users)} failed sign-ins from {ip}", "Someone, or a program, is trying passwords against " + ", ".join(sorted({str(u) for u in users if u})[:4]) + ".",
                                   "If you do not know that computer, shut it off or block it in the firewall. Accounts lock after a few wrong tries."))
        for e in changes:
            if since and str(e.get("t", "")) <= since:
                continue
            if not (e.get("remote") and e.get("ok")):
                continue
            dn = str(e.get("dn") or "")
            if dn.startswith("@") or "@MODULES" in dn.upper():
                out.append(D.alert(f"modules:{e.get('t')}", "critical", "The directory's internal settings were changed from the network",
                                   f"From {e['remote']}: {dn}. Only an attack on a known Samba flaw does this.",
                                   "Cut off network access to the directory (Directory page, “Pause access”), install the update, and change the Administrator password.", "CVE-2026-110538"))
            if e.get("type") == "groupChange" and str(e.get("group") or "").upper().startswith(("CN=DOMAIN ADMINS", "CN=ENTERPRISE ADMINS", "CN=SCHEMA ADMINS", "CN=ADMINISTRATORS")) and e.get("action") in ("Added", "Removed"):
                out.append(D.alert(f"grp:{e.get('t')}", "high", f"A powerful group was changed from {e['remote']}", f"{dn}: {e.get('action')}.", "If an administrator did this on purpose, ignore it. If not, open Users and groups."))
        return out
