#!/usr/bin/env python3
"""Writes the manifest of a database server image: every installed package with its version, and the CVE numbers the PostgreSQL / MariaDB / Redis / crypto packages
list as fixed in their own changelogs. VMOS compares this with Ubuntu's security information to tell how far behind the image is.

  manifest.py --root /path/to/rootfs --out manifest.json --image vmos-dir-2026... --suite resolute [--iso file.iso]
"""
import argparse
import gzip
import hashlib
import json
import os
import re
import time

WATCH = re.compile(r"^(postgresql.*|libpq\d*|mariadb.*|libmariadb\d*|mysql-common|redis.*|valkey.*|libjemalloc\d*|liblzf\d*|"
                   r"openssl|libssl\d.*|libgnutls.*|libc6|libc-bin|systemd|libsystemd.*|udev|nftables|libnftables.*|python3\.\d+.*|libpython3.*|"
                   r"linux-image.*|e2fsprogs|util-linux|libcurl.*|zlib1g|libxml2.*|libicu.*|libarchive.*|liblz4.*|libzstd.*|libldap.*|libsasl2.*|libkrb5.*|libgssapi-krb5.*)$")
CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")


def packages(root):
    out, cur = [], {}
    with open(os.path.join(root, "var/lib/dpkg/status"), encoding="utf-8", errors="replace") as f:
        for line in list(f) + ["\n"]:
            if line.strip() == "":
                if cur.get("Package") and "install ok installed" in cur.get("Status", ""):
                    src = (cur.get("Source") or cur["Package"]).split(" ")[0]
                    out.append({"n": cur["Package"], "v": cur.get("Version", ""), "s": src, "a": cur.get("Architecture", "")})
                cur = {}
            elif line[0] not in " \t" and ":" in line:
                k, _, v = line.partition(":")
                cur[k] = v.strip()
    return sorted(out, key=lambda p: p["n"])


def doc_path(root, pkg):
    """The changelog of a package, found without ever leaving the image's own folder tree."""
    real_root = os.path.realpath(root)
    p = os.path.join(root, "usr/share/doc", pkg)
    for _ in range(4):
        if not os.path.islink(p):
            break
        t = os.readlink(p)
        p = os.path.join(root, t.lstrip("/")) if t.startswith("/") else os.path.join(os.path.dirname(p), t)
    if not os.path.realpath(p).startswith(real_root + os.sep):
        return None
    for name in ("changelog.Debian.gz", "changelog.gz"):
        c = os.path.join(p, name)
        if os.path.isfile(c) and os.path.realpath(c).startswith(real_root + os.sep):
            return c
    return None


def cves_by_source(root, pkgs, cache_file=None):
    """CVE numbers each watched package lists as fixed in its changelog. The changelogs are removed from the finished image to save space, and a rebuild reuses that trimmed system,
    so what was read once is kept in a small cache file (by package and version) and used when the changelog is no longer there."""
    cache = {}
    if cache_file:
        try:
            cache = json.load(open(cache_file))
        except (OSError, ValueError):
            cache = {}
        if not isinstance(cache, dict):
            cache = {}
    out, fresh = {}, {}
    for p in pkgs:
        if not WATCH.match(p["n"]):
            continue
        key = f"{p['n']}={p['v']}"
        ids = None
        c = doc_path(root, p["n"])
        if c:
            try:
                with gzip.open(c, "rt", encoding="utf-8", errors="replace") as f:
                    ids = sorted(set(CVE.findall(f.read(8_000_000))))
            except OSError:
                ids = None
        if ids is None:
            ids = cache.get(key) if isinstance(cache.get(key), list) else []
        fresh[key] = ids
        if ids:
            out.setdefault(p["s"], set()).update(ids)
    if cache_file:
        try:
            tmp = cache_file + ".part"
            with open(tmp, "w") as f:
                json.dump(fresh, f, separators=(",", ":"))
            os.replace(tmp, cache_file)
        except OSError:
            pass
    return {k: sorted(v)[:3000] for k, v in sorted(out.items())}


def kernel(root):
    try:
        names = sorted(n[len("vmlinuz-"):] for n in os.listdir(os.path.join(root, "boot")) if n.startswith("vmlinuz-"))
        return names[-1] if names else ""
    except OSError:
        return ""


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--suite", required=True)
    ap.add_argument("--iso")
    ap.add_argument("--cache", help="a file that remembers CVE numbers between builds")
    a = ap.parse_args()
    if a.iso and os.path.exists(a.out):                              # second pass: add the disc's fingerprint to the manifest written earlier
        m = json.load(open(a.out))
        m["sha256"] = sha256(a.iso)
        m["bytes"] = os.path.getsize(a.iso)
    else:
        pk = packages(a.root)
        engines = {}
        for key, pat in (("postgres", r"^postgresql-\d+$"), ("mariadb", r"^mariadb-server$"), ("redis", r"^(redis-server|valkey-server)$")):
            hit = next((p for p in pk if re.match(pat, p["n"])), None)
            if hit:
                engines[key] = re.sub(r"^\d+:", "", hit["v"]).split("-")[0].split("+")[0]
        m = {"format": 1, "image": a.image, "suite": a.suite, "arch": "amd64", "built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "kernel": kernel(a.root),
             "engines": engines, "packages": pk, "cves": cves_by_source(a.root, pk, a.cache)}
    tmp = a.out + ".part"
    with open(tmp, "w") as f:
        json.dump(m, f, separators=(",", ":"))
    os.replace(tmp, a.out)
    print(f"manifest: {len(m['packages'])} packages, engines {m.get('engines')}, {sum(len(v) for v in m['cves'].values())} fixed CVE numbers listed")


if __name__ == "__main__":
    main()
