"""Which public name a program installed on Windows goes by in the vulnerability databases (NVD's "vendor:product").

Linux packages never need this: the distributions publish their own advisories by package name. Software on Windows has no such thing,
so a short list of the common programs is built in, and the administrator can add more from the screen.
"""
from __future__ import annotations

import re

PAIR_RE = re.compile(r"^[a-z0-9][a-z0-9_.+\-]{0,59}:[a-z0-9][a-z0-9_.+\-]{0,59}\Z")

BUILTIN = [
    (r"^google chrome", "google", "chrome"), (r"^mozilla firefox", "mozilla", "firefox"), (r"^mozilla thunderbird", "mozilla", "thunderbird"), (r"^microsoft edge\Z", "microsoft", "edge_chromium"),
    (r"^7-zip", "7-zip", "7-zip"), (r"^notepad\+\+", "notepad-plus-plus", "notepad++"), (r"^git\Z|^git version", "git-scm", "git"), (r"^putty", "putty", "putty"), (r"^winscp", "winscp", "winscp"),
    (r"^filezilla", "filezilla-project", "filezilla_client"), (r"^vlc media player", "videolan", "vlc_media_player"), (r"^winrar", "rarlab", "winrar"), (r"^python \d", "python", "python"),
    (r"^node\.?js", "nodejs", "node.js"), (r"^openvpn", "openvpn", "openvpn"), (r"^wireshark", "wireshark", "wireshark"), (r"^teamviewer", "teamviewer", "teamviewer"), (r"^anydesk", "anydesk", "anydesk"),
    (r"^libreoffice", "libreoffice", "libreoffice"), (r"^docker desktop", "docker", "docker_desktop"), (r"^vmware tools", "vmware", "tools"), (r"^oracle vm virtualbox", "oracle", "vm_virtualbox"),
    (r"^apache (http server|httpd)", "apache", "http_server"), (r"^nginx", "nginx", "nginx"), (r"^openssl", "openssl", "openssl"), (r"^php \d|^php\Z", "php", "php"), (r"^mysql server", "oracle", "mysql"),
    (r"^mariadb", "mariadb", "mariadb"), (r"^postgresql \d|^postgresql\Z", "postgresql", "postgresql"), (r"^gimp", "gimp", "gimp"), (r"^inkscape", "inkscape", "inkscape"), (r"^blender", "blender", "blender"),
    (r"^keepass password safe", "dominik_reichl", "keepass"), (r"^qbittorrent", "qbittorrent", "qbittorrent"), (r"^audacity", "audacityteam", "audacity"), (r"^curl\b", "haxx", "curl"),
    (r"^mongodb", "mongodb", "mongodb"), (r"^redis", "redis", "redis"), (r"^tomcat|^apache tomcat", "apache", "tomcat"), (r"^jenkins", "jenkins", "jenkins"), (r"^grafana", "grafana", "grafana"),
]
_COMPILED = [(re.compile(p), v, pr) for p, v, pr in BUILTIN]
# Parts of Windows that show up in the programs list but are patched with Windows itself, or are covered by their own scan: never ask NVD about them.
SKIP = re.compile(r"^(microsoft (\.net|asp\.net|windows desktop runtime|visual c\+\+)|update for |security update for |hotfix |windows (driver|software development)|vmos|virtio|qemu)", re.I)


def clean_pair(s) -> tuple[str, str] | None:
    s = str(s or "").strip().lower()
    if not PAIR_RE.match(s):
        return None
    v, _, p = s.partition(":")
    return v, p


def cpe_of(item: dict, extra=()) -> tuple[str, str] | None:
    """(vendor, product) for something installed on Windows, or None when we do not know what it is."""
    k, name = item.get("k"), (item.get("n") or "").strip().lower()
    if k == "dotnet":
        return ("microsoft", "asp.net_core") if "asp.net" in name else (None if "sdk" in name else ("microsoft", ".net"))
    if k != "win" or SKIP.search(name):
        return None
    for e in extra:                                              # the administrator's own entries win over the built-in list
        m = str(e.get("match") or "").strip().lower()
        if m and m in name:
            return clean_pair(f"{e.get('vendor', '')}:{e.get('product', '')}")
    for rx, v, p in _COMPILED:
        if rx.search(name):
            return v, p
    return None


def cpe_escape(part: str) -> str:
    """How NVD writes a vendor or product name inside a CPE string: punctuation other than _ - . is escaped with a backslash."""
    return re.sub(r"([^A-Za-z0-9_\-.])", r"\\\1", part)


def cpe_unescape(part: str) -> str:
    return re.sub(r"\\(.)", r"\1", part)


def cpe_split(criteria: str) -> tuple[str, str, str, str] | None:
    """('a', vendor, product, version) from "cpe:2.3:a:vendor:product:version:...". Escaped colons inside a part are respected."""
    parts, cur, esc = [], "", False
    for ch in criteria:
        if esc:
            cur += "\\" + ch
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    return parts[2], cpe_unescape(parts[3]).lower(), cpe_unescape(parts[4]).lower(), cpe_unescape(parts[5])
