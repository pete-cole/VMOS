"""Browser-only "kiosk" machines.

A kiosk machine boots the VMOS Kiosk Browser disc (built by tools/kiosk/build.sh, kept in the image library) and shows the person
one full-screen web browser with their bookmarks and nothing else. The bookmarks reach the machine on a tiny second disc
(volume label VMOSKIOSK, one file, kiosk.json) that is sealed with the machine's own key like every other disc of a private machine.
"""
import hashlib
import io
import json
import re
from urllib.parse import urlsplit

import pycdlib

from .crypto import PolicyError

IMAGE = "VMOS-Kiosk-Browser.iso"
LABEL = "VMOSKIOSK"
MAX_SITES = 60
_HOST = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9_-]{0,62}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9_-]{0,62}[A-Za-z0-9])?)*$")


def clean_url(url: str) -> str:
    """An http(s) address with a real host, no embedded password and no control characters. A bare host name gets https://."""
    url = (url or "").strip()
    if not url or len(url) > 500 or re.search(r"[\x00-\x20\x7f]", url):
        raise PolicyError("A web address can't be empty, contain spaces, or be longer than 500 characters.")
    if "://" not in url:
        if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:(?!\d)", url):          # javascript:..., mailto:..., data:... : a scheme, not a host and port
            raise PolicyError("Only http:// and https:// addresses can be used.")
        url = "https://" + url
    try:
        u = urlsplit(url)
        host, port = u.hostname, u.port
    except ValueError:
        raise PolicyError(f"“{url[:60]}” is not a valid web address.") from None
    if u.scheme not in ("http", "https"):
        raise PolicyError("Only http:// and https:// addresses can be used.")
    if u.username or u.password:
        raise PolicyError("A web address can't contain a user name or password.")
    ok_ip = bool(host) and (re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host) is not None or ":" in host)
    if not host or not (ok_ip or _HOST.match(host)):
        raise PolicyError(f"“{url[:60]}” is not a valid web address.")
    if port is not None and not 1 <= port <= 65535:
        raise PolicyError("That port number is not valid.")
    return url


def clean_sites(items) -> list[dict]:
    """[{"name": "Intranet", "url": "https://intranet.example.com/"}, ...] from user input; raises PolicyError with a plain sentence."""
    if items is None:
        return []
    if not isinstance(items, list):
        raise PolicyError("The list of web sites is not valid.")
    out, seen = [], set()
    for it in items:
        if isinstance(it, str):
            it = {"url": it}
        if not isinstance(it, dict):
            raise PolicyError("The list of web sites is not valid.")
        url = clean_url(it.get("url"))
        name = re.sub(r"[\x00-\x1f\x7f]", "", str(it.get("name") or "")).strip()[:60] or (urlsplit(url).hostname or url)[:60]
        if url in seen:
            continue
        seen.add(url)
        out.append({"name": name, "url": url})
    if len(out) > MAX_SITES:
        raise PolicyError(f"Up to {MAX_SITES} web sites can be listed.")
    return out


MAX_ALLOW = 100
_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def clean_hosts(items) -> list[str]:
    """Extra web addresses a browser-only role may open without listing them as bookmarks (sign-in and redirect hosts, the other
    parts of one application). A host also covers its sub-domains. Accepts "login.example.com", "https://login.example.com/path", "*.example.com"."""
    if items is None:
        return []
    if isinstance(items, str):
        items = items.splitlines()
    if not isinstance(items, list):
        raise PolicyError("The list of allowed web sites is not valid.")
    out = []
    for it in items:
        s = str(it or "").strip().lower()
        if not s:
            continue
        if "://" in s:
            s = urlsplit(s).hostname or ""
        s = s.split("/")[0].split("?")[0]
        if s.startswith("*."):
            s = s[2:]
        s = s.rstrip(".")
        if ":" in s:                                              # a port makes no difference to which site it is
            s = s.rsplit(":", 1)[0]
        if not s or len(s) > 253 or not _HOST.match(s):
            raise PolicyError(f"“{str(it).strip()[:60]}” is not a web address. Use something like login.example.com.")
        if s not in out:
            out.append(s)
    if len(out) > MAX_ALLOW:
        raise PolicyError(f"Up to {MAX_ALLOW} extra web sites can be allowed.")
    return out


def config(person: str, title: str, sites: list[dict], restrict: bool, allow=()) -> dict:
    cfg = {"version": 1, "person": (person or "")[:80], "title": (title or "")[:80], "restrict": bool(restrict), "bookmarks": sites}
    if allow:                                                     # left out when empty, so machines built before this existed keep the same digest
        cfg["allow"] = list(allow)
    return cfg


def digest(cfg: dict) -> str:
    """What the machine should be showing. A different digest means the configuration disc must be rewritten before the next start."""
    return hashlib.sha256(json.dumps(cfg, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]


def config_iso(cfg: dict) -> bytes:
    """A tiny ISO 9660 disc, label VMOSKIOSK, holding kiosk.json. The browser reads it once at start-up."""
    data = json.dumps(cfg, ensure_ascii=False, indent=1).encode("utf-8")
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident=LABEL)     # Rock Ridge and Joliet both carry the real, lowercase name
    iso.add_fp(io.BytesIO(data), len(data), "/KIOSK.JSO;1", rr_name="kiosk.json", joliet_path="/kiosk.json")
    out = io.BytesIO()
    iso.write_fp(out)
    iso.close()
    return out.getvalue()


def read_config(iso_bytes: bytes) -> dict:
    """The inverse of config_iso (used by tests and by the self-check)."""
    iso = pycdlib.PyCdlib()
    iso.open_fp(io.BytesIO(iso_bytes))
    out = io.BytesIO()
    iso.get_file_from_iso_fp(out, joliet_path="/kiosk.json")
    iso.close()
    return json.loads(out.getvalue())
