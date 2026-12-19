"""Saving this server's configuration to one file, and putting it back on another server.

The file holds what makes this server THIS server, and nothing big: the vault's header (the two password wraps, the admin key's public half and every paired phone's wrapped copy),
the index without any machines (people, roles, firewall, VPN and cloud hub settings, the GitHub key, the terminal key, version history of the firewall and so on), the activity log,
the phone pairings, the phone app's signing key, the vulnerability settings and the HTTPS certificate with its authority. It leaves out machines, templates, restore points, backups,
installer discs and the search index of files: all of that is either large or describes machines that will not be on the other server.

It is protected by the vault itself. Everything but the vault header (which is already wrapped by the two passwords, exactly as it is on the disk) is encrypted with a key made from the
vault's master key, so the file can be opened only with the volume password of the server it came from. A new server that restores it gets the same master key, the same passwords and the same
phone slots, so the people, the passwords and the paired phones all work there as they did here.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import socket
import tempfile
import time
import zlib
from pathlib import Path

from cryptography.exceptions import InvalidTag

from .audit import Audit
from .crypto import derive, hkdf, unwrap, wrap
from .index import Index

MAGIC = b"VMOSCONFIG1\n"
AAD = b"vmos-config"
LABEL = "config-backup"
MAX_FILE = 48 << 20                       # the most a saved file (or an upload of one) may weigh
MAX_RAW = 256 << 20                       # the most it may unpack to
TLS_FILES = ("ca.pem", "ca.key", "cert.pem", "key.pem")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{0,79}\Z")
PART_RE = re.compile(r"^vault/(phoneapp|vuln)/([a-z0-9][a-z0-9\-]{0,79})\.enc\Z")
ONE_FILE = ("vault/index.enc", "vault/audit.log", "vault/approvals.json")
DROP_KV = {"last_backup", "backup_try", "ever_opened", "last_workspace", "staging:cloned_at"}   # facts about this server's machines and backups
KEEP_BEFORE = 3                           # how many "before the restore" copies of the old files stay in the vault folder


class ConfigError(Exception):
    """Something to say to the administrator as it stands."""


def allowed(name: str) -> bool:
    if name in ONE_FILE:
        return True
    m = PART_RE.match(name)
    if m:
        return not (m.group(1) == "vuln" and m.group(2).startswith("m-"))          # m-<id>: what one machine's software looks like. Those machines are not carried over
    return name.startswith("tls/") and name[4:] in TLS_FILES


# ---- saving ---------------------------------------------------------------------------------------------------------------------------------------
def stripped_index(core) -> tuple[bytes, dict]:
    """The index as an encrypted blob with every machine taken out of it, and what that left out."""
    src = core.index
    dst = Index(Path(tempfile.gettempdir()) / "vmos-config-index.none", core.vault.subkey("index"))        # a path nobody saves to
    try:
        with src.lock:
            src.db.commit()
            src.db.backup(dst.db)
        n = lambda sql: dst.q(sql)[0]["n"]                                                              # noqa: E731
        counts = {"people": n("SELECT COUNT(*) n FROM users"), "roles": n("SELECT COUNT(*) n FROM roles"), "machines": n("SELECT COUNT(*) n FROM vms") - n("SELECT COUNT(*) n FROM templates"),
                  "templates": n("SELECT COUNT(*) n FROM templates"), "roles_with_template": n("SELECT COUNT(*) n FROM roles WHERE template != ''")}
        vids = {r["id"] for r in dst.q("SELECT id FROM vms")}
        for r in dst.q("SELECT k FROM kv"):
            if r["k"] in DROP_KV or any(part in vids for part in r["k"].split(":")):                       # net:<machine>, uefi:<machine>, ...
                dst.kv_del(r["k"])
        for t in ("vms", "files", "fts", "favorites", "overlay", "keywraps", "templates"):
            dst.x(f"DELETE FROM {t}")
        dst.x("UPDATE roles SET template=''")
        dst._compact(0)
        blob = wrap(dst.key, dst._dump(), b"index")
    finally:
        dst.db.close()
    return blob, counts


def make(core, tls: dict | None = None, tls_note: str = "", now: float | None = None) -> tuple[bytes, dict]:
    """The file's bytes and a summary. tls: {"cert.pem": bytes, ...} as read from /etc/vmos/tls (by the root helper, which can read the authority's key)."""
    now = time.time() if now is None else now
    vault = Path(core.cfg.vault_dir)
    files: dict[str, bytes] = {}
    files["vault/index.enc"], counts = stripped_index(core)
    for n in ("audit.log", "approvals.json"):
        try:
            files[f"vault/{n}"] = (vault / n).read_bytes()
        except OSError:
            pass
    for sub in ("phoneapp", "vuln"):
        for p in sorted((vault / sub).glob("*.enc")):
            if allowed(f"vault/{sub}/{p.name}"):
                files[f"vault/{sub}/{p.name}"] = p.read_bytes()
    for n in TLS_FILES:
        if tls and tls.get(n):
            files[f"tls/{n}"] = bytes(tls[n])
    hdr = json.loads(Path(core.vault.hp).read_text())
    approvals = json.loads(files["vault/approvals.json"]) if "vault/approvals.json" in files else {}
    phones = len(hdr.get("phone_slots", {}))
    head = {"format": 1, "made": int(now), "from": socket.gethostname(), "vault": hdr}
    hb = json.dumps(head, separators=(",", ":")).encode()
    payload = zlib.compress(json.dumps({"files": {k: base64.b64encode(v).decode() for k, v in files.items()}, "counts": counts, "head_sha": hashlib.sha256(hb).hexdigest()}).encode(), 6)
    data = MAGIC + len(hb).to_bytes(4, "big") + hb + wrap(core.vault.subkey(LABEL), payload, AAD)
    info = {"size": len(data), "files": len(files), "phones": phones, "phone_pairings": len((approvals.get("phones") or {})), **counts,
            "certificate": any(k.startswith("tls/") for k in files), "ca_key": "tls/ca.key" in files, "certificate_note": tls_note or ("" if any(k.startswith("tls/") for k in files) else "The certificate was not included.")}
    return data, info


# ---- opening --------------------------------------------------------------------------------------------------------------------------------------
def _check_header(vh) -> dict:
    try:
        k = vh["kdf"]
        t, m, p = int(k["t"]), int(k["m"]), int(k["p"])
        for f in ("vol_salt", "wrapped_mk", "admin_salt", "wrapped_admin", "admin_pub"):
            bytes.fromhex(vh[f])
    except (KeyError, TypeError, ValueError):
        raise ConfigError("That is not a Yado One configuration file (its header is damaged).") from None
    if not (1 <= t <= 20 and 8 <= m <= (2 << 20) and 1 <= p <= 16):                    # a file must not be able to ask for an absurd amount of memory
        raise ConfigError("That file asks for settings Yado One will not use, so it was not opened.")
    return {"t": t, "m": m, "p": p}


def open_file(data: bytes, volume_password: str) -> dict:
    """Check the file and open it with the volume password of the server it was saved from. Nothing is written. Returns head, mk (the vault's master key), files, counts."""
    if len(data) > MAX_FILE:
        raise ConfigError("That file is too big to be a Yado One configuration.")
    if not data.startswith(MAGIC) or len(data) < len(MAGIC) + 4 + 64:
        raise ConfigError("That is not a Yado One configuration file.")
    n = int.from_bytes(data[len(MAGIC):len(MAGIC) + 4], "big")
    start = len(MAGIC) + 4
    if n < 2 or n > (1 << 20) or len(data) < start + n + 28:
        raise ConfigError("That is not a Yado One configuration file (it is cut short).")
    hb = data[start:start + n]
    try:
        head = json.loads(hb)
        vh = head["vault"]
    except (ValueError, KeyError, TypeError):
        raise ConfigError("That is not a Yado One configuration file (its header is damaged).") from None
    k = _check_header(vh)
    try:
        mk = unwrap(derive(volume_password, bytes.fromhex(vh["vol_salt"]), k["t"], k["m"], k["p"]), bytes.fromhex(vh["wrapped_mk"]), b"mk")
    except InvalidTag:
        raise ConfigError("That is not the volume password of the server this file was saved from.") from None
    try:
        raw = unwrap(hkdf(mk, LABEL), data[start + n:], AAD)
        d = zlib.decompressobj()
        doc = json.loads(d.decompress(raw, MAX_RAW))
        if d.unconsumed_tail:
            raise ConfigError("That file unpacks to far more than a configuration should, so it was not opened.")
        if doc.get("head_sha") != hashlib.sha256(hb).hexdigest():
            raise ValueError("header")
        files = {name: base64.b64decode(b) for name, b in doc["files"].items()}
    except ConfigError:
        raise
    except (InvalidTag, ValueError, KeyError, TypeError, zlib.error):
        raise ConfigError("The file is damaged, or it was changed after it was saved.") from None
    bad = [name for name in files if not allowed(name)]
    if bad or "vault/index.enc" not in files:
        raise ConfigError("The file holds something a Yado One configuration never has, so it was not used.")
    return {"head": head, "mk": mk, "files": files, "counts": doc.get("counts") or {}}


def summary(opened: dict) -> dict:
    """What the person is shown before anything is replaced."""
    f, c, h = opened["files"], opened["counts"], opened["head"]
    approvals = {}
    try:
        approvals = json.loads(f.get("vault/approvals.json", b"{}"))
    except ValueError:
        pass
    return {"made": h.get("made"), "from": str(h.get("from") or "")[:80], "people": c.get("people", 0), "roles": c.get("roles", 0), "phones": len(h["vault"].get("phone_slots", {})),
            "phone_pairings": len((approvals.get("phones") or {})), "certificate": "tls/cert.pem" in f and "tls/key.pem" in f, "ca_key": "tls/ca.key" in f,
            "left_out": {"machines": c.get("machines", 0), "templates": c.get("templates", 0)}, "roles_with_template": c.get("roles_with_template", 0)}


# ---- putting it back ------------------------------------------------------------------------------------------------------------------------------
def _put(path: Path, data: bytes, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def apply(vault_dir: Path, opened: dict, now: float | None = None) -> dict:
    """Write the file's vault files in place of this server's own. The old ones are kept in config-before-restore-<time>/ inside the vault folder. The caller has locked the vault first,
    so nothing running will save over what is written here, and restarts VMOS afterwards."""
    now = time.time() if now is None else now
    vault_dir = Path(vault_dir)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    keep = vault_dir / f"config-before-restore-{stamp}"
    keep.mkdir(parents=True, mode=0o700, exist_ok=True)
    for n in ("header.json", "index.enc", "audit.log", "approvals.json"):
        if (vault_dir / n).is_file():
            shutil.copy2(vault_dir / n, keep / n)
    for sub in ("phoneapp", "vuln"):
        for p in (vault_dir / sub).glob("*.enc"):
            if allowed(f"vault/{sub}/{p.name}"):
                (keep / sub).mkdir(exist_ok=True, mode=0o700)
                shutil.copy2(p, keep / sub / p.name)
    olds = sorted(p for p in vault_dir.glob("config-before-restore-*") if p.is_dir())
    for old in olds[:-KEEP_BEFORE]:
        shutil.rmtree(old, ignore_errors=True)
    files = opened["files"]
    for sub in ("phoneapp", "vuln"):                                                        # what the other server had of these, and nothing this one made on its own
        for p in (vault_dir / sub).glob("*.enc"):
            if allowed(f"vault/{sub}/{p.name}"):
                p.unlink(missing_ok=True)
    for name in ("vault/approvals.json", "vault/audit.log"):
        if name not in files:
            (vault_dir / name[6:]).unlink(missing_ok=True)
    for name, data in sorted(files.items()):
        if name.startswith("vault/") and name != "vault/index.enc":
            _put(vault_dir / name[6:], data)
    _put(vault_dir / "index.enc", files["vault/index.enc"])                                 # the index and the header only make sense as a pair: written last, the header very last
    _put(vault_dir / "header.json", json.dumps(opened["head"]["vault"], indent=1).encode())
    Audit(vault_dir / "audit.log", hkdf(opened["mk"], "audit")).log("config.restored", saved_at=opened["head"].get("made"), saved_on=str(opened["head"].get("from") or "")[:80], files=len(files))
    return {"kept_in": keep.name, "files": len(files)}
