"""The database server's own records, kept apart from the vault so that the databases can carry on while VMOS is locked (same design as dirstate.py).

Two small files live next to the data disk (the vault's folder for the directory), both readable only by the VMOS service user:

    key.wrap     the database server's disk key, wrapped with a key that only an unlocked vault can make. After the whole server restarts, the first unlock unwraps it and hands it to the
                 runner (dirrun.py); from then on the runner holds it in memory and locks and restarts of VMOS do not need it again.
    state.enc    the database server's settings, the alerts that were read, who was in the powerful groups, the network port it uses and any audit events from while VMOS was locked,
                 encrypted with a key made from the directory's own key (so, like the data disk, only someone holding that key can read it).

Nothing here stores a database password: they are shown once, when they are made."""
from __future__ import annotations

import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag

from .crypto import hkdf, unwrap, wrap

KEY_FILE = "key.wrap"
STATE_FILE = "state.enc"
MAX_QUEUE = 300                                   # audit events kept while VMOS is locked (the newest win)
_AAD_KEY, _AAD_STATE = b"vmos-db-key-v1", b"vmos-db-state-v1"


class StateError(Exception):
    pass


def _write(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)


def has_key(vm_dir) -> bool:
    return (Path(vm_dir) / KEY_FILE).is_file()


def has_state(vm_dir) -> bool:
    return (Path(vm_dir) / STATE_FILE).is_file()


def wrap_key(vm_dir, vault_key: bytes, dbkey: bytes):
    """vault_key: what the unlocked vault derives for this (vault.subkey). Only an unlocked VMOS can open the file again."""
    if len(dbkey) != 32:
        raise StateError("The database key must be 32 bytes.")
    _write(Path(vm_dir) / KEY_FILE, wrap(vault_key, dbkey, _AAD_KEY))


def unwrap_key(vm_dir, vault_key: bytes) -> bytes:
    try:
        return unwrap(vault_key, (Path(vm_dir) / KEY_FILE).read_bytes(), _AAD_KEY)
    except FileNotFoundError:
        raise StateError("The database server's key file is missing.") from None
    except (InvalidTag, ValueError):
        raise StateError("The database server's key file cannot be opened with this vault's key.") from None


def load_state(vm_dir, dbkey: bytes) -> dict:
    try:
        raw = (Path(vm_dir) / STATE_FILE).read_bytes()
    except FileNotFoundError:
        return {}
    try:
        doc = json.loads(unwrap(hkdf(dbkey, "db:state", 32), raw, _AAD_STATE))
    except (InvalidTag, ValueError):
        raise StateError("The database server's records cannot be opened with its key.") from None
    return doc if isinstance(doc, dict) else {}


def save_state(vm_dir, dbkey: bytes, doc: dict):
    _write(Path(vm_dir) / STATE_FILE, wrap(hkdf(dbkey, "db:state", 32), json.dumps(doc, separators=(",", ":")).encode(), _AAD_STATE))


def erase(vm_dir):
    for name in (KEY_FILE, STATE_FILE):
        try:
            os.unlink(Path(vm_dir) / name)
        except OSError:
            pass
