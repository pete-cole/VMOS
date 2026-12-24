"""Master File Index: SQLite (+FTS5) held in RAM, persisted only as an AES-256-GCM blob."""
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from .crypto import unwrap, wrap

SCHEMA = """
CREATE TABLE IF NOT EXISTS vms(id TEXT PRIMARY KEY, name TEXT, state TEXT, size INT, mem INT, cpus INT, created REAL, has_cdrom INT DEFAULT 0, net TEXT DEFAULT 'nat', profile TEXT DEFAULT 'virtio');
CREATE TABLE IF NOT EXISTS files(vm_id TEXT, path TEXT, size INT, mtime REAL, loc TEXT, version INT DEFAULT 1, fsid TEXT DEFAULT '', rel TEXT DEFAULT '', PRIMARY KEY(vm_id,path));
CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5(vm_id UNINDEXED, path, content, tokenize='porter unicode61');
CREATE TABLE IF NOT EXISTS favorites(id INTEGER PRIMARY KEY, kind TEXT, vm_id TEXT, path TEXT, label TEXT);
CREATE TABLE IF NOT EXISTS overlay(vm_id TEXT, path TEXT, version INT, blob TEXT, size INT, created REAL, status TEXT DEFAULT 'pending', detail TEXT DEFAULT '', sha TEXT DEFAULT '', base_sha TEXT DEFAULT '', fsid TEXT DEFAULT '', rel TEXT DEFAULT '', kind TEXT DEFAULT 'edit');
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE, role TEXT, salt TEXT, kt INT, km INT, kp INT, pub TEXT, wrapped_priv TEXT, disabled INT DEFAULT 0, created REAL, display TEXT DEFAULT '', state TEXT DEFAULT 'active', expires REAL DEFAULT 0, recpub TEXT DEFAULT '', sites TEXT DEFAULT '', hidden INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS roles(name TEXT PRIMARY KEY COLLATE NOCASE, kind TEXT, label TEXT, template TEXT DEFAULT '', mem INT DEFAULT 0, cpus INT DEFAULT 0, software TEXT DEFAULT '[]', folders TEXT DEFAULT '[]', idle_s INT DEFAULT 0, max_s INT DEFAULT 0, builtin INT DEFAULT 0, created REAL, machine TEXT DEFAULT '', sites TEXT DEFAULT '[]', restrict INT DEFAULT 0, allow TEXT DEFAULT '[]', net TEXT DEFAULT '{}');
CREATE TABLE IF NOT EXISTS templates(vm_id TEXT PRIMARY KEY, label TEXT, note TEXT DEFAULT '', created REAL);
CREATE TABLE IF NOT EXISTS preview_notes(id TEXT PRIMARY KEY, created REAL, kind TEXT, name TEXT DEFAULT '', who TEXT DEFAULT '', body TEXT, ip TEXT DEFAULT '', place TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS preview_visits(id TEXT PRIMARY KEY, at REAL, ip TEXT DEFAULT '', place TEXT DEFAULT '', who TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS keywraps(vm_id TEXT, subject TEXT, blob TEXT, created REAL, PRIMARY KEY(vm_id, subject));
"""


class Index:
    def __init__(self, path: Path, key: bytes):
        self.path, self.key, self.lock = Path(path), key, threading.RLock()
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        if self.path.exists():
            self._load(unwrap(key, self.path.read_bytes(), b"index"))
        self.db.executescript(SCHEMA)
        self._migrate()
        self._trim_system_files()

    # sqlite3 serialize()/deserialize() exist only on Python 3.11+. Ubuntu 22.04 ships 3.10, so fall back to the backup API
    # through a scratch file kept in RAM (tmpfs) and removed straight away.
    @staticmethod
    def _scratch():
        import tempfile
        d = "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else None
        fd, name = tempfile.mkstemp(prefix="vmos-idx-", dir=d)
        os.close(fd)
        return name

    def _load(self, data: bytes):
        if hasattr(self.db, "deserialize"):
            self.db.deserialize(data)
            return
        name = self._scratch()
        try:
            with open(name, "wb") as f:
                f.write(data)
            src = sqlite3.connect(name)
            try:
                src.backup(self.db)
            finally:
                src.close()
        finally:
            os.unlink(name)

    def _dump(self) -> bytes:
        if hasattr(self.db, "serialize"):
            return self.db.serialize()
        name = self._scratch()
        try:
            dst = sqlite3.connect(name)
            try:
                self.db.backup(dst)
            finally:
                dst.close()
            return Path(name).read_bytes()
        finally:
            os.unlink(name)

    MIGRATIONS = {"vms": [("profile", "TEXT DEFAULT 'virtio'"), ("mcpus", "INT DEFAULT 0")],
                  "users": [("display", "TEXT DEFAULT ''"), ("state", "TEXT DEFAULT 'active'"), ("expires", "REAL DEFAULT 0"), ("recpub", "TEXT DEFAULT ''"), ("sites", "TEXT DEFAULT ''"), ("hidden", "INT DEFAULT 0")],
                  "roles": [("machine", "TEXT DEFAULT ''"), ("sites", "TEXT DEFAULT '[]'"), ("restrict", "INT DEFAULT 0"), ("allow", "TEXT DEFAULT '[]'"), ("net", "TEXT DEFAULT '{}'")],
                  "files": [("fsid", "TEXT DEFAULT ''"), ("rel", "TEXT DEFAULT ''")],
                  "preview_notes": [("ip", "TEXT DEFAULT ''"), ("place", "TEXT DEFAULT ''")],
                  "overlay": [("status", "TEXT DEFAULT 'pending'"), ("detail", "TEXT DEFAULT ''"), ("sha", "TEXT DEFAULT ''"),
                              ("base_sha", "TEXT DEFAULT ''"), ("fsid", "TEXT DEFAULT ''"), ("rel", "TEXT DEFAULT ''"), ("kind", "TEXT DEFAULT 'edit'")]}

    def _migrate(self):
        """Vaults created by v0.1.0 lack some columns added later."""
        for table, cols in self.MIGRATIONS.items():
            have = {r["name"] for r in self.q(f"PRAGMA table_info({table})")}
            for name, ddl in cols:
                if name not in have:
                    self.x(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
                    if table == "overlay" and name == "status":
                        self.x("UPDATE overlay SET status='applied'")    # overlays from before delivery was tracked were already delivered

    def _compact(self, min_free=32 << 20):
        """The index lives in memory, and SQLite keeps pages it no longer needs. Give them back once there are many."""
        with self.lock:
            self.db.commit()
            ps, free = self.db.execute("PRAGMA page_size").fetchone()[0], self.db.execute("PRAGMA freelist_count").fetchone()[0]
            if free * ps >= min_free:
                self.db.execute("INSERT INTO fts(fts) VALUES('optimize')")                          # drop what deleted rows left in the search index too
                self.db.commit()
                self.db.execute("VACUUM")

    def _trim_system_files(self):
        """Earlier versions indexed every file of a Windows disk's own folders (several GB of text, kept in memory). Take those rows out once."""
        from .prefetch import WINDOWS_OWN_LIKE
        cond = " OR ".join("rel LIKE ?" for _ in WINDOWS_OWN_LIKE)
        vids = [r["vm_id"] for r in self.q("SELECT DISTINCT vm_id FROM files WHERE rel LIKE '/Windows/%'")]
        vids = [v for v in vids if self.q("SELECT 1 FROM files WHERE vm_id=? AND (rel LIKE '/Program Files/%' OR rel LIKE '/Users/%') LIMIT 1", v)]
        for v in vids:
            self.x(f"DELETE FROM fts WHERE rowid IN (SELECT fts.rowid FROM fts JOIN files f ON f.vm_id=fts.vm_id AND f.path=fts.path WHERE f.vm_id=? AND ({cond}))", v, *WINDOWS_OWN_LIKE)
            self.x(f"DELETE FROM files WHERE vm_id=? AND ({cond})", v, *WINDOWS_OWN_LIKE)
        if vids:
            self._compact(0)
            self.save()

    def save(self):
        with self.lock:
            self.db.commit()
            blob = wrap(self.key, self._dump(), b"index")
            tmp = self.path.with_suffix(".tmp")
            tmp.write_bytes(blob)
            os.replace(tmp, self.path)

    def q(self, sql, *a):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, a).fetchall()]

    def x(self, sql, *a):
        with self.lock:
            return self.db.execute(sql, a)

    # kv ---------------------------------------------------------------------------------------------------------
    def kv_get(self, k, default=None):
        r = self.q("SELECT v FROM kv WHERE k=?", k)
        return r[0]["v"] if r else default

    def kv_set(self, k, v):
        self.x("INSERT OR REPLACE INTO kv VALUES(?,?)", k, str(v))

    def kv_del(self, k):
        self.x("DELETE FROM kv WHERE k=?", k)

    def kv_list(self, prefix):
        return {r["k"]: r["v"] for r in self.q("SELECT k, v FROM kv WHERE k LIKE ? ESCAPE '\\'", prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")}

    # vms --------------------------------------------------------------------------------------------------------
    def add_vm(self, vid, name, size, mem, cpus, has_cdrom=False, net="nat", profile="virtio", mcpus=0):
        """mcpus: the machine's own guaranteed mCore floor (see cpuquota.py), or 0 for "the full amount cpus implies, no throttling at all" --
        every caller that does not know about mCores (templates, roles, kiosks, the appliance machines) leaves this at 0 and nothing changes."""
        self.x("INSERT INTO vms(id,name,state,size,mem,cpus,created,has_cdrom,net,profile,mcpus) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
               vid, name, "dormant", size, mem, cpus, time.time(), int(has_cdrom), net, profile, int(mcpus or 0))

    def update_vm(self, vid, **fields):
        allowed = {"name", "mem", "cpus", "profile", "mcpus"}
        for k, v in fields.items():
            if k in allowed and v is not None:
                self.x(f"UPDATE vms SET {k}=? WHERE id=?", v, vid)

    def vms(self):
        return self.q("SELECT * FROM vms ORDER BY created")

    def vm(self, vid):
        r = self.q("SELECT * FROM vms WHERE id=?", vid)
        if not r:
            raise KeyError(vid)
        return r[0]

    def set_state(self, vid, state):
        self.x("UPDATE vms SET state=? WHERE id=?", state, vid)

    def delete_vm(self, vid):
        for t in ("vms", "files", "fts", "favorites", "overlay", "keywraps", "templates"):
            self.x(f"DELETE FROM {t} WHERE {'id' if t == 'vms' else 'vm_id'}=?", vid)

    # files ------------------------------------------------------------------------------------------------------
    def replace_files(self, vid, entries):
        """entries: (path, size, mtime, loc, text[, fsid, rel])"""
        with self.lock:
            ver = {r["path"]: r["version"] for r in self.q("SELECT path,version FROM files WHERE vm_id=?", vid)}
            self.x("DELETE FROM files WHERE vm_id=?", vid)
            self.x("DELETE FROM fts WHERE vm_id=?", vid)
            for e in entries:
                p, size, mt, loc, text = e[:5]
                fsid, rel = (e[5], e[6]) if len(e) > 6 else ("", "")
                self.x("INSERT INTO files(vm_id,path,size,mtime,loc,version,fsid,rel) VALUES(?,?,?,?,?,?,?,?)", vid, p, size, mt, loc, ver.get(p, 1), fsid, rel)
                self.x("INSERT INTO fts VALUES(?,?,?)", vid, p, text or "")
            self._compact()

    def update_file(self, vid, path, size, text, version):
        with self.lock:
            if self.file(vid, path):
                self.x("UPDATE files SET size=?, mtime=?, version=? WHERE vm_id=? AND path=?", size, time.time(), version, vid, path)
            else:
                self.x("INSERT INTO files(vm_id,path,size,mtime,loc,version) VALUES(?,?,?,?,?,?)", vid, path, size, time.time(), "", version)
            self.x("DELETE FROM fts WHERE vm_id=? AND path=?", vid, path)
            self.x("INSERT INTO fts VALUES(?,?,?)", vid, path, text or "")

    def file(self, vid, path):
        r = self.q("SELECT * FROM files WHERE vm_id=? AND path=?", vid, path)
        return r[0] if r else None

    @staticmethod
    def _match(query):
        terms = [t.replace('"', "") for t in re.findall(r"\S+", query)]
        return " ".join(f'"{t}"*' for t in terms if re.search(r"\w", t))

    def search(self, query, limit=50):
        m = self._match(query)
        if not m:
            return []
        try:
            return self.q("""SELECT f.vm_id, v.name AS vm_name, v.state AS vm_state, f.path, f.size, f.mtime, f.version,
                               snippet(fts, 2, '[', ']', '…', 14) AS snippet
                             FROM fts JOIN files f ON f.vm_id=fts.vm_id AND f.path=fts.path
                             JOIN vms v ON v.id=f.vm_id WHERE fts MATCH ? ORDER BY rank LIMIT ?""", m, limit)
        except sqlite3.OperationalError:
            return []

    # favorites / overlay ----------------------------------------------------------------------------------------
    def add_favorite(self, kind, vid, path, label):
        return self.x("INSERT INTO favorites(kind,vm_id,path,label) VALUES(?,?,?,?)", kind, vid, path, label).lastrowid

    def favorites(self):
        return self.q("SELECT f.*, v.name AS vm_name FROM favorites f LEFT JOIN vms v ON v.id=f.vm_id")

    def del_favorite(self, fid):
        self.x("DELETE FROM favorites WHERE id=?", fid)

    def add_overlay(self, vid, path, blob, size, version=None, kind="edit", sha="", base_sha="", fsid="", rel=""):
        """Returns (version, rowid)."""
        with self.lock:
            ver = version or (self.q("SELECT MAX(version) m FROM overlay WHERE vm_id=? AND path=?", vid, path)[0]["m"] or 0) + 1
            cur = self.x("INSERT INTO overlay(vm_id,path,version,blob,size,created,status,kind,sha,base_sha,fsid,rel) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                         vid, path, ver, blob, size, time.time(), "pending", kind, sha, base_sha, fsid, rel)
            return ver, cur.lastrowid

    def overlay_latest(self, vid):
        return self.q("""SELECT o.rowid AS id, o.* FROM overlay o WHERE vm_id=? AND version=
                         (SELECT MAX(version) FROM overlay WHERE vm_id=o.vm_id AND path=o.path)""", vid)

    def overlay_pending(self, vid):
        return [o for o in self.overlay_latest(vid) if o["status"] in ("pending", "error", "unmapped")]

    def overlay_status(self, rowid, status, detail="", sha=None):
        self.x("UPDATE overlay SET status=?, detail=? WHERE rowid=?", status, detail[:300], rowid)
        if sha:
            self.x("UPDATE overlay SET sha=? WHERE rowid=?", sha, rowid)

    def overlay_all_latest(self):
        return self.q("""SELECT o.rowid AS id, o.vm_id, o.path, o.version, o.status, o.detail, o.created, v.name AS vm_name FROM overlay o
                         LEFT JOIN vms v ON v.id=o.vm_id WHERE o.version=(SELECT MAX(version) FROM overlay WHERE vm_id=o.vm_id AND path=o.path)
                         ORDER BY o.created DESC LIMIT 100""")

    _PRUNABLE_OVERLAY = """status='applied' OR version < (SELECT MAX(version) FROM overlay o2 WHERE o2.vm_id=overlay.vm_id AND o2.path=overlay.path)"""

    def prune_overlay(self) -> list[tuple]:
        """Removes overlay rows nothing will ever read again: an edit a later one has since replaced at the same path (no code ever looks past
        the latest version -- overlay_latest/overlay_pending/overlay_all_latest all filter to it), or one already written into its machine's
        disk ("applied", so there is nothing left pending for it). A "conflict", "unmapped" or "error" latest row is left alone -- those still
        need the person's attention, tracked by core.py's own pending-edits count. Returns [(vm_id, blob, size), ...] for every row removed, so
        the caller (core.py, which owns the actual encrypted files on disk -- this class only ever sees their names) can delete each one's own
        file; only the row here is this method's job. Also reclaims the space VACUUM would otherwise leave sitting unused."""
        with self.lock:
            rows = self.q(f"SELECT vm_id, blob, size FROM overlay WHERE {self._PRUNABLE_OVERLAY}")
            if rows:
                self.x(f"DELETE FROM overlay WHERE {self._PRUNABLE_OVERLAY}")
            removed = [(r["vm_id"], r["blob"], r["size"]) for r in rows]
        if removed:
            self._compact(0)
        return removed

    _FINDFILES_TABLES = ("files", "fts", "favorites", "keywraps")

    def cleanup_findfiles(self) -> dict:
        """Removes debris the Find files index can build up over time that prune_overlay() above does not touch -- that one is scoped to
        file EDITS (the overlay table) alone. Two kinds, both safe to remove on sight:

        - Rows in files, fts, favorites, keywraps or templates that still name a machine no longer in vms at all. Every machine-removal path
          this program has (core.py's delete_vm, drop_template, the Public Preview's revert) goes through core._purge_vm, which always calls
          delete_vm() above to take a machine's rows out of every one of these tables together -- so in ordinary operation this finds nothing.
          It exists as a defensive sweep against the one thing that could leave orphans behind: a crash or a forcibly-killed process partway
          through a removal, before delete_vm() has run or before save() has written the result. Finding rows here is not itself a sign that
          anything is wrong.
        - Duplicate fts rows for the same (vm_id, path). files has a real PRIMARY KEY(vm_id, path) and cannot carry a true duplicate; fts is a
          virtual table with no such constraint, so if a row were ever written twice for the same file -- again, only a crash partway through
          indexing a machine, interrupting replace_files()'s delete-then-insert, could do this -- every copy but one (the lowest rowid) is kept.

        Reclaims the space this frees with a forced VACUUM (and an fts optimize) regardless of how little that is, since this runs on an
        administrator's own request rather than the routine once-a-day threshold-gated _compact() above. Returns a count removed per table,
        for the job's own summary; a 0 everywhere means the index had nothing stale to clear."""
        with self.lock:
            removed = {t: self.x(f"DELETE FROM {t} WHERE vm_id NOT IN (SELECT id FROM vms)").rowcount for t in self._FINDFILES_TABLES}
            removed["templates"] = self.x("DELETE FROM templates WHERE vm_id NOT IN (SELECT id FROM vms)").rowcount
            removed["duplicate_fts"] = self.x(
                "DELETE FROM fts WHERE rowid NOT IN (SELECT MIN(rowid) FROM fts GROUP BY vm_id, path)").rowcount
            if any(removed.values()):
                self._compact(0)
                self.save()
        return removed

    def stats(self) -> dict:
        """A snapshot of what this in-memory index actually holds right now -- for the Performance page's own "what's using the memory" list,
        and to gauge what prune_overlay() above would reclaim before running it. db_bytes is this database's real footprint (SQLite
        page_count * page_size, the same number VACUUM would shrink); counts are per table; overlay_prunable and overlay_prunable_bytes are how
        many overlay rows prune_overlay() would remove, and their recorded file sizes added up, without actually removing them."""
        with self.lock:
            ps = self.db.execute("PRAGMA page_size").fetchone()[0]
            pages = self.db.execute("PRAGMA page_count").fetchone()[0]
            tables = {t: self.q(f"SELECT COUNT(*) n FROM {t}")[0]["n"] for t in ("vms", "files", "fts", "favorites", "overlay", "keywraps", "templates")}
            p = self.q(f"SELECT COUNT(*) n, COALESCE(SUM(size),0) b FROM overlay WHERE {self._PRUNABLE_OVERLAY}")[0]
        return {"db_bytes": ps * pages, "tables": tables, "overlay_prunable": p["n"], "overlay_prunable_bytes": p["b"]}
