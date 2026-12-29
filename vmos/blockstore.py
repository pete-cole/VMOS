"""SPFA-SSD: encrypted, sparse, sector-addressed disk store with undo-log snapshots.

disk.xts      AES-256-XTS, 4 KiB sectors, tweak = sector number. All-zero ciphertext == never written (reads as zeros).
snap/<id>.undo  pre-images (ciphertext) of sectors first overwritten after snapshot <id>. State at T_i = current disk with
                undo logs n..i applied newest->oldest. Pruning the oldest snapshot = deleting one file.
Non-Deletion: a snapshot carries an Ed25519 admin signature; rotation refuses to prune it without an admin override.
"""
import json
import os
import struct
import threading
import time
import uuid
from pathlib import Path
from .crypto import SECTOR, mac, unwrap, wrap, xts
from .vault import verify_sig

ZERO = bytes(SECTOR)
SYNC = getattr(os, "fdatasync", os.fsync)                    # the data and what is needed to find it again, not the file's modified time (which every write changes and every fsync would then have to save too)
REC = 8 + SECTOR + 32
PREPATCH_KEEP = 3 * 86400                                  # seconds a restore point made before an update is safe from the automatic saves
DPAGE = 4096                                               # the "changed since the last backup" map is kept on the drive a page at a time: DPAGE bytes cover DPAGE * 8 sectors


class RotationBlocked(Exception):
    def __init__(self, snap_id):
        super().__init__(f"oldest snapshot {snap_id} is protected (Non-Deletion); admin override required")
        self.snap_id = snap_id


class IntegrityError(Exception):
    pass


class DiskStore:
    def __init__(self, vm_dir, vm_id, disk_key, mac_key, meta_key, admin_pub, max_snaps=4, name="disk0"):
        self.dir, self.vm_id, self.name = Path(vm_dir) / name, vm_id, name
        self.dk, self.mk, self.metak, self.pub, self.max = disk_key, mac_key, meta_key, admin_pub, max_snaps
        self.lock = threading.RLock()
        self.written = 0                                      # bytes the machine has written since this store was opened (read by VMOS to tell a busy machine from an idle one)
        self.fd = self._logfd = self._dfd = None
        self._dpages = set()                                  # pages of the "changed" map that differ from what dirty.bin holds on the drive
        self._wgen, self._synced = 1, 0                       # _wgen counts changes (writes, a new log file); _synced is the count the drive is known to hold: they differ when a flush has work to do (the first flush always does the whole job)
        self._seen, self._pending = bytearray(), 0            # _seen: one bit per sector whose old contents are already in the newest undo log (a bitmap: its size depends on the disk, not on how much was written)

    # ---- lifecycle -------------------------------------------------------------------------------------------------
    @classmethod
    def create(cls, vm_dir, vm_id, size, *keys, name="disk0", **kw):
        s = cls(vm_dir, vm_id, *keys, name=name, **kw)
        size = (size + SECTOR - 1) // SECTOR * SECTOR
        (s.dir / "snap").mkdir(parents=True, exist_ok=True)
        with open(s.dir / "disk.xts", "wb") as f:
            f.truncate(size)
        s.meta = {"size": size, "snaps": []}
        s.dirty = bytearray((size // SECTOR + 7) // 8)
        s._save()
        s._open()
        return s

    @classmethod
    def open(cls, vm_dir, vm_id, *keys, name="disk0", **kw):
        s = cls(vm_dir, vm_id, *keys, name=name, **kw)
        s.meta = json.loads(unwrap(s.metak, (s.dir / "meta.enc").read_bytes(), b"meta"))
        want = (s.meta["size"] // SECTOR + 7) // 8
        saved = bytearray((s.dir / "dirty.bin").read_bytes()) if (s.dir / "dirty.bin").exists() else bytearray()
        s.dirty = saved[:want] + bytearray(max(0, want - len(saved)))   # a file that stops early (only the changed pages are written) means "unchanged" for the rest
        s._open()
        return s

    def _open(self):
        self.fd = os.open(self.dir / "disk.xts", os.O_RDWR)
        self._attach_log()

    def _save(self):
        tmp = self.dir / "meta.tmp"
        tmp.write_bytes(wrap(self.metak, json.dumps(self.meta).encode(), b"meta"))
        os.replace(tmp, self.dir / "meta.enc")

    @property
    def size(self):
        return self.meta["size"]

    @property
    def snaps(self):
        return self.meta["snaps"]

    def flush(self):
        """Everything the machine has written so far is made safe on the drive. A flush with nothing new to save costs nothing, and the "changed" map is saved a page at a time
        (rewriting all of it, 2 MiB for a 64 GB disk, on every flush a running Windows asks for was most of the time a Windows machine spent waiting for its disk).
        The wait for the drive happens OUTSIDE the lock, on copies of the file handles (so a log that is swapped for a new one meanwhile cannot pull a handle away): the machine's reads
        and writes carry on while a flush is on its way. Called from a place that already holds the lock (a restore point being made) it simply waits there, as it always did."""
        with self.lock:
            gen, pend = self._wgen, self._pending
            need, fds = gen != self._synced, []
            if need:
                try:
                    for f in (self._logfd, self.fd):                  # the undo log first, then the data it protects
                        if f is not None:
                            fds.append(os.dup(f))
                except BaseException:
                    for f in fds:
                        os.close(f)
                    raise
        try:
            for f in fds:
                SYNC(f)
        finally:
            for f in fds:
                os.close(f)
        with self.lock:
            if need and self._synced < gen:
                self._synced = gen                                 # a write made while we waited keeps its newer number: the next flush saves it
            if self._dpages:
                if self._dfd is None:
                    self._dfd = os.open(self.dir / "dirty.bin", os.O_RDWR | os.O_CREAT, 0o666)
                for pg in sorted(self._dpages):
                    os.pwrite(self._dfd, bytes(self.dirty[pg * DPAGE:(pg + 1) * DPAGE]), pg * DPAGE)
                self._dpages.clear()
            self._pending = max(0, self._pending - pend)

    def close(self):
        self.flush()
        for fd in (self.fd, self._logfd, self._dfd):
            if fd is not None:
                os.close(fd)
        self.fd = self._logfd = self._dfd = None

    # ---- sector I/O ------------------------------------------------------------------------------------------------
    def _get(self, n):
        ct = os.pread(self.fd, SECTOR, n * SECTOR)
        return bytes(SECTOR) if ct == ZERO or len(ct) < SECTOR else xts(self.dk, n, ct, False)

    def _put(self, n, ct):
        self._cow(n)
        os.pwrite(self.fd, ct, n * SECTOR)
        self.dirty[n >> 3] |= 1 << (n & 7)
        self._dpages.add(n >> 15)                              # 15: DPAGE * 8 = 32768 sectors a page
        self._wgen += 1

    def read(self, off, ln):
        """Reading takes no lock: the drive is read in one go and decrypted here, so a read never waits for another request, for a flush, or for a write to a different place,
        and several reads wait for the drive at the same time. (A sector that is being written at this very moment may be read half-changed: a machine that reads what it is
        writing gets no promise from a real disk either.)"""
        if off < 0 or ln < 0 or off + ln > self.size:
            raise ValueError("read out of range")
        if not ln:
            return b""
        first, last = off // SECTOR, (off + ln - 1) // SECTOR
        want = (last - first + 1) * SECTOR
        raw = os.pread(self.fd, want, first * SECTOR)
        while len(raw) < want:                                    # a short answer is rare (the end of the file, an interrupted call): ask for the rest, and what is not there reads as empty
            more = os.pread(self.fd, want - len(raw), first * SECTOR + len(raw))
            if not more:
                raw += bytes(want - len(raw))
                break
            raw += more
        out = bytearray()
        for i in range(last - first + 1):
            ct = raw[i * SECTOR:(i + 1) * SECTOR]
            out += ZERO if ct == ZERO else xts(self.dk, first + i, ct, False)
        skip = off - first * SECTOR
        return bytes(out[skip:skip + ln])

    def write(self, off, data):
        with self.lock:
            if off < 0 or off + len(data) > self.size:
                raise ValueError("write out of range")
            self.written += len(data)
            pos = 0
            while pos < len(data):
                n, o = divmod(off + pos, SECTOR)
                take = min(SECTOR - o, len(data) - pos)
                if take == SECTOR:
                    plain = data[pos:pos + SECTOR]
                else:
                    b = bytearray(self._get(n))
                    b[o:o + take] = data[pos:pos + take]
                    plain = bytes(b)
                self._put(n, ZERO if plain == ZERO else xts(self.dk, n, plain, True))
                pos += take

    def data_extents(self):
        """(start, end) byte ranges that hold anything at all. The disk file is sparse, so a mostly empty 80 GB disk is walked in moments."""
        end, pos = os.fstat(self.fd).st_size, 0
        while pos < end:
            try:
                start = os.lseek(self.fd, pos, os.SEEK_DATA)
            except OSError:                               # ENXIO: nothing but empty space is left
                return
            stop = os.lseek(self.fd, start, os.SEEK_HOLE)
            yield start // SECTOR * SECTOR, -(-stop // SECTOR) * SECTOR
            pos = stop

    # ---- undo logs / snapshots -------------------------------------------------------------------------------------
    def _lp(self, sid):
        return self.dir / "snap" / f"{sid}.undo"

    def _attach_log(self):
        if self._logfd is not None:
            os.close(self._logfd)
            self._logfd = None
        self._seen = bytearray()
        self._wgen += 1                                      # a new log file is made below: the next flush saves it too
        if self.snaps:
            sid = self.snaps[-1]["id"]
            seen = bytearray((self.size // SECTOR + 7) // 8)
            try:
                for n, _ in self._read_log(sid):             # streamed, so opening a disk whose update wrote many gigabytes costs time, never memory
                    if n >> 3 < len(seen):
                        seen[n >> 3] |= 1 << (n & 7)
            except IntegrityError:
                # This restore point's undo log is damaged -- e.g. a write of it was cut off when the disk filled up. The live disk itself is
                # untouched; only this one restore point is unusable. Opening the disk MUST NOT fail over that, or the machine cannot start at all.
                # Quarantine the damaged point (kept in the list, flagged, so it is never silently restored to) and start a fresh one to log into.
                self.snaps[-1]["damaged"] = True
                fresh = {"id": uuid.uuid4().hex[:12], "created": time.time(), "kind": "auto", "sig": None}
                self.snaps.append(fresh)
                self._save()
                self._seen = bytearray((self.size // SECTOR + 7) // 8)
                self._logfd = os.open(self._lp(fresh["id"]), os.O_WRONLY | os.O_APPEND | os.O_CREAT)
                return
            self._seen = seen
            self._logfd = os.open(self._lp(sid), os.O_WRONLY | os.O_APPEND | os.O_CREAT)

    def _cow(self, n):
        if self._logfd is None or self._seen[n >> 3] >> (n & 7) & 1:
            return
        rec = struct.pack("<Q", n) + os.pread(self.fd, SECTOR, n * SECTOR)
        os.write(self._logfd, rec + mac(self.mk, self.snaps[-1]["id"].encode(), rec))
        self._seen[n >> 3] |= 1 << (n & 7)
        self._pending += 1
        if self._pending >= 256:
            os.fsync(self._logfd)
            self._pending = 0

    def _read_log(self, sid):
        """Every (sector, saved ciphertext) of one undo log, each record checked on the way. Read a record at a time: a restore point made before a Windows update can be many gigabytes."""
        p = self._lp(sid)
        if not p.exists():
            return
        key = sid.encode()
        with open(p, "rb", buffering=4 << 20) as f:
            while len(b := f.read(REC)) == REC:           # a torn trailing record (crash) is ignored
                rec, tag = b[:8 + SECTOR], b[8 + SECTOR:]
                if mac(self.mk, key, rec) != tag:
                    raise IntegrityError(f"restore point {sid} is damaged: its saved changes failed their integrity check")
                yield struct.unpack("<Q", rec[:8])[0], rec[8:]

    def _drop(self, i):
        s = self.snaps.pop(i)
        self._lp(s["id"]).unlink(missing_ok=True)
        self._save()

    def take_snapshot(self, kind="auto", overflow=False):
        with self.lock:
            if len(self.snaps) >= self.max and not overflow:
                if self.snaps[0].get("sig"):
                    raise RotationBlocked(self.snaps[0]["id"])
                if kind == "auto" and self.snaps[0].get("kind") == "pre-patch" and time.time() - self.snaps[0]["created"] < PREPATCH_KEEP:
                    return None                                  # the restore point made before an update is what the person rolls back to: five-minute saves must not push it out
                self._drop(0)
            self.flush()
            snap = {"id": uuid.uuid4().hex[:12], "created": time.time(), "kind": kind, "sig": None}
            self.snaps.append(snap)
            self._save()
            self._attach_log()
            return snap

    def protect_msg(self, sid):
        return f"protect:{self.vm_id}:{sid}".encode()

    def protect(self, sid, sig_hex):
        if not verify_sig(self.pub, self.protect_msg(sid), sig_hex):
            raise IntegrityError("bad admin signature")
        self._find(sid)["sig"] = sig_hex
        self._save()

    def unprotect(self, sid):
        self._find(sid)["sig"] = None
        self._save()

    def _find(self, sid):
        for s in self.snaps:
            if s["id"] == sid:
                return s
        raise KeyError(sid)

    def prune_oldest(self):
        """Admin-authorised override of Non-Deletion rotation."""
        with self.lock:
            if self.snaps:
                self._drop(0)

    def verify(self):
        """Health-check every restore point: read its saved data and check each record, flagging any whose undo log fails as damaged. A log can be
        many gigabytes, so this is on demand, never on every open. Returns the snaps list (newest last)."""
        with self.lock:
            changed = False
            for s in self.snaps:
                if s.get("damaged"):
                    continue
                try:
                    for _ in self._read_log(s["id"]):
                        pass
                except IntegrityError:
                    s["damaged"] = True
                    changed = True
            if changed:
                self._save()
            return list(self.snaps)

    def drop_snapshot(self, sid):
        """Remove one restore point by id -- for a damaged one, whose saved data is already lost. The newest point is where changes are being saved
        right now, so it is never removed this way; a locked point must be unlocked first."""
        with self.lock:
            i = next((k for k, s in enumerate(self.snaps) if s["id"] == sid), None)
            if i is None:
                raise KeyError(sid)
            if self.snaps[i].get("sig"):
                raise RotationBlocked(sid)
            if i == len(self.snaps) - 1:
                raise IntegrityError("the newest restore point is where changes are being saved now and cannot be removed")
            self._drop(i)

    def restore(self, sid, progress=None):
        """Put the disk back to how it was at a restore point. progress(step, done, total) is told how far it has got, so a person can watch: step is "check" (every saved
        change is read and verified, nothing is written yet), "keep" (the state as it is now is kept as a restore point of its own), "write" (the old contents are put back)
        or "flush" (making sure it is all on the drive); done and total count the saved changes read so far and in all."""
        note = progress or (lambda *a: None)
        with self.lock:
            ids = [s["id"] for s in self.snaps]
            i = ids.index(sid)
            bad = next((s["id"] for s in self.snaps[i:] if s.get("damaged")), None)
            if bad:                                     # a damaged restore point in the range cannot be read back; say so plainly instead of failing mid-way with a MAC error
                raise IntegrityError(f"restore point {bad} is damaged (its saved changes were lost, most likely when the disk filled up), so this rollback cannot be done. Delete that restore point, then roll back to a later one.")
            self.flush()
            logs = ids[i:]                              # oldest -> newest: for a sector saved more than once, the oldest saved copy is the state at the restore point
            total = max(1, sum(self._lp(lid).stat().st_size for lid in logs if self._lp(lid).exists()))
            at = 0
            note("check", 0, total)
            for lid in logs:                            # everything is checked before anything is written, so a damaged log changes nothing
                for _ in self._read_log(lid):
                    at += REC
                    if at // REC % 1024 == 0:
                        note("check", min(at, total), total)
            note("keep", 0, total)
            self.take_snapshot("pre-restore", overflow=True)   # keeps the pre-restore state recoverable
            done = bytearray((self.size // SECTOR + 7) // 8)
            at = 0
            note("write", 0, total)
            for lid in logs:                            # streamed, with one bit per sector to say it was put back: memory does not grow with the size of the logs
                for n, ct in self._read_log(lid):
                    at += REC
                    if n >> 3 < len(done) and not done[n >> 3] >> (n & 7) & 1:
                        done[n >> 3] |= 1 << (n & 7)
                        self._put(n, ct)
                    if at // REC % 1024 == 0:
                        note("write", min(at, total), total)
            note("flush", total, total)
            self.flush()
            while len(self.snaps) > self.max and not self.snaps[0].get("sig"):
                self._drop(0)

    def forget_after(self, sid) -> bool:
        """Right after restore(sid): the disk IS that restore point now, so everything saved since (earlier visitors' work on a machine of the Public Preview) can go for good, and the
        point starts an empty log. Says False, with nothing removed, when a later point is locked: a locked point is never removed by itself."""
        with self.lock:
            i = [s["id"] for s in self.snaps].index(sid)
            later = self.snaps[i + 1:]
            if any(s.get("sig") for s in later):
                return False
            self.flush()
            del self.snaps[i + 1:]
            self._save()                                    # the list first: until the files below are gone, the kept point's own log still leads back to exactly this disk
            for s in later:
                self._lp(s["id"]).unlink(missing_ok=True)
            if self._logfd is not None:
                os.close(self._logfd)
                self._logfd = None
            self._lp(sid).unlink(missing_ok=True)
            self._attach_log()
            return True

    # ---- sealing under other keys ---------------------------------------------------------------------------------
    def _extent_bytes(self):
        return sum(b - a for a, b in self.data_extents()) + sum(os.path.getsize(self._lp(s["id"])) for s in self.snaps if self._lp(s["id"]).exists())

    def rekey_into(self, vm_dir, disk_key, mac_key, meta_key, progress=None):
        """Write a copy of this disk, restore points and all, under three other keys, as <vm_dir>/<name>. This disk is left as it was.
        Everything is checked on the way: a restore point that fails its authentication stops the copy, so nothing damaged is carried over."""
        with self.lock:
            self.flush()
            dst = DiskStore(vm_dir, self.vm_id, disk_key, mac_key, meta_key, self.pub, max_snaps=self.max, name=self.name)
            (dst.dir / "snap").mkdir(parents=True, exist_ok=True)
            total, done = self._extent_bytes() or 1, 0

            def conv(n, ct):
                if ct == ZERO or len(ct) < SECTOR:
                    return ZERO
                plain = xts(self.dk, n, ct, False)
                return ZERO if plain == ZERO else xts(disk_key, n, plain, True)

            with open(dst.dir / "disk.xts", "wb") as f:
                f.truncate(self.size)
            dst.dirty = bytearray((self.size // SECTOR + 7) // 8)
            out = os.open(dst.dir / "disk.xts", os.O_WRONLY)
            try:
                for a, b in self.data_extents():
                    off, b = a, min(b, self.size)
                    while off < b:
                        take = min(1 << 20, b - off)
                        blob = os.pread(self.fd, take, off)
                        for i in range(0, len(blob) - SECTOR + 1, SECTOR):
                            n = (off + i) // SECTOR
                            ct = conv(n, blob[i:i + SECTOR])
                            if ct != ZERO:
                                os.pwrite(out, ct, n * SECTOR)
                                dst.dirty[n >> 3] |= 1 << (n & 7)
                        off, done = off + take, done + take
                        if progress:
                            progress(min(1.0, done / total))
                os.fsync(out)
            finally:
                os.close(out)
            for s in self.snaps:                                # each restore point's saved sectors, read with the old keys and written with the new ones
                with open(dst._lp(s["id"]), "wb") as f:
                    for n, ct in self._read_log(s["id"]):
                        rec = struct.pack("<Q", n) + conv(n, ct)
                        f.write(rec + mac(mac_key, s["id"].encode(), rec))
                        done += REC
                    f.flush()
                    os.fsync(f.fileno())
                if progress:
                    progress(min(1.0, done / total))
            dst.meta = json.loads(json.dumps(self.meta))
            dst._save()
            (dst.dir / "dirty.bin").write_bytes(bytes(dst.dirty))   # every sector counts as new for the next backup, which is then complete under the new keys
            return dst.dir

    # ---- differential backup ---------------------------------------------------------------------------------------
    def dirty_bytes(self):
        """How big the next differential backup of this disk will be."""
        with self.lock:
            return int.from_bytes(self.dirty, "little").bit_count() * REC

    def full_export_bytes(self):
        """Roughly how big the next full backup of this disk will be: its data extents, before the all-zero sectors inside them are skipped (cheap --
        just the extent map, no data read) -- so the real figure export_full_plain ends up writing can be a little smaller than this."""
        with self.lock:
            return sum(end - start for start, end in self.data_extents())

    def export_diff(self, out):
        with self.lock:
            self.flush()
            n_done = 0
            with open(out, "wb") as f:
                f.write(b"VMOSBK1\n" + json.dumps({"vm": self.vm_id, "disk": self.name, "size": self.size}).encode() + b"\n")
                for n in range(self.size // SECTOR):
                    if self.dirty[n >> 3] >> (n & 7) & 1:
                        rec = struct.pack("<Q", n) + os.pread(self.fd, SECTOR, n * SECTOR)
                        f.write(rec + mac(self.mk, b"bk", rec))
                        n_done += 1
            self.dirty = bytearray(len(self.dirty))
            self._dpages.update(range((len(self.dirty) + DPAGE - 1) // DPAGE))   # the whole map is saved as empty
            self.flush()
            return n_done

    def reset_dirty(self):
        """Mark every sector as unchanged since the last export, without reading or writing any sector data. Used after an export that already covered every sector (a VM
        Backup "full" backup, vmbackup.py), so the very next incremental export is relative to this point, the same way export_diff resets it after an ordinary export."""
        with self.lock:
            self.dirty = bytearray(len(self.dirty))
            self._dpages.update(range((len(self.dirty) + DPAGE - 1) // DPAGE))
            self.flush()

    def import_diff(self, path):
        with self.lock, open(path, "rb") as f:
            assert f.readline() == b"VMOSBK1\n"
            f.readline()
            while len(b := f.read(REC)) == REC:
                rec, tag = b[:8 + SECTOR], b[8 + SECTOR:]
                if mac(self.mk, b"bk", rec) != tag:
                    raise IntegrityError("backup record failed authentication")
                self._put(struct.unpack("<Q", rec[:8])[0], rec[8:])
            self.flush()

    # ---- plaintext export for VM Backups (vmbackup.py) --------------------------------------------------------------
    # Same record shape as export_diff/import_diff (MAGIC, REC = 8-byte sector + SECTOR bytes + 32-byte MAC), but each record's SECTOR bytes
    # are this disk's PLAINTEXT, not its own ciphertext: plaintext compresses, ciphertext (being indistinguishable from random) does not. A VM
    # Backup compresses and then encrypts the finished, merged file as one piece, under its own key, so a backup is not tied to this disk's keys
    # and can be restored into a different machine, or on a different server, as long as the backup's own key can be found again (vmbackup.py).
    def export_diff_plain(self, out, progress=None):
        """Like export_diff: every sector changed since the last export (full or incremental), and resets the dirty map. Held sectors that became
        all zero are still written (a sector the guest explicitly zeroed is still a change), exactly as export_diff already does.

        progress, if given, is called every megabyte or so with the number of plaintext bytes just written, and may raise to stop the export
        early -- the caller's own cleanup then discards whatever this wrote. Cancelled partway, the dirty map is deliberately NOT reset below, so
        these sectors are still seen as changed next time."""
        with self.lock:
            self.flush()
            n_done, batched = 0, 0
            with open(out, "wb") as f:
                f.write(b"VMOSBK1\n" + json.dumps({"size": self.size}).encode() + b"\n")
                for n in range(self.size // SECTOR):
                    if self.dirty[n >> 3] >> (n & 7) & 1:
                        rec = struct.pack("<Q", n) + self._get(n)
                        f.write(rec + mac(self.mk, b"bk", rec))
                        n_done += 1
                        if progress:
                            batched += SECTOR
                            if batched >= (1 << 20):
                                progress(batched)
                                batched = 0
                if progress and batched:
                    progress(batched)
            self.reset_dirty()
            return n_done

    def export_full_plain(self, out, progress=None):
        """Every sector this disk holds (its data extents), skipping any that are in fact all zero -- a VM Backup's "full" baseline. Resets the
        dirty map too, so the very next export_diff_plain is a true incremental from this point. Reads in large batches, like rekey_into, not a
        sector at a time, since a full backup walks the whole disk rather than just what changed.

        progress, if given, is called once per batch (about a megabyte) with the bytes just read, and may raise to stop the export early -- see
        export_diff_plain for what that leaves behind."""
        with self.lock:
            self.flush()
            n_done = 0
            with open(out, "wb") as f:
                f.write(b"VMOSBK1\n" + json.dumps({"size": self.size}).encode() + b"\n")
                for a, end in self.data_extents():
                    off, end = a, min(end, self.size)
                    while off < end:
                        take = min(1 << 20, end - off)
                        blob = os.pread(self.fd, take, off)
                        for i in range(0, len(blob) - SECTOR + 1, SECTOR):
                            n = (off + i) // SECTOR
                            ct = blob[i:i + SECTOR]
                            plain = ZERO if ct == ZERO else xts(self.dk, n, ct, False)
                            if plain != ZERO:
                                rec = struct.pack("<Q", n) + plain
                                f.write(rec + mac(self.mk, b"bk", rec))
                                n_done += 1
                        off += take
                        if progress:
                            progress(take)
            self.reset_dirty()
            return n_done
