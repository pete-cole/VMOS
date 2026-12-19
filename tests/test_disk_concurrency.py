"""The path between a running machine and its encrypted disk: reads never queue behind a flush, a flush waits for the drive outside the store's lock, and the disk server works on
many requests at once (answering in any order) without ever serving two that touch the same bytes in the wrong order."""
import asyncio
import random
import struct
import threading
import time

import pytest

import vmos.blockstore as bs
from vmos.blockstore import SECTOR, DiskStore
from vmos.nbd import INFLIGHT, REP, REQ, Export, NbdServer


def make(tmp_path, vault, sectors=64):
    return DiskStore.create(tmp_path / "vm", "vm1", sectors * SECTOR, vault.subkey("disk:vm1", 64), vault.subkey("mac:vm1"), vault.subkey("meta:vm1"), vault.admin_pub)


def sec(tag):
    return bytes([tag]) * SECTOR


# ---- the store ----------------------------------------------------------------------------------------------------

def test_reads_match_a_plain_model_for_every_size_and_position(tmp_path, vault):
    s = make(tmp_path, vault, sectors=40)
    model, rnd = bytearray(s.size), random.Random(7)
    for _ in range(300):
        off = rnd.randrange(0, s.size - 1)
        ln = rnd.choice([1, 7, 511, 512, 4095, 4096, 4097, 9000, 16384])
        ln = min(ln, s.size - off)
        data = bytes(rnd.choice([0, rnd.randrange(256)]) for _ in range(8)) * (ln // 8 + 1)
        data = data[:ln] if rnd.random() < .8 else bytes(ln)                               # some writes are all zero
        s.write(off, data)
        model[off:off + ln] = data
        roff = rnd.randrange(0, s.size)
        rln = min(rnd.choice([0, 1, 512, 4096, 5000, 20000]), s.size - roff)
        assert s.read(roff, rln) == bytes(model[roff:roff + rln])
    assert s.read(0, s.size) == bytes(model)                                              # the whole disk, once
    assert s.read(s.size - 3, 3) == bytes(model[-3:])                                      # the very end
    with pytest.raises(ValueError):
        s.read(s.size - 2, 3)
    with pytest.raises(ValueError):
        s.read(-1, 4)


def test_reads_and_writes_go_on_while_a_flush_waits_for_the_drive(tmp_path, vault, monkeypatch):
    s = make(tmp_path, vault)
    s.write(0, sec(1))
    inside, release, calls = threading.Event(), threading.Event(), []

    def slow(fd):
        calls.append(fd)
        inside.set()
        assert release.wait(5)

    monkeypatch.setattr(bs, "SYNC", slow)
    flusher = threading.Thread(target=s.flush, daemon=True)
    flusher.start()
    assert inside.wait(5)                                                                  # the flush is now waiting for the drive
    got = []
    worker = threading.Thread(target=lambda: (got.append(s.read(0, SECTOR)), s.write(SECTOR, sec(2)), got.append(s.read(SECTOR, SECTOR))), daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive() and got == [sec(1), sec(2)]                               # a read and a write both went through meanwhile
    assert flusher.is_alive()
    release.set()
    flusher.join(5)
    assert not flusher.is_alive()
    before = len(calls)
    s.flush()
    assert len(calls) > before                                                             # what was written while the first flush waited is saved by the next one
    again = len(calls)
    s.flush()
    assert len(calls) == again                                                             # and then there is nothing left to save


def test_a_flush_that_is_waiting_is_not_hurt_when_a_restore_point_swaps_the_log(tmp_path, vault, monkeypatch):
    s = make(tmp_path, vault)
    s.write(0, sec(1))
    s.take_snapshot("one")                                                                 # a log file is now open
    s.write(SECTOR, sec(2))
    inside, release, calls, failed = threading.Event(), threading.Event(), [], []

    def slow(fd):
        calls.append(fd)
        if len(calls) == 1:                                                                # only the first one waits
            inside.set()
            assert release.wait(5)

    monkeypatch.setattr(bs, "SYNC", slow)

    def flush():
        try:
            s.flush()
        except BaseException as e:                                                         # a handle closed under it would end here
            failed.append(e)

    flusher = threading.Thread(target=flush, daemon=True)
    flusher.start()
    assert inside.wait(5)
    snap = threading.Thread(target=lambda: s.take_snapshot("two"), daemon=True)            # closes the old log and opens a new one
    snap.start()
    snap.join(5)
    assert not snap.is_alive()
    release.set()
    flusher.join(5)
    assert not flusher.is_alive() and failed == []
    s.write(2 * SECTOR, sec(3))
    s.flush()                                                                              # and the new log is saved too
    assert s.read(SECTOR, SECTOR) == sec(2) and s.read(2 * SECTOR, SECTOR) == sec(3)


def test_a_flush_that_fails_is_tried_again_by_the_next_one(tmp_path, vault, monkeypatch):
    s = make(tmp_path, vault)
    s.write(0, sec(1))
    state = {"fail": True, "calls": 0}

    def flaky(fd):
        state["calls"] += 1
        if state["fail"]:
            raise OSError(5, "the drive said no")

    monkeypatch.setattr(bs, "SYNC", flaky)
    with pytest.raises(OSError):
        s.flush()
    state["fail"] = False
    n = state["calls"]
    s.flush()
    assert state["calls"] > n                                                              # the failed flush did not count as done


def test_many_threads_writing_reading_flushing_and_saving_restore_points_keep_every_byte(tmp_path, vault):
    sectors = 64
    s = make(tmp_path, vault, sectors=sectors)
    errors, stop = [], threading.Event()
    model = bytearray(s.size)
    lane = sectors // 4

    def writer(k):
        rnd = random.Random(k)
        try:
            for i in range(120):
                n = k * lane + rnd.randrange(lane - 1)
                data = bytes([rnd.randrange(1, 256)]) * (SECTOR * rnd.choice([1, 2]))
                s.write(n * SECTOR, data)
                model[n * SECTOR:n * SECTOR + len(data)] = data                            # each thread has its own lane of the disk, so the model needs no lock
                if s.read(n * SECTOR, len(data)) != data:
                    errors.append(f"lane {k} read back something else")
        except BaseException as e:
            errors.append(e)

    def background(fn):
        def run():
            try:
                while not stop.is_set():
                    fn()
            except BaseException as e:
                errors.append(e)
        return run

    pool = [threading.Thread(target=writer, args=(k,), daemon=True) for k in range(4)]
    side = [threading.Thread(target=background(s.flush), daemon=True), threading.Thread(target=background(lambda: (s.take_snapshot("auto"), time.sleep(.01))), daemon=True),
            threading.Thread(target=background(lambda: s.read(0, s.size)), daemon=True)]
    for t in pool + side:
        t.start()
    for t in pool:
        t.join(30)
    stop.set()
    for t in side:
        t.join(10)
    assert not errors and not any(t.is_alive() for t in pool + side)
    s.flush()
    assert s.read(0, s.size) == bytes(model)
    s.close()
    t = DiskStore.open(s.dir.parent, "vm1", s.dk, s.mk, s.metak, s.pub)
    assert t.read(0, t.size) == bytes(model)                                               # and it is all still there after the disk is opened again


# ---- the disk server ----------------------------------------------------------------------------------------------

class Fake:
    """A disk that records what is asked of it and can hold a request until the test lets it go."""
    size = 1 << 20

    def __init__(self):
        self.mem, self.log, self.gate = bytearray(self.size), [], {}
        self.mu, self.live, self.peak = threading.Lock(), 0, 0

    def _run(self, key, fn):
        with self.mu:
            self.live += 1
            self.peak = max(self.peak, self.live)
            self.log.append(("start", key))
        try:
            g = self.gate.get(key)
            if g is not None:
                assert g.wait(5), f"{key} was never let go"
            return fn()
        finally:
            with self.mu:
                self.live -= 1
                self.log.append(("end", key))

    def read(self, off, ln):
        return self._run(("r", off), lambda: bytes(self.mem[off:off + ln]))

    def write(self, off, data):
        def go():
            self.mem[off:off + len(data)] = data
        return self._run(("w", off), go)

    def flush(self):
        return self._run(("f", 0), lambda: None)

    def order(self, a, b):
        ev = [e for e in self.log if e[1] in (a, b)]
        return ev.index(("end", a)) < ev.index(("start", b))


class Client:
    def __init__(self, r, w, size):
        self.r, self.w, self.size, self.kind = r, w, size, {}

    @classmethod
    async def open(cls, path, name="d"):
        r, w = await asyncio.open_unix_connection(path)
        await r.readexactly(18)                                                            # NBDMAGIC, IHAVEOPT, the server's flags
        w.write(struct.pack(">I", 3))
        w.write(struct.pack(">QII", 0x49484156454F5054, 1, len(name)) + name.encode())
        size, _ = struct.unpack(">QH", await r.readexactly(10))
        return cls(r, w, size)

    def ask(self, typ, handle, off=0, ln=0, payload=b""):
        self.kind[handle] = (typ, ln)
        self.w.write(struct.pack(">IHHQQI", REQ, 0, typ, handle, off, ln) + payload)

    async def answer(self):
        magic, err, handle = struct.unpack(">IIQ", await asyncio.wait_for(self.r.readexactly(16), 5))
        assert magic == REP
        typ, ln = self.kind.pop(handle)
        return handle, err, (await self.r.readexactly(ln) if typ == 0 and not err else b"")

    async def finish(self):
        self.w.write(struct.pack(">IHHQQI", REQ, 0, 2, 0, 0, 0))
        await self.w.drain()
        self.w.close()


@pytest.fixture()
def server(tmp_path):
    srv = NbdServer(tmp_path / "nbd.sock")
    srv.start()
    yield srv
    srv.stop()


def go(coro):
    return asyncio.run(coro)


def test_a_slow_request_does_not_hold_up_the_ones_after_it(server, tmp_path):
    fake = Fake()
    fake.mem[0:4] = b"slow"
    fake.mem[SECTOR:SECTOR + 4] = b"fast"
    fake.gate[("r", 0)] = threading.Event()
    server.exports["d"] = Export(fake)

    async def run():
        c = await Client.open(server.path)
        c.ask(0, 1, 0, 4)                                                                  # held by the test
        c.ask(0, 2, SECTOR, 4)
        first = await c.answer()
        assert first == (2, 0, b"fast")                                                    # the later one came back first
        fake.gate[("r", 0)].set()
        assert await c.answer() == (1, 0, b"slow")
        await c.finish()

    go(run())


def test_requests_for_the_same_bytes_are_served_in_the_order_they_were_asked(server):
    fake = Fake()
    fake.gate[("w", 0)] = threading.Event()
    server.exports["d"] = Export(fake)

    async def run():
        c = await Client.open(server.path)
        c.ask(1, 1, 0, 4, b"new!")                                                         # a write, held
        c.ask(0, 2, 0, 4)                                                                  # a read of the same bytes, asked straight after: it must see the write
        c.ask(1, 3, 100, 2, b"zz")                                                         # a write somewhere else: free to go ahead
        assert (await c.answer())[0] == 3
        await asyncio.sleep(.2)
        assert ("start", ("r", 0)) not in fake.log                                         # the read has not touched the disk yet
        fake.gate[("w", 0)].set()
        got = {h: (e, d) for h, e, d in [await c.answer(), await c.answer()]}
        assert got[1] == (0, b"") and got[2] == (0, b"new!")
        await c.finish()

    go(run())


def test_a_flush_waits_for_every_write_asked_before_it(server):
    fake = Fake()
    fake.gate[("w", 0)] = threading.Event()
    server.exports["d"] = Export(fake)

    async def run():
        c = await Client.open(server.path)
        c.ask(1, 1, 0, 4, b"data")
        c.ask(3, 2)
        c.ask(0, 3, 500, 4)                                                                # a read of other bytes goes ahead of both
        assert (await c.answer())[0] == 3
        await asyncio.sleep(.2)
        assert ("start", ("f", 0)) not in fake.log
        fake.gate[("w", 0)].set()
        assert {(await c.answer())[0], (await c.answer())[0]} == {1, 2}
        assert fake.order(("w", 0), ("f", 0))                                              # the write was finished before the flush began
        await c.finish()

    go(run())


def test_no_more_than_the_limit_are_worked_on_at_once_and_all_are_answered(server):
    fake = Fake()
    for i in range(40):
        fake.gate[("r", i * SECTOR)] = threading.Event()
        fake.mem[i * SECTOR:i * SECTOR + 2] = bytes([i, i])
    server.exports["d"] = Export(fake)

    async def run():
        c = await Client.open(server.path)
        for i in range(40):
            c.ask(0, 100 + i, i * SECTOR, 2)
        await c.w.drain()
        await asyncio.sleep(.5)
        assert fake.peak == INFLIGHT                                                       # the rest wait to be read until there is room
        for g in fake.gate.values():
            g.set()
        got = [await c.answer() for _ in range(40)]
        assert sorted(h for h, _, _ in got) == list(range(100, 140))
        assert all(d == bytes([h - 100, h - 100]) for h, e, d in got if e == 0) and all(e == 0 for _, e, _ in got)
        await c.finish()

    go(run())


def test_a_machine_that_goes_away_with_requests_pending_leaves_nothing_running(server):
    fake = Fake()
    fake.gate[("r", 0)] = threading.Event()
    server.exports["d"] = Export(fake)

    async def run():
        c = await Client.open(server.path)
        c.ask(0, 1, 0, 4)
        await c.w.drain()
        await asyncio.sleep(.2)
        c.w.close()                                                                        # gone, without a word
        await asyncio.sleep(.2)
        fake.gate[("r", 0)].set()
        await asyncio.sleep(.3)
        assert fake.live == 0                                                              # the held request finished and nothing is left over
        c2 = await Client.open(server.path)                                                # and the server takes the next connection as usual
        c2.ask(0, 9, SECTOR, 1)
        assert await c2.answer() == (9, 0, b"\0")
        await c2.finish()

    go(run())


def test_a_real_disk_over_the_server_keeps_what_is_written_with_requests_in_flight(server, tmp_path, vault):
    s = make(tmp_path, vault, sectors=128)
    server.exports["d"] = Export(s)

    async def run():
        c = await Client.open(server.path)
        for i in range(64):
            c.ask(1, i, i * SECTOR, SECTOR, sec(i + 1))                                    # 64 writes without waiting for any answer
        c.ask(3, 1000)
        await c.w.drain()
        assert sorted([(await c.answer())[0] for _ in range(65)]) == list(range(64)) + [1000]
        for i in range(64):
            c.ask(0, 2000 + i, i * SECTOR, SECTOR)
        got = {h: d for h, e, d in [await c.answer() for _ in range(64)]}
        assert all(got[2000 + i] == sec(i + 1) for i in range(64))
        c.ask(0, 3000, 100 * SECTOR, 10)                                                   # a place nothing was written
        assert await c.answer() == (3000, 0, bytes(10))
        c.ask(0, 3001, s.size - 4, 8)                                                      # past the end: an error, not a crash
        h, e, d = await c.answer()
        assert (h, e, d) == (3001, 22, b"")
        await c.finish()

    go(run())
    assert s.read(0, 64 * SECTOR) == b"".join(sec(i + 1) for i in range(64))
