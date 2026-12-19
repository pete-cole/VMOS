"""Minimal NBD (newstyle, fixed) server over unix sockets. QEMU attaches here, so the guest disk is decrypted
on demand, sector by sector, and plaintext is never written to the host filesystem."""
import asyncio
import os
import struct
import threading
from concurrent.futures import ThreadPoolExecutor

REQ, REP, OPT_REP = 0x25609513, 0x67446698, 0x3E889045565A9
INFLIGHT = 16                                       # requests of one machine being worked on at once (a Windows disk is given many at a time; the next one is read only when there is room)
WORKERS = 48                                        # threads that wait for the drive on behalf of all machines (made as they are needed; the standard pool is the processor count plus four, too few when several machines wait at once)


class Export:
    def __init__(self, store, readonly=False):
        self.store, self.ro = store, readonly

    @property
    def flags(self):
        return 1 | 4 | (2 if self.ro else 0)


class NbdServer:
    def __init__(self, sock_path):
        self.path, self.exports = str(sock_path), {}
        self.loop = self.server = self.pool = None

    def start(self):
        ready = threading.Event()

        def run():
            self.loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self.loop)
            self.pool = ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="nbd")
            self.loop.set_default_executor(self.pool)
            if os.path.exists(self.path):
                os.unlink(self.path)
            self.server = self.loop.run_until_complete(asyncio.start_unix_server(self._client, path=self.path))
            os.chmod(self.path, 0o600)
            ready.set()
            self.loop.run_forever()

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        ready.wait(5)

    def stop(self):
        if self.loop:
            async def shutdown():
                self.server.close()
                tasks = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
                for t in tasks:
                    t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

            asyncio.run_coroutine_threadsafe(shutdown(), self.loop).result(5)
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(3)
            if self.pool:
                self.pool.shutdown(wait=False)
        if os.path.exists(self.path):
            os.unlink(self.path)

    async def _client(self, r, w):
        def reply(opt, typ, data=b""):
            w.write(struct.pack(">QIII", OPT_REP, opt, typ, len(data)) + data)

        try:
            w.write(b"NBDMAGIC" + struct.pack(">QH", 0x49484156454F5054, 3))
            cflags = struct.unpack(">I", await r.readexactly(4))[0]
            ex = None
            while ex is None:
                _, opt, ln = struct.unpack(">QII", await r.readexactly(16))
                data = await r.readexactly(ln) if ln else b""
                if opt == 1:
                    ex = self.exports.get(data.decode(errors="replace"))
                    if ex is None:
                        return
                    w.write(struct.pack(">QH", ex.store.size, ex.flags) + (b"" if cflags & 2 else bytes(124)))
                elif opt in (6, 7):
                    nl = struct.unpack(">I", data[:4])[0]
                    e = self.exports.get(data[4:4 + nl].decode(errors="replace"))
                    if e is None:
                        reply(opt, 0x80000006)
                        continue
                    reply(opt, 3, struct.pack(">HQH", 0, e.store.size, e.flags))
                    reply(opt, 1)
                    if opt == 7:
                        ex = e
                elif opt == 2:
                    reply(opt, 1)
                    await w.drain()
                    return
                else:
                    reply(opt, 0x80000001)
                await w.drain()
            await w.drain()
            st = ex.store
            room, reply_mu = asyncio.Semaphore(INFLIGHT), asyncio.Lock()
            busy = {}                                   # task -> (is a write, first byte, last byte + 1): the requests being worked on
            done = set()

            def waits_for(typ, off, ln):
                """The earlier requests this one must wait for: the ones that touch the same bytes where one of the two writes, and for a flush, every write before it. Everything else
                goes ahead at the same time, and in the end the disk holds what it would have held had the requests been served one after another."""
                if typ == 3:
                    return [t for t, (wr, _, _) in busy.items() if wr]
                end = off + ln
                return [t for t, (wr, a, b) in busy.items() if (wr or typ == 1) and a < end and off < b]

            async def serve(typ, handle, off, ln, payload, before):
                err, out = 0, b""
                try:
                    if before:
                        await asyncio.wait(before)
                    if typ == 0:
                        out = await asyncio.to_thread(st.read, off, ln)
                    elif typ == 1:
                        if ex.ro:
                            err = 1
                        else:
                            await asyncio.to_thread(st.write, off, payload)
                    elif typ == 3:
                        await asyncio.to_thread(st.flush)
                    else:
                        err = 22
                except ValueError:
                    err = 22
                except Exception:
                    err = 5
                finally:
                    busy.pop(asyncio.current_task(), None)
                    room.release()
                try:
                    async with reply_mu:                # a reply is written whole, one at a time; they may leave in any order, the handle says which request each answers
                        w.write(struct.pack(">IIQ", REP, err, handle) + (out if not err else b""))
                        await w.drain()
                except (ConnectionError, OSError):      # the other end has gone: nobody is waiting for the answer
                    pass

            try:
                while True:
                    magic, _, typ, handle, off, ln = struct.unpack(">IHHQQI", await r.readexactly(28))
                    if magic != REQ or typ == 2:
                        break
                    payload = await r.readexactly(ln) if typ == 1 else None
                    await room.acquire()
                    before = waits_for(typ, off, ln if typ in (0, 1) else 0)
                    t = asyncio.create_task(serve(typ, handle, off, ln, payload, before))
                    busy[t] = (typ == 1, off, off + (ln if typ in (0, 1) else 0))
                    done.add(t)
                    t.add_done_callback(done.discard)
            finally:
                if done:                                # what was asked of the disk is finished (or cancelled) before the connection goes: nothing is still using it afterwards
                    await asyncio.gather(*done, return_exceptions=True)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        except asyncio.CancelledError:
            pass
        finally:
            try:
                w.close()
            except RuntimeError:
                pass
