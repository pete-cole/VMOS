"""Minimal NBD (newstyle, fixed) server over unix sockets. QEMU attaches here, so the guest disk is decrypted
on demand, sector by sector, and plaintext is never written to the host filesystem."""
import asyncio
import os
import struct
import threading

REQ, REP, OPT_REP = 0x25609513, 0x67446698, 0x3E889045565A9


class Export:
    def __init__(self, store, readonly=False):
        self.store, self.ro = store, readonly

    @property
    def flags(self):
        return 1 | 4 | (2 if self.ro else 0)


class NbdServer:
    def __init__(self, sock_path):
        self.path, self.exports = str(sock_path), {}
        self.loop = self.server = None

    def start(self):
        ready = threading.Event()

        def run():
            self.loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self.loop)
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
            while True:
                magic, _, typ, handle, off, ln = struct.unpack(">IHHQQI", await r.readexactly(28))
                if magic != REQ or typ == 2:
                    break
                err, out = 0, b""
                try:
                    if typ == 0:
                        out = await asyncio.to_thread(st.read, off, ln)
                    elif typ == 1:
                        payload = await r.readexactly(ln)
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
                w.write(struct.pack(">IIQ", REP, err, handle) + (out if not err else b""))
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        except asyncio.CancelledError:
            pass
        finally:
            try:
                w.close()
            except RuntimeError:
                pass
