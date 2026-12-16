#!/usr/bin/env python3
"""The VMOS hub relay: passes encrypted WireGuard packets between phones and VMOS, and can read none of them.

Each phone has a "lane": a pair of UDP ports on this machine. A phone sends to the first port of its lane; VMOS (which dials out from your home network, so no hole is needed in
your router) sends to the second. The relay copies each packet from one side to the other. The tunnel itself is between the phone and VMOS (WireGuard, with keys that never come
here), so a break-in on this machine gives an attacker nothing to read and no way into VMOS: at worst the connection is cut.

Each lane also carries a small mailbox for the phone approval feature: sealed messages (it cannot read them) are kept for two minutes and handed to whichever of the two ends is listening.
A listener is registered only after it echoes a cookie made for its own address, and every mailbox datagram carries a 16-byte check made from a public key of the lane.

What the relay still checks, only to keep junk out and the lanes steady:
  * a packet must have the shape of a WireGuard message (type, length, and for the two handshake messages the "mac1" field);
  * the VMOS side of a lane only counts when it comes from the address VMOS last connected from over SSH (the control command records it);
  * the phone side cannot be moved to another address by a data packet while the phone is still being heard from; only a proper handshake can;
  * a lane may not send faster than a fixed number of packets a second.
Nothing is written about what a packet holds. The counters it keeps (packets, bytes, when each side was last heard) are all `vmos-hub-ctl status` can show.

Standard library only. Runs as its own unprivileged user, on ports above 1024, and needs no capability."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import signal
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))          # (python -I leaves out the script's own folder; this one is root's and nobody else can write to it)
import hubproto as P  # noqa: E402

STATE_DIR = os.environ.get("VMOS_HUB_STATE", "/var/lib/vmos-hub")
STATS_FILE = os.environ.get("VMOS_HUB_STATS", "/run/vmos-hub-relay/stats.json")
CONF_FILE = os.environ.get("VMOS_HUB_CONF", "/etc/vmos-hub/hub.conf")
VMOS_IP_FRESH_S = 900                  # VMOS says hello every two minutes; after this long without it the VMOS side is closed
STALE_S = 60                           # a phone silent for this long may be heard from a new address by any valid packet
SWITCH_GAP_S = 2.0                     # a handshake may move a phone's address at most this often
BIND_HOST = "0.0.0.0"                  # IPv4 only, on purpose


def read_conf() -> dict:
    """KEY=VALUE lines. Only the keys below are read, and every value is checked."""
    out = {"pps": 4000, "lo": P.DEFAULT_PORTS[0], "hi": P.DEFAULT_PORTS[1]}
    try:
        for ln in open(CONF_FILE, encoding="ascii", errors="replace"):
            k, _, v = ln.strip().partition("=")
            if k == "LANE_PPS" and v.isdigit() and 50 <= int(v) <= 100000:
                out["pps"] = int(v)
            elif k == "PORT_MIN" and v.isdigit():
                out["lo"] = int(v)
            elif k == "PORT_MAX" and v.isdigit():
                out["hi"] = int(v)
    except OSError:
        pass
    try:
        P.check_ports(out["lo"], out["hi"])
    except P.ProtoError:
        out["lo"], out["hi"] = P.DEFAULT_PORTS
    return out


class Bucket:
    """A token bucket: `rate` packets a second, bursts of twice that."""
    __slots__ = ("rate", "tokens", "at")

    def __init__(self, rate):
        self.rate, self.tokens, self.at = float(rate), float(rate) * 2, time.monotonic()

    def take(self, now) -> bool:
        self.tokens = min(self.rate * 2, self.tokens + (now - self.at) * self.rate)
        self.at = now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True


class Lane:
    def __init__(self, spec, pps):
        self.id, self.phone_port, self.vmos_port = spec["id"], int(spec["phone_port"]), int(spec["vmos_port"])
        self.phone_pub, self.vmos_pub = P.key_bytes(spec["phone_pub"]), P.key_bytes(spec["vmos_pub"])
        self.spec = {k: spec[k] for k in ("id", "phone_pub", "vmos_pub", "phone_port", "vmos_port")}
        self.phone_addr = self.vmos_addr = None
        self.phone_seen = self.vmos_seen = self.last_switch = None
        self.phone_tr = self.vmos_tr = None                    # the two sockets
        self.bucket = Bucket(pps)
        self.mb_listen = {"phone": None, "vmos": None}           # side -> [address, when it last said hello]
        self.mb_q = {"phone": [], "vmos": []}                    # side -> [(message, when it arrived)] waiting for that side
        self.n = {"mb_in": 0, "mb_out": 0, "mb_bad": 0, "phone_in": 0, "phone_out": 0, "vmos_in": 0, "vmos_out": 0, "bytes_up": 0, "bytes_down": 0, "junk": 0, "limited": 0, "foreign": 0, "no_peer": 0, "held": 0}

    def view(self, now):
        age = lambda t: None if t is None else round(now - t, 1)         # noqa: E731
        return {**self.n, "phone_port": self.phone_port, "vmos_port": self.vmos_port, "phone_age": age(self.phone_seen), "vmos_age": age(self.vmos_seen)}


class Side(asyncio.DatagramProtocol):
    def __init__(self, relay, lane, side):
        self.relay, self.lane, self.side = relay, lane, side

    def connection_made(self, transport):
        if self.side == "phone":
            self.lane.phone_tr = transport
        else:
            self.lane.vmos_tr = transport

    def error_received(self, exc):                                # an ICMP "port unreachable" from a phone that went away: nothing to do
        pass

    def datagram_received(self, data, addr):
        try:
            if data[:4] == P.MB_MAGIC:
                self.relay.mailbox(self.lane, self.side, data, addr, time.monotonic())
                return
            (self.from_phone if self.side == "phone" else self.from_vmos)(data, addr, time.monotonic())
        except Exception:                                         # one bad packet must never stop the relay
            self.lane.n["junk"] += 1

    def _valid(self, data, receiver_pub):
        k = P.packet_kind(data)
        if not k or not P.mac1_ok(data, k, receiver_pub):
            self.lane.n["junk"] += 1
            return 0
        return k

    def from_phone(self, data, addr, now):
        ln = self.lane
        k = self._valid(data, ln.vmos_pub)                         # a packet for VMOS: its mac1 is made with VMOS's public key
        if not k:
            return
        if not ln.bucket.take(now) or not self.relay.global_bucket.take(now):
            ln.n["limited"] += 1
            return
        if ln.phone_addr != addr:
            fresh = ln.phone_addr is None or ln.phone_seen is None or now - ln.phone_seen > STALE_S
            by_handshake = k in (P.HANDSHAKE_INIT, P.HANDSHAKE_RESP) and (ln.last_switch is None or now - ln.last_switch >= SWITCH_GAP_S)
            if not (fresh or by_handshake):
                ln.n["held"] += 1                                 # someone else's packet while the phone is still being heard from: not followed
                return
            ln.phone_addr, ln.last_switch = addr, now
        ln.phone_seen = now
        ln.n["phone_in"] += 1
        ln.n["bytes_up"] += len(data)
        if ln.vmos_addr is None or ln.vmos_tr is None:
            ln.n["no_peer"] += 1
            return
        ln.vmos_tr.sendto(data, ln.vmos_addr)
        ln.n["vmos_out"] += 1

    def from_vmos(self, data, addr, now):
        ln = self.lane
        if not self.relay.vmos_ip_ok() or addr[0] != self.relay.vmos_ip:
            ln.n["foreign"] += 1                                  # not from the address VMOS connected from: ignored without an answer
            return
        k = self._valid(data, ln.phone_pub)                        # a packet for the phone: its mac1 is made with the phone's public key
        if not k:
            return
        if not ln.bucket.take(now) or not self.relay.global_bucket.take(now):
            ln.n["limited"] += 1
            return
        ln.vmos_addr, ln.vmos_seen = addr, now
        ln.n["vmos_in"] += 1
        ln.n["bytes_down"] += len(data)
        if ln.phone_addr is None or ln.phone_tr is None:
            ln.n["no_peer"] += 1
            return
        ln.phone_tr.sendto(data, ln.phone_addr)
        ln.n["phone_out"] += 1


class Relay:
    def __init__(self):
        self.cookie_key = os.urandom(32)                           # makes the cookies; new at every start, so an old cookie is useless
        self.lanes: dict[str, Lane] = {}
        self.conf = read_conf()
        self.global_bucket = Bucket(self.conf["pps"] * 8)
        self.vmos_ip, self.vmos_ip_at = "", 0.0
        self.lanes_stamp = None
        self.started = time.time()
        self.loop = None

    # ---- the mailbox of a lane
    def cookie(self, addr, now_s=None, back=0) -> bytes:
        minute = int((time.time() if now_s is None else now_s) // 60) - back
        return hmac.new(self.cookie_key, f"{addr[0]}|{addr[1]}|{minute}".encode(), hashlib.sha256).digest()[:16]

    def mailbox(self, ln, side, data, addr, now):
        """One mailbox datagram that arrived on `side`'s port of lane `ln`. Nothing is answered unless it is well formed and carries the lane's check."""
        other = "vmos" if side == "phone" else "phone"
        tr = ln.phone_tr if side == "phone" else ln.vmos_tr
        got = P.mb_unpack(data, ln.vmos_pub if side == "phone" else ln.phone_pub)       # a phone's datagram is checked with VMOS's public key, VMOS's with the phone's (as WireGuard's mac1)
        if got is None or tr is None:
            ln.n["mb_bad"] += 1
            return
        if not ln.bucket.take(now) or not self.global_bucket.take(now):
            ln.n["limited"] += 1
            return
        typ, body = got
        ln.n["mb_in"] += 1
        wall = time.time()
        for q in ln.mb_q.values():                                  # what is too old goes
            q[:] = [(m, t) for (m, t) in q if now - t < P.MB_TTL_S]
        if typ == P.MB_HELLO:
            if len(body) != 16 or not any(hmac.compare_digest(body, self.cookie(addr, wall, b)) for b in (0, 1)):
                tr.sendto(P.mb_pack(P.MB_COOKIE, self.cookie(addr, wall), None), addr)          # not proven to be at that address yet: here is the cookie to send back
                return
            ln.mb_listen[side] = [addr, now]
            tr.sendto(P.mb_pack(P.MB_ACK, bytes([min(len(ln.mb_q[side]), 255)]), None), addr)
            for m, _ in ln.mb_q[side]:
                tr.sendto(P.mb_pack(P.MB_MSG, m, None), addr)
                ln.n["mb_out"] += 1
        elif typ == P.MB_MSG:
            if not 1 <= len(body) <= P.MB_MAX_MSG:
                ln.n["mb_bad"] += 1
                return
            q = ln.mb_q[other]
            if not any(m == body for m, _ in q):
                q.append((body, now))
                del q[:-P.MB_QUEUE]
            there = ln.mb_listen[other]
            sent = 0
            otr = ln.vmos_tr if other == "vmos" else ln.phone_tr
            if there and otr is not None and now - there[1] < P.MB_LISTEN_S:
                otr.sendto(P.mb_pack(P.MB_MSG, body, None), there[0])
                ln.n["mb_out"] += 1
                sent = 1
            tr.sendto(P.mb_pack(P.MB_ACK, bytes([sent]), None), addr)
        elif typ == P.MB_DROP:
            me = ln.mb_listen[side]
            if len(body) == P.MB_TAG and me and me[0] == addr:           # only the listener may say a message of its own is done
                ln.mb_q[side] = [(m, t) for (m, t) in ln.mb_q[side] if P.mb_tag(m) != body]

    def vmos_ip_ok(self) -> bool:
        return bool(self.vmos_ip) and time.time() - self.vmos_ip_at < VMOS_IP_FRESH_S

    def read_state(self):
        try:
            with open(os.path.join(STATE_DIR, "vmos-ip"), encoding="ascii") as f:
                d = json.load(f)
            self.vmos_ip, self.vmos_ip_at = str(d.get("ip", "")), float(d.get("at", 0))
        except (OSError, ValueError, TypeError):
            self.vmos_ip, self.vmos_ip_at = "", 0.0

    def load_lanes(self):
        path = os.path.join(STATE_DIR, "lanes.json")
        try:
            st = os.stat(path)
            stamp = (st.st_mtime_ns, st.st_size)
            if stamp == self.lanes_stamp:
                return
            self.lanes_stamp = stamp                                  # (so a file that cannot be used is complained about once, not every second)
            with open(path, encoding="ascii") as f:
                raw = json.load(f)
            specs = {}
            for s in raw.get("lanes", [])[:200]:
                P.check_lanes([{"id": s.get("id"), "phone_pub": s.get("phone_pub"), "vmos_pub": s.get("vmos_pub")}])
                if not (self.conf["lo"] <= int(s["phone_port"]) < self.conf["hi"] and int(s["vmos_port"]) == int(s["phone_port"]) + 1):
                    raise P.ProtoError("bad port")            # (only ports inside the range the administrator opened)
                specs[s["id"]] = s
        except FileNotFoundError:
            specs, stamp = {}, None
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            print("vmos-hub-relay: lanes.json could not be read; keeping the lanes it has", file=sys.stderr, flush=True)
            return
        self.lanes_stamp = stamp
        asyncio.ensure_future(self.apply(specs))

    async def apply(self, specs):
        gone = [l for l in self.lanes if l not in specs or self.lanes[l].spec != {k: specs[l][k] for k in self.lanes[l].spec}]
        for lid in gone:
            self.close_lane(self.lanes.pop(lid))
        if gone:
            await asyncio.sleep(0.05)                                    # a closed socket is only really closed a moment later; a lane that comes back on the same ports must wait for that
        for lid, s in specs.items():
            if lid in self.lanes:
                continue
            ln = Lane(s, self.conf["pps"])
            tries = 4 if gone else 1                                    # (only after closing lanes is a port that is still busy worth waiting for)
            for attempt in range(tries):
                try:
                    await self.loop.create_datagram_endpoint(lambda: Side(self, ln, "phone"), local_addr=(BIND_HOST, ln.phone_port), family=2)
                    await self.loop.create_datagram_endpoint(lambda: Side(self, ln, "vmos"), local_addr=(BIND_HOST, ln.vmos_port), family=2)
                    break
                except OSError as e:
                    self.close_lane(ln)
                    if attempt == tries - 1:
                        print(f"vmos-hub-relay: lane could not open its ports ({e.strerror})", file=sys.stderr, flush=True)
                        ln = None
                    else:
                        await asyncio.sleep(0.05)
            if ln is not None:
                self.lanes[lid] = ln
        print(f"vmos-hub-relay: {len(self.lanes)} lane(s)", file=sys.stderr, flush=True)

    @staticmethod
    def close_lane(ln):
        for tr in (ln.phone_tr, ln.vmos_tr):
            if tr is not None:
                tr.close()
        ln.phone_tr = ln.vmos_tr = None

    def write_stats(self):
        now = time.monotonic()
        d = {"at": time.time(), "uptime": round(time.time() - self.started), "proto": P.PROTO, "vmos_ip": self.vmos_ip if self.vmos_ip_ok() else "",
             "lanes": {lid: ln.view(now) for lid, ln in self.lanes.items()}}
        tmp = STATS_FILE + ".tmp"
        try:
            with open(tmp, "w", encoding="ascii") as f:
                json.dump(d, f)
            os.chmod(tmp, 0o644)
            os.replace(tmp, STATS_FILE)
        except OSError:
            pass

    async def run(self):
        self.loop = asyncio.get_running_loop()
        stop = asyncio.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            self.loop.add_signal_handler(sig, stop.set)
        while not stop.is_set():
            self.read_state()
            self.load_lanes()
            self.write_stats()
            try:
                await asyncio.wait_for(stop.wait(), 1.0)
            except asyncio.TimeoutError:
                pass
        for ln in list(self.lanes.values()):
            self.close_lane(ln)


def main() -> int:
    os.umask(0o022)
    asyncio.run(Relay().run())
    return 0


if __name__ == "__main__":
    sys.exit(main())
