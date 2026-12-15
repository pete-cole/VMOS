package org.vmos.wg;

import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.Arrays;

/**
 * One end of a WireGuard tunnel with one other end (the "peer"): the handshake (Noise IKpsk2), the packets, the replay window and the timers, as the WireGuard paper
 * describes them. No sockets and no clock of its own: whoever uses it passes datagrams in and gets datagrams out through a Sink, so the desktop tests can drive it against
 * the real WireGuard (Go) and against VMOS's kernel side without a phone. All methods are safe to call from several threads (they take one lock).
 *
 * What it does on purpose, for a phone that reaches VMOS through a relay it does not trust:
 *   - only ever talks to the one public key it was given; a handshake naming anyone else is dropped
 *   - drops a decrypted packet whose source address is not one it expects from VMOS ("allowedIn"), like WireGuard's own cryptokey routing
 *   - accepts a handshake only with a valid mac1 for this phone's key, and never answers an initiation older than one it already accepted
 *   - keeps no key longer than WireGuard does (3 minutes per session; everything is wiped after 9 minutes without a handshake)
 *   - uses a timestamp for each initiation that only ever goes up, even if the phone's clock is set back, so VMOS never ignores it as a replay
 */
public final class Wg {
    public interface Sink {
        /** Send this datagram to the other end (through the relay). */
        void udp(byte[] datagram, int len);

        /** A packet that came out of the tunnel, for the phone's network stack. */
        void tun(byte[] ipPacket, int len);

        /** Remember this initiation timestamp (nanoseconds since 1970): the next one must be larger, also after the app restarts. */
        void timestampUsed(long ns);

        void log(String line);
    }

    public interface Clock {
        /** Milliseconds that only go forward (for timers). */
        long mono();

        /** Milliseconds since 1970 (for the handshake timestamp and for showing the time of the last handshake). */
        long wall();
    }

    public static final class Status {
        public final boolean connected, handshaking, gaveUp;
        public final long lastHandshakeWall, rx, tx;

        Status(boolean connected, boolean handshaking, boolean gaveUp, long lastHandshakeWall, long rx, long tx) {
            this.connected = connected;
            this.handshaking = handshaking;
            this.gaveUp = gaveUp;
            this.lastHandshakeWall = lastHandshakeWall;
            this.rx = rx;
            this.tx = tx;
        }
    }

    // the timers and limits of the WireGuard paper, section 6.1 (milliseconds)
    static final long REKEY_AFTER_TIME = 120_000, REJECT_AFTER_TIME = 180_000, REKEY_ATTEMPT_TIME = 90_000, REKEY_TIMEOUT = 5_000, KEEPALIVE_TIMEOUT = 10_000;
    static final long REKEY_AFTER_MESSAGES = 1L << 60, REJECT_AFTER_MESSAGES = (1L << 62) - (1L << 13);
    static final long COOKIE_LIFE = 120_000;
    static final int MAX_QUEUE = 32, MAX_PACKET = 65535 - 100;
    static final long TS_STEP_NS = 1L << 24;                                   // the kernel rounds timestamps down to 16.7 ms: a second initiation inside the same slot would be dropped as a replay

    private final Sink sink;
    private final Clock clock;
    private final SecureRandom rnd;
    private final byte[] sPriv, sPub, peerPub, psk, mac1KeyPeer, mac1KeyOwn, cookieKeyPeer, staticStatic;
    private final int mtu;
    private final long persistentKeepaliveMs;
    private final Cidr[] allowedIn;
    private final ArrayDeque<byte[]> queue = new ArrayDeque<byte[]>();

    private Handshake hs;
    private Keypair cur, prev, next;
    private byte[] lastPeerTs = new byte[12];
    private long lastTsNs;
    private byte[] cookie, lastMac1Sent;
    private long cookieAt, lastInitiation = Long.MIN_VALUE / 2, attemptStart, lastSend, keepaliveDue, lastHandshakeWall, rx, tx;
    private boolean gaveUp, closed, started, cookieRetried;

    /**
     * @param myPriv     this phone's private key (32 bytes). Copied; wipe() erases the copy.
     * @param peerPublic VMOS's public key
     * @param presharedKey the pre-shared key (32 bytes) or null
     * @param lastTimestampNs the largest timestamp used before (0 the first time)
     * @param allowedIn  source addresses accepted from the tunnel (for example "10.78.0.1/32")
     */
    public Wg(byte[] myPriv, byte[] peerPublic, byte[] presharedKey, long persistentKeepaliveSeconds, int mtu, String[] allowedIn, long lastTimestampNs, Sink sink, Clock clock, SecureRandom rnd) {
        if (myPriv.length != 32 || peerPublic.length != 32 || (presharedKey != null && presharedKey.length != 32)) throw new IllegalArgumentException("keys must be 32 bytes");
        this.sink = sink;
        this.clock = clock;
        this.rnd = rnd;
        this.sPriv = myPriv.clone();
        this.sPub = Crypto.publicKey(sPriv);
        this.peerPub = peerPublic.clone();
        this.psk = presharedKey == null ? new byte[32] : presharedKey.clone();
        this.mac1KeyPeer = Crypto.hash(Crypto.LABEL_MAC1, peerPub);
        this.mac1KeyOwn = Crypto.hash(Crypto.LABEL_MAC1, sPub);
        this.cookieKeyPeer = Crypto.hash(Crypto.LABEL_COOKIE, peerPub);
        this.staticStatic = Crypto.dh(sPriv, peerPub);
        this.mtu = mtu;
        this.persistentKeepaliveMs = persistentKeepaliveSeconds * 1000;
        this.lastTsNs = lastTimestampNs;
        this.allowedIn = new Cidr[allowedIn.length];
        for (int i = 0; i < allowedIn.length; i++) this.allowedIn[i] = Cidr.parse(allowedIn[i]);
    }

    public byte[] publicKey() {
        return sPub.clone();
    }

    // ---- the handshake state ----------------------------------------------------------------------------------------------

    private static final class Handshake {
        int index;
        byte[] ephPriv, c, h;
        long sent;
    }

    private static final class Keypair {
        final Crypto.Aead send, recv;
        final int localIndex, remoteIndex;
        final long created;
        final boolean initiator;
        long sendCounter;
        final Replay replay = new Replay();

        Keypair(byte[] sendKey, byte[] recvKey, int localIndex, int remoteIndex, long created, boolean initiator) {
            this.send = new Crypto.Aead(sendKey);
            this.recv = new Crypto.Aead(recvKey);
            this.localIndex = localIndex;
            this.remoteIndex = remoteIndex;
            this.created = created;
            this.initiator = initiator;
        }

        void wipe() {
            send.wipe();
            recv.wipe();
        }
    }

    /** The counters already seen from the peer, in a sliding window (so a packet that arrives late is accepted once, and a replayed one never). */
    static final class Replay {
        static final int SIZE = 8192 - 64;
        private final long[] bits = new long[(SIZE + 63) / 64 + 1];
        private long last = -1;

        private int slot(long c) {
            return (int) (c % (bits.length * 64L));
        }

        boolean ok(long c) {
            if (c < 0 || c >= REJECT_AFTER_MESSAGES) return false;
            if (c > last) return true;
            if (c + SIZE <= last) return false;
            int s = slot(c);
            return (bits[s >> 6] & (1L << (s & 63))) == 0;
        }

        void mark(long c) {
            if (c > last) {
                long gap = c - last;
                if (gap >= bits.length * 64L) {
                    Arrays.fill(bits, 0);
                } else {
                    for (long i = last + 1; i <= c; i++) {
                        int s = slot(i);
                        bits[s >> 6] &= ~(1L << (s & 63));
                    }
                }
                last = c;
            }
            int s = slot(c);
            bits[s >> 6] |= 1L << (s & 63);
        }
    }

    /** An IPv4 address range. */
    static final class Cidr {
        final int addr, mask;

        Cidr(int addr, int mask) {
            this.addr = addr & mask;
            this.mask = mask;
        }

        static Cidr parse(String s) {
            String[] p = s.split("/");
            String[] q = p[0].split("\\.");
            if (q.length != 4) throw new IllegalArgumentException("not an IPv4 address: " + s);
            int a = 0;
            for (String x : q) a = (a << 8) | Integer.parseInt(x);
            int bits = p.length > 1 ? Integer.parseInt(p[1]) : 32;
            if (bits < 0 || bits > 32) throw new IllegalArgumentException("bad prefix: " + s);
            return new Cidr(a, bits == 0 ? 0 : -1 << (32 - bits));
        }

        boolean has(int ip) {
            return (ip & mask) == addr;
        }
    }

    // ---- sending ----------------------------------------------------------------------------------------------------------

    /** A packet from the phone, for the other end. Sent at once when a session exists; otherwise kept (a few of them) while the handshake runs. */
    public synchronized void sendIp(byte[] pkt, int len) {
        if (closed || len <= 0 || len > MAX_PACKET) return;
        long now = clock.mono();
        Keypair k = sendKeypair(now);
        if (k == null) {
            if (queue.size() >= MAX_QUEUE) queue.removeFirst();
            queue.addLast(Arrays.copyOf(pkt, len));
            startHandshake(false);
            return;
        }
        sendData(k, pkt, len, now);
        keepKeyFresh(now);
    }

    private Keypair sendKeypair(long now) {
        Keypair k = cur;
        if (k != null && now - k.created < REJECT_AFTER_TIME && k.sendCounter < REJECT_AFTER_MESSAGES) return k;
        return null;
    }

    private void sendData(Keypair k, byte[] pkt, int len, long now) {
        int padded = len == 0 ? 0 : Math.min((len + 15) & ~15, Math.max(mtu, len));
        byte[] plain = new byte[padded];
        if (len > 0) System.arraycopy(pkt, 0, plain, 0, len);
        long ctr = k.sendCounter++;
        byte[] ct = k.send.seal(Crypto.nonceFor(ctr), null, plain, 0, padded);
        byte[] msg = new byte[16 + ct.length];
        msg[0] = 4;
        Crypto.put32(msg, 4, k.remoteIndex);
        for (int i = 0; i < 8; i++) msg[8 + i] = (byte) (ctr >>> (8 * i));
        System.arraycopy(ct, 0, msg, 16, ct.length);
        sink.udp(msg, msg.length);
        lastSend = now;
        keepaliveDue = 0;
        tx += len;
    }

    private void sendKeepalive(long now) {
        Keypair k = sendKeypair(now);
        if (k != null) sendData(k, null, 0, now);
    }

    /** Start a new session when the current one is getting old (the initiator does it at 2 minutes, the other end at 2 minutes 45). */
    private void keepKeyFresh(long now) {
        Keypair k = cur;
        if (k == null) return;
        long age = now - k.created;
        if (k.sendCounter > REKEY_AFTER_MESSAGES || (k.initiator && age >= REKEY_AFTER_TIME) || (!k.initiator && age >= REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT)) startHandshake(false);
    }

    // ---- starting a handshake ---------------------------------------------------------------------------------------------

    /** Begin: the first handshake, without waiting for the first packet. */
    public synchronized void start() {
        if (closed) return;
        started = true;
        startHandshake(true);
    }

    /** Ask for a new session right now (the phone changed networks): the old UDP path is gone, and waiting for the next timer would only add seconds. */
    public synchronized void handshakeNow() {
        if (!closed) startHandshake(true);
    }

    private void startHandshake(boolean force) {
        long now = clock.mono();
        if (!force && now - lastInitiation < REKEY_TIMEOUT) return;           // never faster than one initiation per five seconds, except on request
        if (hs == null || gaveUp) attemptStart = now;
        gaveUp = false;
        cookieRetried = false;
        sendInitiation(now);
    }

    /** The message itself. A cookie reply may send it once more at once; after that it waits for the 5-second timer like the kernel does (so that forged cookie replies cannot make us work faster). */
    private void sendInitiation(long now) {
        lastInitiation = now;
        Handshake h = new Handshake();
        h.index = rnd.nextInt();
        h.ephPriv = Crypto.newPrivateKey(rnd);
        byte[] ephPub = Crypto.publicKey(h.ephPriv);
        byte[] c = Crypto.hash(Crypto.CONSTRUCTION);
        byte[] hh = Crypto.hash(c, Crypto.IDENTIFIER);
        hh = Crypto.hash(hh, peerPub);
        c = Crypto.kdf(c, ephPub, 1)[0];
        hh = Crypto.hash(hh, ephPub);
        byte[][] ck = Crypto.kdf(c, Crypto.dh(h.ephPriv, peerPub), 2);
        c = ck[0];
        byte[] encStatic = Crypto.seal(ck[1], 0, hh, sPub);
        hh = Crypto.hash(hh, encStatic);
        ck = Crypto.kdf(c, staticStatic, 2);
        c = ck[0];
        byte[] encTs = Crypto.seal(ck[1], 0, hh, timestamp());
        hh = Crypto.hash(hh, encTs);
        byte[] msg = new byte[148];
        msg[0] = 1;
        Crypto.put32(msg, 4, h.index);
        System.arraycopy(ephPub, 0, msg, 8, 32);
        System.arraycopy(encStatic, 0, msg, 40, 48);
        System.arraycopy(encTs, 0, msg, 88, 28);
        byte[] mac1 = Blake2s.mac128(mac1KeyPeer, Arrays.copyOfRange(msg, 0, 116));
        System.arraycopy(mac1, 0, msg, 116, 16);
        lastMac1Sent = mac1;
        if (cookie != null && now - cookieAt < COOKIE_LIFE) {
            byte[] mac2 = Blake2s.mac128(cookie, Arrays.copyOfRange(msg, 0, 132));
            System.arraycopy(mac2, 0, msg, 132, 16);
        }
        h.c = c;
        h.h = hh;
        h.sent = now;
        hs = h;
        sink.udp(msg, msg.length);
        sink.log("handshake sent");
    }

    /** TAI64N, always larger than the last one used (also across restarts and after the clock was set back). */
    private byte[] timestamp() {
        long ns = clock.wall() * 1_000_000L;
        long sec = ns / 1_000_000_000L, frac = (ns % 1_000_000_000L) & ~(TS_STEP_NS - 1);
        long t = sec * 1_000_000_000L + frac;
        if (t <= lastTsNs) t = lastTsNs + TS_STEP_NS;
        lastTsNs = t;
        sink.timestampUsed(t);
        long s = t / 1_000_000_000L + 0x400000000000000aL;
        int n = (int) (t % 1_000_000_000L);
        byte[] out = new byte[12];
        for (int i = 0; i < 8; i++) out[i] = (byte) (s >>> (56 - 8 * i));
        for (int i = 0; i < 4; i++) out[8 + i] = (byte) (n >>> (24 - 8 * i));
        return out;
    }

    // ---- receiving --------------------------------------------------------------------------------------------------------

    /** A datagram from the relay. Anything that is not a valid WireGuard message for this phone is dropped without an answer. */
    public synchronized void receiveUdp(byte[] d, int len) {
        if (closed || len < 32 || d[1] != 0 || d[2] != 0 || d[3] != 0) return;      // the three reserved bytes must be zero
        try {
            switch (d[0]) {
                case 1:
                    if (len == 148) initiation(d);
                    break;
                case 2:
                    if (len == 92) response(d);
                    break;
                case 3:
                    if (len == 64) cookieReply(d);
                    break;
                case 4:
                    data(d, len);
                    break;
                default:
                    break;
            }
        } catch (SecurityException e) {
            sink.log("dropped: " + e.getMessage());
        }
    }

    private boolean macOk(byte[] d, int bodyLen) {
        byte[] want = Blake2s.mac128(mac1KeyOwn, Arrays.copyOfRange(d, 0, bodyLen));
        return Crypto.same(want, Arrays.copyOfRange(d, bodyLen, bodyLen + 16));
    }

    private void response(byte[] d) {
        Handshake h = hs;
        if (h == null || Crypto.le32(d, 8) != h.index || !macOk(d, 60)) return;
        byte[] ephR = Arrays.copyOfRange(d, 12, 44);
        byte[] c = Crypto.kdf(h.c, ephR, 1)[0];
        byte[] hh = Crypto.hash(h.h, ephR);
        c = Crypto.kdf(c, Crypto.dh(h.ephPriv, ephR), 1)[0];
        c = Crypto.kdf(c, Crypto.dh(sPriv, ephR), 1)[0];
        byte[][] ck = kdf3(c, psk);
        c = ck[0];
        hh = Crypto.hash(hh, ck[1]);
        byte[] nothing = Crypto.open(ck[2], 0, hh, d, 44, 16);
        if (nothing == null || nothing.length != 0) return;                      // not from the one we asked: the tag does not fit
        byte[][] keys = Crypto.kdf(c, new byte[0], 2);
        long now = clock.mono();
        Keypair k = new Keypair(keys[0], keys[1], h.index, Crypto.le32(d, 4), now, true);
        if (next != null) {                                                       // the other end started a session too, at the same moment: keep it for receiving, as the kernel does
            if (prev != null) prev.wipe();
            if (cur != null) cur.wipe();
            prev = next;
            next = null;
        } else {
            if (prev != null) prev.wipe();
            prev = cur;
        }
        cur = k;
        wipeHandshake();
        gaveUp = false;
        attemptStart = 0;
        lastHandshakeWall = clock.wall();
        sink.log("handshake complete (we started it)");
        sendKeepalive(now);                                                       // the first packet on a new session tells the other end that it works
        flushQueue(now);
    }

    private void initiation(byte[] d) {
        if (!macOk(d, 116)) return;
        byte[] c = Crypto.hash(Crypto.CONSTRUCTION);
        byte[] hh = Crypto.hash(c, Crypto.IDENTIFIER);
        hh = Crypto.hash(hh, sPub);
        byte[] ephI = Arrays.copyOfRange(d, 8, 40);
        c = Crypto.kdf(c, ephI, 1)[0];
        hh = Crypto.hash(hh, ephI);
        byte[][] ck = Crypto.kdf(c, Crypto.dh(sPriv, ephI), 2);
        c = ck[0];
        byte[] who = Crypto.open(ck[1], 0, hh, d, 40, 48);
        if (who == null || !Crypto.same(who, peerPub)) return;                    // not our peer
        hh = Crypto.hash(hh, Arrays.copyOfRange(d, 40, 88));
        ck = Crypto.kdf(c, staticStatic, 2);
        c = ck[0];
        byte[] ts = Crypto.open(ck[1], 0, hh, d, 88, 28);
        if (ts == null || ts.length != 12 || compare(ts, lastPeerTs) <= 0) return; // an old initiation, replayed
        hh = Crypto.hash(hh, Arrays.copyOfRange(d, 88, 116));
        lastPeerTs = ts;
        // the answer
        byte[] ephPriv = Crypto.newPrivateKey(rnd);
        byte[] ephPub = Crypto.publicKey(ephPriv);
        c = Crypto.kdf(c, ephPub, 1)[0];
        hh = Crypto.hash(hh, ephPub);
        c = Crypto.kdf(c, Crypto.dh(ephPriv, ephI), 1)[0];
        c = Crypto.kdf(c, Crypto.dh(ephPriv, peerPub), 1)[0];
        ck = kdf3(c, psk);
        c = ck[0];
        hh = Crypto.hash(hh, ck[1]);
        byte[] nothing = Crypto.seal(ck[2], 0, hh, new byte[0]);
        int myIndex = rnd.nextInt();
        byte[] msg = new byte[92];
        msg[0] = 2;
        Crypto.put32(msg, 4, myIndex);
        System.arraycopy(d, 4, msg, 8, 4);
        System.arraycopy(ephPub, 0, msg, 12, 32);
        System.arraycopy(nothing, 0, msg, 44, 16);
        byte[] mac1 = Blake2s.mac128(mac1KeyPeer, Arrays.copyOfRange(msg, 0, 60));
        System.arraycopy(mac1, 0, msg, 60, 16);
        byte[][] keys = Crypto.kdf(c, new byte[0], 2);
        long now = clock.mono();
        if (next != null) next.wipe();
        next = new Keypair(keys[1], keys[0], myIndex, Crypto.le32(d, 4), now, false);   // we are the responder: what the other end sends with, we receive with
        sink.udp(msg, msg.length);
        sink.log("handshake answered (the other end started it)");
    }

    private void cookieReply(byte[] d) {
        Handshake h = hs;
        if (h == null || lastMac1Sent == null || Crypto.le32(d, 4) != h.index) return;
        byte[] nonce = Arrays.copyOfRange(d, 8, 32);
        byte[] c = Crypto.xopen(cookieKeyPeer, nonce, lastMac1Sent, d, 32, 32);
        if (c == null || c.length != 16) return;
        cookie = c;
        cookieAt = clock.mono();
        sink.log("cookie reply accepted");
        if (!cookieRetried) {                                                      // answer again at once, this time with the cookie
            cookieRetried = true;
            sendInitiation(clock.mono());
        }
    }

    private void data(byte[] d, int len) {
        if (len < 32) return;
        int idx = Crypto.le32(d, 4);
        Keypair k = cur != null && cur.localIndex == idx ? cur : next != null && next.localIndex == idx ? next : prev != null && prev.localIndex == idx ? prev : null;
        long now = clock.mono();
        if (k == null || now - k.created >= REJECT_AFTER_TIME) {
            sink.log("data packet for a session we do not have");
            return;
        }
        long ctr = 0;
        for (int i = 7; i >= 0; i--) ctr = (ctr << 8) | (d[8 + i] & 0xff);
        if (!k.replay.ok(ctr)) {
            sink.log("data packet seen before");
            return;
        }
        byte[] plain = k.recv.open(Crypto.nonceFor(ctr), null, d, 16, len - 16);
        if (plain == null) {
            sink.log("data packet does not verify");
            return;
        }
        if (!k.replay.ok(ctr)) return;
        k.replay.mark(ctr);
        if (k == next) {                                                           // the first valid packet on a session the other end started: it works, use it
            if (prev != null) prev.wipe();
            prev = cur;
            cur = next;
            next = null;
            lastHandshakeWall = clock.wall();
            flushQueue(now);
        }
        if (plain.length == 0) {
            keepKeyFresh(now);
            return;                                                                // a keepalive
        }
        if (keepaliveDue == 0) keepaliveDue = now + KEEPALIVE_TIMEOUT;
        int total = ipLength(plain);
        if (total < 0 || !allowed(plain)) {
            sink.log("data packet from an address we do not accept");
            return;
        }
        rx += total;
        sink.tun(plain, total);
        keepKeyFresh(now);
    }

    private static int ipLength(byte[] p) {
        if (p.length < 20 || (p[0] >> 4) != 4) return -1;                         // IPv4 only
        int total = ((p[2] & 0xff) << 8) | (p[3] & 0xff);
        int ihl = (p[0] & 15) * 4;
        return total >= ihl && ihl >= 20 && total <= p.length ? total : -1;
    }

    private boolean allowed(byte[] p) {
        int src = ((p[12] & 0xff) << 24) | ((p[13] & 0xff) << 16) | ((p[14] & 0xff) << 8) | (p[15] & 0xff);
        for (Cidr c : allowedIn) if (c.has(src)) return true;
        return false;
    }

    private static int compare(byte[] a, byte[] b) {
        for (int i = 0; i < a.length; i++) {
            int x = a[i] & 0xff, y = b[i] & 0xff;
            if (x != y) return x < y ? -1 : 1;
        }
        return 0;
    }

    private static byte[][] kdf3(byte[] c, byte[] input) {
        return Crypto.kdf(c, input, 3);
    }

    private void flushQueue(long now) {
        Keypair k = sendKeypair(now);
        if (k == null) return;
        byte[] p;
        while ((p = queue.pollFirst()) != null) sendData(k, p, p.length, now);
    }

    private void wipeHandshake() {
        if (hs != null) {
            Arrays.fill(hs.ephPriv, (byte) 0);
            Arrays.fill(hs.c, (byte) 0);
            Arrays.fill(hs.h, (byte) 0);
        }
        hs = null;
    }

    // ---- timers -----------------------------------------------------------------------------------------------------------

    /** Call about once a second (more often does no harm). */
    public synchronized void tick() {
        if (closed) return;
        long now = clock.mono();
        if (hs != null && now - hs.sent >= REKEY_TIMEOUT) {
            if (now - attemptStart < REKEY_ATTEMPT_TIME) {
                startHandshake(true);
            } else {
                wipeHandshake();
                queue.clear();
                gaveUp = true;
                sink.log("no answer to the handshake after 90 seconds");
            }
        }
        Keypair k = sendKeypair(now);
        if (k == null && hs == null && !gaveUp && persistentKeepaliveMs > 0 && started) startHandshake(false);   // the session ran out while the tunnel is meant to stay up
        if (k != null) {
            if (keepaliveDue != 0 && now >= keepaliveDue) sendKeepalive(now);       // heard something and had nothing to say back: tell the other end we are here
            else if (persistentKeepaliveMs > 0 && now - lastSend >= persistentKeepaliveMs) sendKeepalive(now);
            keepKeyFresh(now);
        }
        if (cur != null && now - cur.created >= 3 * REJECT_AFTER_TIME && (next == null || now - next.created >= 3 * REJECT_AFTER_TIME)) wipeKeys();   // nothing newer for nine minutes: forget it all
    }

    private void wipeKeys() {
        for (Keypair k : new Keypair[] {cur, prev, next}) if (k != null) k.wipe();
        cur = prev = next = null;
    }

    public synchronized Status status() {
        long now = clock.mono();
        boolean up = cur != null && now - cur.created < REJECT_AFTER_TIME;
        return new Status(up, hs != null, gaveUp, lastHandshakeWall, rx, tx);
    }

    /** Erase the keys. The object cannot be used afterwards. */
    public synchronized void close() {
        closed = true;
        wipeKeys();
        wipeHandshake();
        Arrays.fill(sPriv, (byte) 0);
        Arrays.fill(psk, (byte) 0);
        Arrays.fill(staticStatic, (byte) 0);
        queue.clear();
    }
}
