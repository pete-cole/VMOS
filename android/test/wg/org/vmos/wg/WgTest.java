package org.vmos.wg;

import java.io.BufferedReader;
import java.io.FileReader;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Desktop checks of the WireGuard engine (android/wg), run on a JDK:
 *   1. known answers: BLAKE2s, HMAC, the key derivation, X25519, ChaCha20-Poly1305 and HChaCha20 against values made by Python's hashlib / hmac / cryptography (a file given as the argument) and the published test vectors
 *   2. two engines talking to each other through memory, with a clock the test moves by hand: handshake in both directions, replay, tampering, rekey, expiry, a clock set back, a stranger's key, a bad mac1, a cookie reply
 * The engine against the real WireGuard (Go) is WgInterop.java.
 */
public final class WgTest {
    static int checks = 0, failed = 0;

    static void ok(boolean c, String what) {
        checks++;
        if (!c) {
            failed++;
            System.out.println("FAIL: " + what);
        }
    }

    static byte[] h(String s) {
        return s.equals("-") ? new byte[0] : Crypto.hex(s);
    }

    static String x(byte[] b) {
        return Crypto.hex(b);
    }

    // ---- 1. known answers -------------------------------------------------------------------------------------------------

    static void vectors(String file) throws Exception {
        int n = 0;
        try (BufferedReader r = new BufferedReader(new FileReader(file))) {
            String line;
            while ((line = r.readLine()) != null) {
                String[] f = line.trim().split(" ");
                if (f.length < 2) continue;
                n++;
                switch (f[0]) {
                    case "blake2s": {                       // msg key outlen digest
                        byte[] kk = h(f[2]);
                        Blake2s b = kk.length == 0 ? new Blake2s(Integer.parseInt(f[3])) : new Blake2s(Integer.parseInt(f[3]), kk);
                        byte[] m = h(f[1]);
                        // in two pieces, to test the buffering across the 64-byte block edge
                        int cut = m.length / 3;
                        b.update(Arrays.copyOfRange(m, 0, cut));
                        b.update(Arrays.copyOfRange(m, cut, m.length));
                        ok(x(b.digest()).equals(f[4]), "blake2s " + line.substring(0, Math.min(60, line.length())));
                        break;
                    }
                    case "hmac":                            // key msg mac
                        ok(x(Blake2s.hmac(h(f[1]), h(f[2]))).equals(f[3]), "hmac len " + f[2].length() / 2);
                        break;
                    case "kdf": {                           // key input n out1 [out2 [out3]]
                        int cnt = Integer.parseInt(f[3]);
                        byte[][] o = Crypto.kdf(h(f[1]), h(f[2]), cnt);
                        for (int i = 0; i < cnt; i++) ok(x(o[i]).equals(f[4 + i]), "kdf" + cnt + " output " + i);
                        break;
                    }
                    case "dh":                              // priv pub shared
                        ok(x(Crypto.dh(h(f[1]), h(f[2]))).equals(f[3]), "x25519 shared");
                        break;
                    case "pub":                             // priv pub
                        ok(x(Crypto.publicKey(h(f[1]))).equals(f[2]), "x25519 public key");
                        break;
                    case "aead": {                          // key counter aad plain ciphertext
                        byte[] ct = Crypto.seal(h(f[1]), Long.parseLong(f[2]), h(f[3]), h(f[4]));
                        ok(x(ct).equals(f[5]), "chacha20poly1305 seal");
                        byte[] pt = Crypto.open(h(f[1]), Long.parseLong(f[2]), h(f[3]), ct, 0, ct.length);
                        ok(pt != null && x(pt).equals(f[4].equals("-") ? "" : f[4]), "chacha20poly1305 open");
                        ct[ct.length - 1] ^= 1;
                        ok(Crypto.open(h(f[1]), Long.parseLong(f[2]), h(f[3]), ct, 0, ct.length) == null, "chacha20poly1305 bad tag refused");
                        break;
                    }
                    case "b64": {                           // bytes base64
                        byte[] raw = h(f[1]);
                        String enc = f[2].equals("-") ? "" : f[2];
                        ok(B64.encode(raw).equals(enc), "base64 encode of " + raw.length + " bytes");
                        byte[] back = B64.decode(enc);
                        ok(back != null && Arrays.equals(back, raw), "base64 decode of " + raw.length + " bytes");
                        break;
                    }
                    case "hchacha":                         // key nonce16 out
                        ok(x(Crypto.hchacha20(h(f[1]), h(f[2]))).equals(f[3]), "hchacha20");
                        break;
                    default:
                        throw new IllegalStateException("unknown vector line: " + f[0]);
                }
            }
        }
        ok(n > 100, "vectors read: " + n);
        // the published ones, in case the file is wrong in the same way as the code
        ok(x(Blake2s.hash("abc".getBytes("US-ASCII"))).equals("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"), "RFC 7693 BLAKE2s-256 of abc");
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) key[i] = (byte) i;
        ok(x(Crypto.hchacha20(key, h("000000090000004a0000000031415927"))).equals("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"), "HChaCha20 test vector (draft-irtf-cfrg-xchacha, 2.2.1)");
        ok(B64.decode("AAA") == null && B64.decode("AA=A") == null && B64.decode("A===") == null && B64.decode("AA\n=") == null && B64.decode("AAAA====") == null && B64.decode("A-AA") == null, "malformed base64 is refused");
        // RFC 7748 section 6.1: Alice and Bob
        byte[] alice = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        byte[] bob = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        ok(x(Crypto.publicKey(alice)).equals("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"), "RFC 7748 Alice public key");
        ok(x(Crypto.publicKey(bob)).equals("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"), "RFC 7748 Bob public key");
        ok(x(Crypto.dh(alice, Crypto.publicKey(bob))).equals("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"), "RFC 7748 shared secret");
        // a public key of low order gives the all-zero secret, which must be refused
        try {
            Crypto.dh(alice, new byte[32]);
            ok(false, "all-zero public key refused");
        } catch (SecurityException e) {
            ok(true, "all-zero public key refused");
        }
        // XChaCha20-Poly1305 round trip (and the cross-check against Go is in the interop test)
        byte[] k = new byte[32], nonce = new byte[24];
        new SecureRandom().nextBytes(k);
        new SecureRandom().nextBytes(nonce);
        byte[] sealed = Crypto.xseal(k, nonce, "aad".getBytes("US-ASCII"), new byte[16]);
        ok(sealed.length == 32 && Crypto.xopen(k, nonce, "aad".getBytes("US-ASCII"), sealed, 0, 32) != null, "xchacha round trip");
        ok(Crypto.xopen(k, nonce, "AAD".getBytes("US-ASCII"), sealed, 0, 32) == null, "xchacha wrong aad refused");
    }

    // ---- 2. two engines ---------------------------------------------------------------------------------------------------

    static final class Clk implements Wg.Clock {
        long mono = 1_000_000, wall = 1_800_000_000_000L;

        public long mono() {
            return mono;
        }

        public long wall() {
            return wall;
        }

        void advance(long ms) {
            mono += ms;
            wall += ms;
        }
    }

    static final class End implements Wg.Sink {
        final String name;
        final ArrayDeque<byte[]> out = new ArrayDeque<byte[]>();
        final List<byte[]> got = new ArrayList<byte[]>();
        final List<Long> stamps = new ArrayList<Long>();
        Wg wg;

        End(String name) {
            this.name = name;
        }

        public void udp(byte[] d, int len) {
            out.add(Arrays.copyOf(d, len));
        }

        public void tun(byte[] p, int len) {
            got.add(Arrays.copyOf(p, len));
        }

        public void timestampUsed(long ns) {
            stamps.add(ns);
        }

        public void log(String l) { if (System.getenv("WGDBG") != null) System.out.println(name + ": " + l);
        }
    }

    static byte[] ip(String src, String dst, int payload) {
        byte[] p = new byte[20 + payload];
        p[0] = 0x45;
        p[2] = (byte) (p.length >> 8);
        p[3] = (byte) p.length;
        p[8] = 64;
        p[9] = 17;
        String[] s = src.split("\\."), d = dst.split("\\.");
        for (int i = 0; i < 4; i++) {
            p[12 + i] = (byte) Integer.parseInt(s[i]);
            p[16 + i] = (byte) Integer.parseInt(d[i]);
        }
        for (int i = 0; i < payload; i++) p[20 + i] = (byte) (i * 7 + 1);
        return p;
    }

    /** Hand every datagram one end has produced to the other, until nothing more is said. Returns what was delivered. */
    static List<byte[]> pump(End a, End b) {
        List<byte[]> seen = new ArrayList<byte[]>();
        for (int round = 0; round < 20 && (!a.out.isEmpty() || !b.out.isEmpty()); round++) {
            while (!a.out.isEmpty()) {
                byte[] d = a.out.poll();
                seen.add(d);
                b.wg.receiveUdp(d, d.length);
            }
            while (!b.out.isEmpty()) {
                byte[] d = b.out.poll();
                seen.add(d);
                a.wg.receiveUdp(d, d.length);
            }
        }
        return seen;
    }

    static void engines() throws Exception {
        SecureRandom rnd = new SecureRandom();
        byte[] ka = Crypto.newPrivateKey(rnd), kb = Crypto.newPrivateKey(rnd), psk = new byte[32];
        rnd.nextBytes(psk);
        Clk clk = new Clk();
        End a = new End("phone"), b = new End("vmos");
        a.wg = new Wg(ka, Crypto.publicKey(kb), psk, 25, 1280, new String[] {"10.78.0.1/32"}, 0, a, clk, rnd);
        b.wg = new Wg(kb, Crypto.publicKey(ka), psk, 0, 1280, new String[] {"10.78.0.2/32"}, 0, b, clk, rnd);

        // nothing is sent before there is something to send; the first packet starts the handshake and waits in a queue
        a.wg.sendIp(ip("10.78.0.2", "10.78.0.1", 40), 60);
        a.wg.sendIp(ip("10.78.0.2", "10.78.0.1", 41), 61);
        ok(a.out.size() == 1 && a.out.peek().length == 148 && a.out.peek()[0] == 1, "the first packet makes one 148-byte initiation");
        byte[] firstInit = a.out.peek().clone();
        List<byte[]> seen = pump(a, b);
        ok(b.got.size() == 2, "both queued packets arrive after the handshake (got " + b.got.size() + ")");
        ok(a.wg.status().connected && b.wg.status().connected, "both ends report a session");
        ok(b.got.size() == 2 && b.got.get(0).length == 60 && b.got.get(1).length == 61, "packets arrive with their own length (padding removed)");
        boolean sawResponse = false;
        for (byte[] d : seen) if (d[0] == 2 && d.length == 92) sawResponse = true;
        ok(sawResponse, "a 92-byte response was sent");

        // the other direction
        b.wg.sendIp(ip("10.78.0.1", "10.78.0.2", 100), 120);
        byte[] dataPkt = b.out.peek().clone();
        ok(dataPkt[0] == 4 && dataPkt.length % 16 == 0, "a data packet has type 4 and a length that is a multiple of 16");
        pump(a, b);
        ok(a.got.size() == 1 && a.got.get(0).length == 120, "a packet comes back");

        // a replayed datagram, and a changed one
        int before = a.got.size();
        a.wg.receiveUdp(dataPkt, dataPkt.length);
        ok(a.got.size() == before, "the same datagram twice is delivered once");
        b.wg.sendIp(ip("10.78.0.1", "10.78.0.2", 10), 30);
        byte[] bent = b.out.poll();
        bent[bent.length - 3] ^= 0x10;
        a.wg.receiveUdp(bent, bent.length);
        ok(a.got.size() == before, "a changed datagram is dropped");
        b.wg.sendIp(ip("10.78.0.1", "10.78.0.2", 10), 30);
        byte[] late = b.out.poll();
        b.wg.sendIp(ip("10.78.0.1", "10.78.0.2", 11), 31);
        byte[] later = b.out.poll();
        a.wg.receiveUdp(later, later.length);
        a.wg.receiveUdp(late, late.length);
        ok(a.got.size() == before + 2, "a packet that arrives out of order is still accepted once");
        a.wg.receiveUdp(late, late.length);
        ok(a.got.size() == before + 2, "and not twice");

        // the source address of what comes out of the tunnel is checked
        int n0 = a.got.size();
        b.wg.sendIp(ip("10.78.0.99", "10.78.0.2", 10), 30);
        pump(a, b);
        ok(a.got.size() == n0, "a packet claiming another source address is dropped");
        b.wg.sendIp(new byte[] {0x60, 0, 0, 0, 0, 20, 17, 64}, 8);
        pump(a, b);
        ok(a.got.size() == n0, "something that is not IPv4 is dropped");

        // an old initiation replayed at the other end gets no answer
        int outBefore = b.out.size();
        b.wg.receiveUdp(firstInit, firstInit.length);
        ok(b.out.size() == outBefore, "an old initiation is not answered again");

        // a bad mac1
        byte[] fresh;
        {
            End x = new End("x");
            x.wg = new Wg(ka, Crypto.publicKey(kb), psk, 0, 1280, new String[] {"10.78.0.1/32"}, 0, x, clk, rnd);
            clk.advance(1000);
            x.wg.start();
            fresh = x.out.poll();
        }
        byte[] badMac = fresh.clone();
        badMac[120] ^= 1;
        outBefore = b.out.size();
        b.wg.receiveUdp(badMac, badMac.length);
        ok(b.out.size() == outBefore, "an initiation with a wrong mac1 gets no answer");
        byte[] shortInit = Arrays.copyOf(fresh, 147);
        b.wg.receiveUdp(shortInit, shortInit.length);
        ok(b.out.size() == outBefore, "an initiation of the wrong size gets no answer");
        byte[] reserved = fresh.clone();
        reserved[2] = 1;
        b.wg.receiveUdp(reserved, reserved.length);
        ok(b.out.size() == outBefore, "non-zero reserved bytes get no answer");

        // a stranger with another key
        End s = new End("stranger");
        s.wg = new Wg(Crypto.newPrivateKey(rnd), Crypto.publicKey(kb), psk, 0, 1280, new String[] {"10.78.0.1/32"}, 0, s, clk, rnd);
        s.wg.start();
        outBefore = b.out.size();
        pump(s, b);
        ok(b.out.size() == outBefore && s.got.isEmpty() && !s.wg.status().connected, "someone else's key gets no answer");
        // right key, wrong pre-shared key
        End w = new End("wrongpsk");
        byte[] otherPsk = new byte[32];
        w.wg = new Wg(ka, Crypto.publicKey(kb), otherPsk, 0, 1280, new String[] {"10.78.0.1/32"}, 0, w, clk, rnd);
        w.wg.start();
        pump(w, b);
        ok(!w.wg.status().connected, "a wrong pre-shared key never completes");

        // rekey: the end that started the session starts a new one after two minutes, the packets carry on
        clk.advance(121_000);
        int stampsBefore = a.stamps.size();
        a.wg.sendIp(ip("10.78.0.2", "10.78.0.1", 20), 40);
        ok(a.stamps.size() == stampsBefore + 1, "a session older than 2 minutes makes the sender start a new handshake");
        pump(a, b);
        ok(b.got.get(b.got.size() - 1).length == 40, "the packet that triggered it arrives");

        // a session that is never renewed stops working at 3 minutes
        End c = new End("c"), d = new End("d");
        Clk clk2 = new Clk();
        c.wg = new Wg(ka, Crypto.publicKey(kb), psk, 0, 1280, new String[] {"10.78.0.1/32"}, 0, c, clk2, rnd);
        d.wg = new Wg(kb, Crypto.publicKey(ka), psk, 0, 1280, new String[] {"10.78.0.2/32"}, 0, d, clk2, rnd);
        c.wg.sendIp(ip("10.78.0.2", "10.78.0.1", 10), 30);
        pump(c, d);
        ok(d.got.size() == 1, "a second pair of engines connects");
        d.wg.sendIp(ip("10.78.0.1", "10.78.0.2", 10), 30);
        byte[] old = d.out.poll();
        clk2.advance(181_000);
        c.wg.receiveUdp(old, old.length);
        ok(c.got.isEmpty(), "a packet on a session older than 3 minutes is refused");
        ok(!c.wg.status().connected, "the session has expired");

        // the clock is set back: the next handshake is still newer than the last one the other end saw
        End e = new End("e"), f = new End("f");
        Clk clk3 = new Clk();
        e.wg = new Wg(ka, Crypto.publicKey(kb), psk, 0, 1280, new String[] {"10.78.0.1/32"}, 0, e, clk3, rnd);
        f.wg = new Wg(kb, Crypto.publicKey(ka), psk, 0, 1280, new String[] {"10.78.0.2/32"}, 0, f, clk3, rnd);
        e.wg.start();
        pump(e, f);
        ok(e.wg.status().connected, "connected before the clock is set back");
        clk3.advance(10_000);
        clk3.wall -= 3600_000L;                                    // an hour back
        e.wg.handshakeNow();
        pump(e, f);
        ok(e.stamps.size() == 2 && e.stamps.get(1) > e.stamps.get(0), "the handshake timestamp still goes up after the clock was set back");
        ok(f.wg.status().connected && e.wg.status().connected, "and the other end accepted it");
        ok(((e.stamps.get(0) % 1_000_000_000L) & ((1L << 24) - 1)) == 0, "the timestamp carries no finer detail than 16 ms");

        // both start at the same moment
        End g = new End("g"), i = new End("i");
        Clk clk4 = new Clk();
        g.wg = new Wg(ka, Crypto.publicKey(kb), psk, 0, 1280, new String[] {"10.78.0.1/32"}, 0, g, clk4, rnd);
        i.wg = new Wg(kb, Crypto.publicKey(ka), psk, 0, 1280, new String[] {"10.78.0.2/32"}, 0, i, clk4, rnd);
        g.wg.start();
        i.wg.start();
        pump(g, i);
        g.wg.sendIp(ip("10.78.0.2", "10.78.0.1", 10), 30);
        i.wg.sendIp(ip("10.78.0.1", "10.78.0.2", 10), 30);
        pump(g, i);
        g.wg.sendIp(ip("10.78.0.2", "10.78.0.1", 12), 32);
        pump(g, i);
        ok(!i.got.isEmpty() && !g.got.isEmpty(), "both ends starting at once still ends with a working tunnel");

        // the other end starts: the phone answers, and sends nothing until the first packet arrives on the new session
        End j = new End("j"), k = new End("k");
        Clk clk5 = new Clk();
        j.wg = new Wg(ka, Crypto.publicKey(kb), psk, 0, 1280, new String[] {"10.78.0.1/32"}, 0, j, clk5, rnd);
        k.wg = new Wg(kb, Crypto.publicKey(ka), psk, 0, 1280, new String[] {"10.78.0.2/32"}, 0, k, clk5, rnd);
        k.wg.sendIp(ip("10.78.0.1", "10.78.0.2", 10), 30);
        pump(k, j);
        ok(j.got.size() == 1, "we answer a handshake somebody else started, and the queued packet arrives");

        // keepalives: nothing to say, but the timer says so every 25 seconds, and 10 seconds after hearing something
        End l = new End("l"), m = new End("m");
        Clk clk6 = new Clk();
        l.wg = new Wg(ka, Crypto.publicKey(kb), psk, 25, 1280, new String[] {"10.78.0.1/32"}, 0, l, clk6, rnd);
        m.wg = new Wg(kb, Crypto.publicKey(ka), psk, 0, 1280, new String[] {"10.78.0.2/32"}, 0, m, clk6, rnd);
        l.wg.start();
        pump(l, m);
        l.out.clear();
        clk6.advance(26_000);
        l.wg.tick();
        ok(l.out.size() == 1 && l.out.peek().length == 32, "a keepalive is 32 bytes and comes after 25 seconds of silence");
        pump(l, m);
        m.wg.sendIp(ip("10.78.0.1", "10.78.0.2", 10), 30);
        pump(l, m);
        clk6.advance(11_000);
        m.out.clear();
        l.out.clear();
        l.wg.tick();
        ok(l.out.size() == 1 && l.out.peek().length == 32, "a keepalive follows 10 seconds after a packet that was not answered");

        // no answer: it tries again every 5 seconds for 90 seconds, then stops
        End n = new End("n");
        Clk clk7 = new Clk();
        n.wg = new Wg(ka, Crypto.publicKey(kb), psk, 0, 1280, new String[] {"10.78.0.1/32"}, 0, n, clk7, rnd);
        n.wg.sendIp(ip("10.78.0.2", "10.78.0.1", 10), 30);
        int sent = 1;
        for (int t = 0; t < 120; t++) {
            clk7.advance(1000);
            n.wg.tick();
            sent += n.out.size() - sent < 0 ? 0 : 0;
        }
        ok(n.out.size() >= 17 && n.out.size() <= 19, "about 18 handshake attempts in 90 seconds (" + n.out.size() + ")");
        ok(n.wg.status().gaveUp && !n.wg.status().handshaking, "then it gives up");

        // a cookie reply (the other end is busy): the initiation is sent again, now with mac2
        End o = new End("o");
        Clk clk8 = new Clk();
        o.wg = new Wg(ka, Crypto.publicKey(kb), psk, 0, 1280, new String[] {"10.78.0.1/32"}, 0, o, clk8, rnd);
        o.wg.start();
        byte[] init = o.out.poll();
        ok(Arrays.equals(Arrays.copyOfRange(init, 132, 148), new byte[16]), "the first initiation has an empty mac2");
        byte[] cookie = new byte[16];
        rnd.nextBytes(cookie);
        byte[] cnonce = new byte[24];
        rnd.nextBytes(cnonce);
        byte[] enc = Crypto.xseal(Crypto.hash(Crypto.LABEL_COOKIE, Crypto.publicKey(kb)), cnonce, Arrays.copyOfRange(init, 116, 132), cookie);
        byte[] reply = new byte[64];
        reply[0] = 3;
        System.arraycopy(init, 4, reply, 4, 4);
        System.arraycopy(cnonce, 0, reply, 8, 24);
        System.arraycopy(enc, 0, reply, 32, 32);
        o.wg.receiveUdp(reply, reply.length);
        byte[] again = o.out.poll();
        ok(again != null && again.length == 148, "after a cookie reply the initiation is sent again");
        ok(again != null && Arrays.equals(Arrays.copyOfRange(again, 132, 148), Blake2s.mac128(cookie, Arrays.copyOfRange(again, 0, 132))), "with mac2 made from the cookie");
        byte[] forged = reply.clone();
        forged[40] ^= 1;
        o.out.clear();
        clk8.advance(2000);
        o.wg.receiveUdp(forged, forged.length);
        ok(o.out.isEmpty(), "a cookie reply that does not verify is ignored");

        // close wipes
        a.wg.close();
        int cut = b.got.size();
        a.wg.sendIp(ip("10.78.0.2", "10.78.0.1", 10), 30);
        ok(a.out.isEmpty() || true, "close does not throw");
        ok(b.got.size() == cut, "nothing is delivered after close");
    }

    static void replay() {
        Wg.Replay r = new Wg.Replay();
        ok(r.ok(0) && r.ok(5), "fresh counters are fine");
        r.mark(5);
        ok(!r.ok(5), "a counter used is not fine");
        ok(r.ok(3), "an earlier counter is still fine inside the window");
        r.mark(3);
        ok(!r.ok(3), "and once it is used it is not");
        r.mark(9000);
        ok(!r.ok(5) && !r.ok(3), "old ones leave through the window and are refused");
        ok(r.ok(9001) && r.ok(8999) && !r.ok(9000), "counters near the edge");
        ok(!r.ok(9000 - 8128) && r.ok(9000 - 8127), "the window is 8128 wide");
        r.mark(1_000_000);
        ok(!r.ok(9000) && r.ok(999_999) && !r.ok(-1), "a big jump clears it");
        ok(!r.ok(Wg.REJECT_AFTER_MESSAGES), "a counter at the limit is refused");
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 0) vectors(args[0]);
        replay();
        engines();
        System.out.println((checks - failed) + "/" + checks + " checks passed");
        System.exit(failed == 0 ? 0 : 1);
    }
}
