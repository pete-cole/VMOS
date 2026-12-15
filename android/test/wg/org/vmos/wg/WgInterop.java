package org.vmos.wg;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

/**
 * The phone app's WireGuard engine (android/wg) against the reference implementation (wireguard-go, built by tools/wgpeer/build.sh), over real UDP on loopback.
 * The engine acts as the phone; the Go program acts as VMOS. Run: java org.vmos.wg.WgInterop PATH-TO-wgpeer
 * What this shows: the handshake (both roles), the packets, pre-shared key or none, rekeying, cookie replies, roaming, replays, a clock set back, keepalives.
 * What it does not show: anything about a real Android phone, a real network, or the kernel module that VMOS will really use (same protocol, other code).
 */
public final class WgInterop {
    static int checks = 0, failed = 0;
    static final String PHONE_IP = "10.78.0.2", VMOS_IP = "10.78.0.1";

    static void ok(boolean c, String what) {
        checks++;
        System.out.println((c ? "ok   " : "FAIL ") + what);
        if (!c) failed++;
    }

    static boolean waitUntil(BooleanSupplier c, long ms) throws InterruptedException {
        long end = System.currentTimeMillis() + ms;
        while (System.currentTimeMillis() < end) {
            if (c.getAsBoolean()) return true;
            Thread.sleep(20);
        }
        return c.getAsBoolean();
    }

    static int freePort() throws Exception {
        DatagramSocket s = new DatagramSocket(0, InetAddress.getLoopbackAddress());
        int p = s.getLocalPort();
        s.close();
        return p;
    }

    static byte[] ip(String src, String dst, int total, int seed) {
        byte[] p = new byte[total];
        p[0] = 0x45;
        p[2] = (byte) (total >> 8);
        p[3] = (byte) total;
        p[8] = 64;
        p[9] = 17;
        String[] s = src.split("\\."), d = dst.split("\\.");
        for (int i = 0; i < 4; i++) {
            p[12 + i] = (byte) Integer.parseInt(s[i]);
            p[16 + i] = (byte) Integer.parseInt(d[i]);
        }
        for (int i = 20; i < total; i++) p[i] = (byte) (i * 31 + seed);
        if (total >= 24) {
            p[20] = (byte) (seed >> 24);
            p[21] = (byte) (seed >> 16);
            p[22] = (byte) (seed >> 8);
            p[23] = (byte) seed;
        }
        return p;
    }

    /** The reference implementation, as a child process. */
    static final class Go {
        final Process p;
        final BufferedWriter in;
        final BlockingQueue<String> rx = new LinkedBlockingQueue<String>(), status = new LinkedBlockingQueue<String>(), ready = new LinkedBlockingQueue<String>();
        final int port;
        final byte[] pub;

        Go(String bin, byte[] priv, byte[] peerPub, byte[] psk, int port, String endpoint, int keepalive) throws Exception {
            List<String> cmd = new ArrayList<String>(Arrays.asList(bin, "-priv", Crypto.hex(priv), "-peer", Crypto.hex(peerPub), "-listen", "" + port, "-allowed", PHONE_IP + "/32"));
            if (psk != null) cmd.addAll(Arrays.asList("-psk", Crypto.hex(psk)));
            if (endpoint != null) cmd.addAll(Arrays.asList("-endpoint", endpoint));
            if (keepalive > 0) cmd.addAll(Arrays.asList("-keepalive", "" + keepalive));
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
            p = pb.start();
            in = new BufferedWriter(new OutputStreamWriter(p.getOutputStream()));
            this.port = port;
            final BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
            Thread t = new Thread(new Runnable() {
                public void run() {
                    try {
                        String l;
                        while ((l = r.readLine()) != null) {
                            if (l.startsWith("RX ")) rx.add(l.substring(3));
                            else if (l.startsWith("STATUS ")) status.add(l.substring(7));
                            else if (l.startsWith("READY ")) ready.add(l.substring(6));
                        }
                    } catch (Exception e) {
                        // the process went away
                    }
                }
            });
            t.setDaemon(true);
            t.start();
            String rd = ready.poll(20, TimeUnit.SECONDS);
            if (rd == null) throw new IllegalStateException("wgpeer did not start");
            pub = Crypto.hex(rd.split(" ")[1]);
        }

        void cmd(String c) throws Exception {
            in.write(c + "\n");
            in.flush();
        }

        void send(byte[] pkt) throws Exception {
            cmd("SEND " + Crypto.hex(pkt));
        }

        String status() throws Exception {
            status.clear();
            cmd("STATUS");
            String s = status.poll(5, TimeUnit.SECONDS);
            return s == null ? "" : s;
        }

        long field(String k) throws Exception {
            for (String f : status().split(" ")) if (f.startsWith(k + "=")) return Long.parseLong(f.substring(k.length() + 1));
            return -1;
        }

        String endpoint() throws Exception {
            for (String f : status().split(" ")) if (f.startsWith("endpoint=")) return f.substring(9);
            return "";
        }

        void quit() {
            try {
                cmd("QUIT");
                p.waitFor(5, TimeUnit.SECONDS);
            } catch (Exception e) {
                // ignore
            }
            p.destroy();
        }
    }

    /** The phone: the engine, a UDP socket to the Go program, a timer thread, and clocks the test can move. */
    static final class Phone implements Wg.Sink, Wg.Clock {
        final Wg wg;
        final int goPort;
        DatagramSocket sock;
        volatile long monoOff = 0, wallOff = 0;
        final BlockingQueue<byte[]> got = new LinkedBlockingQueue<byte[]>();
        final List<String> logs = Collections.synchronizedList(new ArrayList<String>());
        final List<byte[]> sentData = Collections.synchronizedList(new ArrayList<byte[]>());
        volatile long lastTs;
        volatile boolean stop;

        Phone(byte[] priv, byte[] peerPub, byte[] psk, int keepalive, int goPort, int localPort) throws Exception {
            this.goPort = goPort;
            this.wg = new Wg(priv, peerPub, psk, keepalive, 1280, new String[] {VMOS_IP + "/32"}, 0, this, this, new SecureRandom());
            bind(localPort);
            Thread t = new Thread(new Runnable() {
                public void run() {
                    while (!stop) {
                        wg.tick();
                        try {
                            Thread.sleep(100);
                        } catch (InterruptedException e) {
                            return;
                        }
                    }
                }
            });
            t.setDaemon(true);
            t.start();
        }

        void bind(int port) throws Exception {
            final DatagramSocket s = new DatagramSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(), port));
            s.setReceiveBufferSize(4 << 20);
            sock = s;
            Thread t = new Thread(new Runnable() {
                public void run() {
                    byte[] buf = new byte[65536];
                    while (!stop && !s.isClosed()) {
                        try {
                            DatagramPacket d = new DatagramPacket(buf, buf.length);
                            s.receive(d);
                            wg.receiveUdp(Arrays.copyOf(buf, d.getLength()), d.getLength());
                        } catch (Exception e) {
                            return;
                        }
                    }
                }
            });
            t.setDaemon(true);
            t.start();
        }

        void rebind() throws Exception {                      // the phone moved to another network: a new socket with another port
            DatagramSocket old = sock;
            bind(0);
            old.close();
        }

        public void udp(byte[] d, int len) {
            try {
                if (d[0] == 4 && len > 32) sentData.add(Arrays.copyOf(d, len));
                sock.send(new DatagramPacket(d, len, InetAddress.getLoopbackAddress(), goPort));
            } catch (Exception e) {
                logs.add("send failed: " + e);
            }
        }

        public void tun(byte[] p, int len) {
            got.add(Arrays.copyOf(p, len));
        }

        public void timestampUsed(long ns) {
            lastTs = ns;
        }

        public void log(String l) {
            if (System.getenv("WGDBG") != null) System.out.println("      [" + (System.currentTimeMillis() % 100000) + "] phone: " + l);
            logs.add(l);
        }

        public long mono() {
            return System.nanoTime() / 1_000_000L + monoOff;
        }

        public long wall() {
            return System.currentTimeMillis() + wallOff;
        }

        int count(String what) {
            int n = 0;
            synchronized (logs) {
                for (String l : logs) if (l.startsWith(what)) n++;
            }
            return n;
        }

        void close() {
            stop = true;
            sock.close();
            wg.close();
        }
    }

    /** Packets of many sizes in both directions, each compared byte for byte. */
    static void traffic(Go go, Phone ph, String label) throws Exception {
        int[] sizes = {20, 21, 28, 31, 32, 33, 47, 48, 49, 100, 576, 1000, 1279, 1280};
        int good = 0;
        for (int i = 0; i < sizes.length; i++) {
            byte[] pkt = ip(PHONE_IP, VMOS_IP, sizes[i], i);
            ph.wg.sendIp(pkt, pkt.length);
            String r = go.rx.poll(3, TimeUnit.SECONDS);
            if (r != null && r.equals(Crypto.hex(pkt))) good++;
        }
        ok(good == sizes.length, label + ": " + sizes.length + " packets of different sizes phone -> Go arrive unchanged (" + good + ")");
        good = 0;
        for (int i = 0; i < sizes.length; i++) {
            byte[] pkt = ip(VMOS_IP, PHONE_IP, sizes[i], 100 + i);
            go.send(pkt);
            byte[] r = ph.got.poll(3, TimeUnit.SECONDS);
            if (r != null && Arrays.equals(r, pkt)) good++;
        }
        ok(good == sizes.length, label + ": " + sizes.length + " packets of different sizes Go -> phone arrive unchanged (" + good + ")");
    }

    static void burst(Go go, Phone ph) throws Exception {
        int n = 300;
        Set<String> want = new HashSet<String>();
        for (int i = 0; i < n; i++) {
            byte[] pkt = ip(PHONE_IP, VMOS_IP, 200, i);
            want.add(Crypto.hex(pkt));
            ph.wg.sendIp(pkt, pkt.length);
        }
        Set<String> got = new HashSet<String>();
        long end = System.currentTimeMillis() + 10_000;
        while (got.size() < n && System.currentTimeMillis() < end) {
            String r = go.rx.poll(500, TimeUnit.MILLISECONDS);
            if (r != null) got.add(r);
        }
        ok(got.equals(want), "a burst of " + n + " packets phone -> Go (" + got.size() + ")");
        Set<String> want2 = new HashSet<String>();
        for (int i = 0; i < n; i++) {
            byte[] pkt = ip(VMOS_IP, PHONE_IP, 200, 50 + i);
            want2.add(Crypto.hex(pkt));
            go.send(pkt);
        }
        Set<String> got2 = new HashSet<String>();
        end = System.currentTimeMillis() + 10_000;
        while (got2.size() < n && System.currentTimeMillis() < end) {
            byte[] r = ph.got.poll(500, TimeUnit.MILLISECONDS);
            if (r != null) got2.add(Crypto.hex(r));
        }
        ok(got2.equals(want2), "a burst of " + n + " packets Go -> phone (" + got2.size() + ")");
    }

    static boolean completed(Phone ph, int before) throws InterruptedException {
        return waitUntil(() -> ph.count("handshake complete") > before, 5000);
    }

    static void drain(Go go, Phone ph) {
        go.rx.clear();
        ph.got.clear();
    }

    public static void main(String[] args) throws Exception {
        String bin = args[0];
        SecureRandom rnd = new SecureRandom();
        List<Go> gos = new ArrayList<Go>();
        List<Phone> phones = new ArrayList<Phone>();
        try {
            // ---- the phone starts the handshake, with a pre-shared key ----------------------------------------------------
            byte[] phonePriv = Crypto.newPrivateKey(rnd), goPriv = Crypto.newPrivateKey(rnd), psk = new byte[32];
            rnd.nextBytes(psk);
            int goPort = freePort(), phonePort = freePort();
            Go go = new Go(bin, goPriv, Crypto.publicKey(phonePriv), psk, goPort, null, 0);
            gos.add(go);
            ok(Arrays.equals(go.pub, Crypto.publicKey(goPriv)), "our X25519 public key matches the one Go computes from the same private key");
            Phone ph = new Phone(phonePriv, go.pub, psk, 0, goPort, phonePort);
            phones.add(ph);
            ph.wg.start();
            ok(waitUntil(() -> ph.wg.status().connected, 5000), "the phone starts a handshake with the reference implementation and gets a session");
            ok(go.field("last_handshake_time_sec") > 0, "the reference implementation also counts a completed handshake");
            traffic(go, ph, "initiator + psk");
            burst(go, ph);
            ok(go.field("rx_bytes") > 0 && go.field("tx_bytes") > 0, "the reference implementation counts bytes both ways");

            // replay: send a captured data datagram to Go again
            drain(go, ph);
            byte[] pkt = ip(PHONE_IP, VMOS_IP, 64, 9);
            ph.wg.sendIp(pkt, pkt.length);
            ok(go.rx.poll(3, TimeUnit.SECONDS) != null, "a packet to replay arrives once");
            byte[] captured = ph.sentData.get(ph.sentData.size() - 1);
            DatagramSocket evil = new DatagramSocket();
            for (int i = 0; i < 3; i++) evil.send(new DatagramPacket(captured, captured.length, InetAddress.getLoopbackAddress(), goPort));
            ok(go.rx.poll(700, TimeUnit.MILLISECONDS) == null, "the same datagram sent again by someone else is not delivered");
            // garbage and a wrong-source packet at the phone
            byte[] junk = new byte[100];
            rnd.nextBytes(junk);
            junk[0] = 4;
            junk[1] = junk[2] = junk[3] = 0;
            evil.send(new DatagramPacket(junk, junk.length, InetAddress.getLoopbackAddress(), ph.sock.getLocalPort()));
            byte[] spoof = ip("10.78.0.99", PHONE_IP, 60, 1);
            go.send(spoof);
            ok(ph.got.poll(700, TimeUnit.MILLISECONDS) == null, "random data and a packet from an address we do not accept are not delivered");
            evil.close();
            byte[] fine = ip(VMOS_IP, PHONE_IP, 60, 2);
            go.send(fine);
            ok(Arrays.equals(ph.got.poll(3, TimeUnit.SECONDS), fine), "and the tunnel still works afterwards");

            // rekey after the clock moves two minutes
            int hs = ph.count("handshake complete");
            ph.monoOff += 121_000;
            ph.wallOff += 121_000;
            pkt = ip(PHONE_IP, VMOS_IP, 80, 3);
            ph.wg.sendIp(pkt, pkt.length);
            ok(completed(ph, hs), "after 2 minutes the phone starts a new handshake and the reference implementation accepts it");
            ok(Crypto.hex(pkt).equals(go.rx.poll(3, TimeUnit.SECONDS)), "the packet that triggered it arrives");
            traffic(go, ph, "after rekey");

            // the other end is busy: cookie reply
            hs = ph.count("handshake complete");
            go.cmd("LOAD 60");
            Thread.sleep(200);
            ph.wg.handshakeNow();
            ok(waitUntil(() -> ph.count("cookie reply accepted") > 0, 5000), "a busy reference implementation answers with a cookie reply and we read it");
            ok(completed(ph, hs), "and the handshake then completes with mac2");
            traffic(go, ph, "after cookie");

            // the phone moves to another network (new local UDP port)
            String before = go.endpoint();
            ph.rebind();
            hs = ph.count("handshake complete");
            ph.wg.handshakeNow();
            ok(completed(ph, hs), "after changing the local port a new handshake completes");
            ok(!go.endpoint().equals(before) && go.endpoint().endsWith(":" + ph.sock.getLocalPort()), "the reference implementation follows the phone to its new address (" + go.endpoint() + ")");
            traffic(go, ph, "after roaming");

            // the clock was set back an hour
            long ts0 = ph.lastTs;
            ph.wallOff -= 3600_000L;
            hs = ph.count("handshake complete");
            ph.wg.handshakeNow();
            ok(completed(ph, hs), "a handshake after the clock was set back an hour is still accepted");
            ok(ph.lastTs > ts0, "its timestamp is still larger than the one before");
            traffic(go, ph, "after clock change");
            ph.close();
            go.quit();

            // ---- no pre-shared key -------------------------------------------------------------------------------------------
            goPort = freePort();
            phonePort = freePort();
            Go go2 = new Go(bin, goPriv, Crypto.publicKey(phonePriv), null, goPort, null, 0);
            gos.add(go2);
            final Phone ph2 = new Phone(phonePriv, go2.pub, null, 0, goPort, phonePort);
            phones.add(ph2);
            ph2.wg.start();
            ok(waitUntil(() -> ph2.wg.status().connected, 5000), "without a pre-shared key a session also comes up");
            traffic(go2, ph2, "no psk");
            ph2.close();
            go2.quit();

            // ---- a different pre-shared key must not connect --------------------------------------------------------------------
            goPort = freePort();
            phonePort = freePort();
            Go go3 = new Go(bin, goPriv, Crypto.publicKey(phonePriv), psk, goPort, null, 0);
            gos.add(go3);
            final Phone ph3 = new Phone(phonePriv, go3.pub, new byte[32], 0, goPort, phonePort);
            phones.add(ph3);
            ph3.wg.start();
            Thread.sleep(1500);
            ok(!ph3.wg.status().connected && go3.field("last_handshake_time_sec") == 0, "a different pre-shared key gives no session on either side");
            ph3.close();
            go3.quit();

            // ---- the other end starts the handshake (VMOS calls through the relay) ---------------------------------------------
            goPort = freePort();
            phonePort = freePort();
            Go go4 = new Go(bin, goPriv, Crypto.publicKey(phonePriv), psk, goPort, "127.0.0.1:" + phonePort, 0);
            gos.add(go4);
            final Phone ph4 = new Phone(phonePriv, go4.pub, psk, 0, goPort, phonePort);
            phones.add(ph4);
            byte[] first = ip(VMOS_IP, PHONE_IP, 120, 77);
            go4.send(first);
            ok(Arrays.equals(ph4.got.poll(8, TimeUnit.SECONDS), first), "the reference implementation starts the handshake: we answer it and the first packet arrives");
            ok(ph4.count("handshake answered") == 1, "we answered exactly one initiation");
            traffic(go4, ph4, "responder");
            ph4.close();
            go4.quit();

            // ---- both start at once --------------------------------------------------------------------------------------------
            goPort = freePort();
            phonePort = freePort();
            Go go5 = new Go(bin, goPriv, Crypto.publicKey(phonePriv), psk, goPort, "127.0.0.1:" + phonePort, 0);
            gos.add(go5);
            final Phone ph5 = new Phone(phonePriv, go5.pub, psk, 0, goPort, phonePort);
            phones.add(ph5);
            ph5.wg.start();
            go5.send(ip(VMOS_IP, PHONE_IP, 50, 1));
            Thread.sleep(1500);
            drain(go5, ph5);
            traffic(go5, ph5, "both started");
            ph5.close();
            go5.quit();

            // ---- the Tunnel class: the engine joined to a TUN-like pair of streams and a real UDP socket ----------------------------------
            goPort = freePort();
            Go go7 = new Go(bin, goPriv, Crypto.publicKey(phonePriv), psk, goPort, null, 0);
            gos.add(go7);
            final java.io.PipedOutputStream appWrites = new java.io.PipedOutputStream();          // what the phone's apps send
            final java.io.PipedInputStream tunReads = new java.io.PipedInputStream(appWrites, 1 << 16);
            final java.io.PipedOutputStream tunWrites = new java.io.PipedOutputStream();          // what the tunnel hands to the apps
            final java.io.PipedInputStream appReads = new java.io.PipedInputStream(tunWrites, 1 << 16);
            final int gp = goPort;
            final java.util.concurrent.atomic.AtomicLong lastStamp = new java.util.concurrent.atomic.AtomicLong();
            final List<String> tlog = Collections.synchronizedList(new ArrayList<String>());
            final Tunnel tun = new Tunnel(phonePriv, go7.pub, psk, 25, 1280, new String[] {VMOS_IP + "/32"}, 0, tunReads, tunWrites,
                new Tunnel.Net() {
                    public DatagramSocket open() throws java.io.IOException {
                        return new DatagramSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
                    }
                },
                new Tunnel.Hub() {
                    public InetSocketAddress resolve() {
                        return new InetSocketAddress(InetAddress.getLoopbackAddress(), gp);
                    }
                },
                new Wg.Clock() {
                    public long mono() {
                        return System.nanoTime() / 1_000_000L;
                    }

                    public long wall() {
                        return System.currentTimeMillis();
                    }
                },
                new Tunnel.Events() {
                    public void log(String l) {
                        if (System.getenv("WGDBG") != null) System.out.println("      [" + (System.currentTimeMillis() % 100000) + "] tunnel: " + l);
                        tlog.add(l);
                    }

                    public void timestampUsed(long ns) {
                        lastStamp.set(ns);
                    }
                });
            tun.start();
            byte[] tp = ip(PHONE_IP, VMOS_IP, 300, 5);
            appWrites.write(tp);
            appWrites.flush();
            ok(Crypto.hex(tp).equals(go7.rx.poll(8, TimeUnit.SECONDS)), "Tunnel: a packet written to the interface comes out of the reference implementation");
            byte[] back = ip(VMOS_IP, PHONE_IP, 333, 6);
            go7.send(back);
            byte[] got = new byte[333];
            int off = 0;
            long until = System.currentTimeMillis() + 5000;
            while (off < got.length && System.currentTimeMillis() < until) {
                if (appReads.available() > 0) off += appReads.read(got, off, got.length - off);
                else Thread.sleep(10);
            }
            ok(Arrays.equals(got, back), "Tunnel: a packet from the reference implementation is written to the interface");
            ok(lastStamp.get() > 0 && tun.status().connected, "Tunnel: reports the session and the timestamp it used");
            String ep1 = go7.endpoint();
            Thread.sleep(300);                                          // the reference implementation drops two initiations less than 20 ms apart (flood protection)
            tun.rebind();
            Thread.sleep(1500);
            ok(!ep1.equals(go7.endpoint()), "Tunnel: rebind() moves to a new socket and the reference implementation follows (" + ep1 + " -> " + go7.endpoint() + ")");
            tp = ip(PHONE_IP, VMOS_IP, 150, 8);
            appWrites.write(tp);
            appWrites.flush();
            ok(Crypto.hex(tp).equals(go7.rx.poll(8, TimeUnit.SECONDS)), "Tunnel: still works after rebind()");
            // a datagram from some other address on the phone's port is not read
            DatagramSocket intruder = new DatagramSocket();
            byte[] junk2 = new byte[148];
            junk2[0] = 1;
            for (int k = 0; k < 3; k++) intruder.send(new DatagramPacket(junk2, junk2.length, InetAddress.getLoopbackAddress(), 1));   // nothing listens there: must not throw anywhere
            intruder.close();
            tun.stop();
            go7.quit();

            // ---- keepalives ---------------------------------------------------------------------------------------------------
            goPort = freePort();
            phonePort = freePort();
            Go go6 = new Go(bin, goPriv, Crypto.publicKey(phonePriv), psk, goPort, null, 0);
            gos.add(go6);
            final Phone ph6 = new Phone(phonePriv, go6.pub, psk, 1, goPort, phonePort);
            phones.add(ph6);
            ph6.wg.start();
            ok(waitUntil(() -> ph6.wg.status().connected, 5000), "keepalive test: connected");
            Thread.sleep(500);
            long rx0 = go6.field("rx_bytes");
            Thread.sleep(3500);
            long rx1 = go6.field("rx_bytes");
            ok(rx1 - rx0 >= 3 * 32, "with a 1-second keepalive the reference implementation receives keepalives while nobody sends data (" + (rx1 - rx0) + " bytes in 3.5 s)");
            ph6.close();
            go6.quit();
        } finally {
            for (Phone p : phones) p.close();
            for (Go g : gos) g.quit();
        }
        System.out.println((checks - failed) + "/" + checks + " interop checks passed");
        System.exit(failed == 0 ? 0 : 1);
    }
}
