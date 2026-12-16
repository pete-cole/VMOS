package org.vmos.admin;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.security.MessageDigest;
import java.util.Arrays;

import org.vmos.wg.Blake2s;

/**
 * The phone's end of the cloud hub's mailbox (vmos/hubproto.py and hub/vmos_relay.py on the server side have the description).
 * The hub keeps a few sealed messages for the phone on this phone's own lane and hands them over when the phone says hello. It cannot read them. This class says hello every
 * 25 seconds (which also keeps the way back through the home router and the mobile network open), echoes the cookie the hub sends so the hub knows the address is real,
 * passes every message that arrives to the listener, and can send a message (a reply) and tell the hub which message is done.
 * Every datagram the phone sends carries a 16-byte check made from the VMOS public key of the lane, which keeps scanners out (it is not a secret). Plain Java.
 */
final class Mailbox implements Runnable {
    interface Listener {
        /** A sealed message from the hub. Called on the mailbox's own thread; return quickly. */
        void onMessage(byte[] sealed);
    }

    static final int HELLO = 1, COOKIE = 2, MSG = 3, ACK = 4, DROP = 5;
    static final int MAX_MSG = 900, TAG = 8;
    private static final byte[] MAGIC = {'V', 'M', 'B', 'X'};

    /** How often to say hello. A field so that the desktop test can make it short. */
    static volatile long helloEveryMs = 25000;
    private static volatile Mailbox current;

    private final String host;
    private final int port;
    private final byte[] key;
    private final Listener listener;
    private volatile boolean stopped;
    private volatile DatagramSocket sock;
    private volatile InetAddress addr;
    private volatile byte[] cookie = new byte[0];
    private volatile long lastAck;
    private Thread thread;

    Mailbox(String host, int port, byte[] vmosPub, Listener listener) {
        this.host = host;
        this.port = port;
        this.key = key(vmosPub);
        this.listener = listener;
    }

    /** The mailbox that is running in this process, if any (the prompt screen answers through it). */
    static Mailbox current() {
        Mailbox m = current;
        return m != null && !m.stopped ? m : null;
    }

    String where() {
        return host + ":" + port;
    }

    /** True when the hub has acknowledged a hello in the last minute and a half. */
    boolean reachable() {
        return System.currentTimeMillis() - lastAck < 90000;
    }

    synchronized void start() {
        if (thread != null) return;
        stopped = false;
        current = this;
        thread = new Thread(this, "vmos-mailbox");
        thread.setDaemon(true);
        thread.start();
    }

    synchronized void stop() {
        stopped = true;
        if (current == this) current = null;
        DatagramSocket s = sock;
        if (s != null) s.close();
        Thread t = thread;
        thread = null;
        if (t != null) t.interrupt();
    }

    // ------------------------------------------------------------------------------------------------------------------------ the datagrams
    static byte[] key(byte[] vmosPub) {
        return Blake2s.hash(new byte[] {'v', 'm', 'b', 'x', '-', '-', '-', '-'}, vmosPub);
    }

    static byte[] pack(int typ, byte[] body, byte[] key) {
        byte[] head = new byte[5 + body.length];
        System.arraycopy(MAGIC, 0, head, 0, 4);
        head[4] = (byte) typ;
        System.arraycopy(body, 0, head, 5, body.length);
        byte[] tag = Blake2s.mac128(key, head);
        byte[] out = Arrays.copyOf(head, head.length + 16);
        System.arraycopy(tag, 0, out, head.length, 16);
        return out;
    }

    /** What the hub sent: {type, body...} or null when it is not a mailbox datagram. The hub's own answers carry no check. */
    static byte[] unpackFromHub(byte[] d, int len) {
        if (len < 5 || len > 5 + MAX_MSG + 16 || d[0] != MAGIC[0] || d[1] != MAGIC[1] || d[2] != MAGIC[2] || d[3] != MAGIC[3]) return null;
        return Arrays.copyOfRange(d, 4, len);
    }

    /** The short name the two ends use for a message when one says "that one is done". */
    static byte[] tag(byte[] msg) {
        try {
            return Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(msg), TAG);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------------------------------------------------------------ talking
    private boolean out(int typ, byte[] body) {
        DatagramSocket s = sock;
        InetAddress a = addr;
        if (s == null || a == null || body.length > MAX_MSG) return false;
        try {
            byte[] d = pack(typ, body, key);
            s.send(new DatagramPacket(d, d.length, a, port));
            return true;
        } catch (IOException e) {
            Diag.log("mailbox: could not send (" + e.getMessage() + ")");
            return false;
        }
    }

    /** Hands a sealed reply to the hub. False when the mailbox has no socket right now. */
    boolean send(byte[] sealed) {
        return out(MSG, sealed);
    }

    /** Tells the hub the message is done, so it stops handing it over. */
    void drop(byte[] sealed) {
        out(DROP, tag(sealed));
    }

    /** Sends one message without listening (for a reply when the listener is not running). The hub passes it on to VMOS if VMOS is listening, or keeps it for a moment. */
    static boolean sendOnce(String host, int port, byte[] vmosPub, byte[] sealed) {
        DatagramSocket s = null;
        try {
            s = new DatagramSocket();
            byte[] d = pack(MSG, sealed, key(vmosPub));
            s.send(new DatagramPacket(d, d.length, InetAddress.getByName(host), port));
            return true;
        } catch (IOException e) {
            Diag.log("mailbox: could not send one message (" + e.getMessage() + ")");
            return false;
        } finally {
            if (s != null) s.close();
        }
    }

    @Override
    public void run() {
        long lastHello = 0;
        byte[] buf = new byte[2048];
        while (!stopped) {
            try {
                if (sock == null) {
                    addr = InetAddress.getByName(host);
                    DatagramSocket s = new DatagramSocket();
                    s.setSoTimeout(1500);
                    sock = s;
                    cookie = new byte[0];
                    lastHello = 0;
                    Diag.log("mailbox: listening through " + host + ":" + port);
                }
                long now = System.currentTimeMillis();
                if (now - lastHello >= helloEveryMs) {
                    out(HELLO, cookie);
                    lastHello = now;
                }
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                try {
                    sock.receive(p);
                } catch (SocketTimeoutException e) {
                    continue;
                }
                if (!p.getAddress().equals(addr) || p.getPort() != port) continue;               // only the hub speaks here
                byte[] m = unpackFromHub(buf, p.getLength());
                if (m == null || m.length < 1) continue;
                int typ = m[0] & 0xff;
                byte[] body = Arrays.copyOfRange(m, 1, m.length);
                if (typ == COOKIE && body.length == 16) {
                    cookie = body;                                                              // now the hello that counts
                    out(HELLO, cookie);
                    lastHello = System.currentTimeMillis();
                } else if (typ == ACK) {
                    lastAck = System.currentTimeMillis();
                } else if (typ == MSG && body.length >= 1 && body.length <= MAX_MSG) {
                    try {
                        listener.onMessage(body);
                    } catch (RuntimeException e) {
                        Diag.log("mailbox: a message could not be handled (" + e + ")");
                    }
                }
            } catch (IOException e) {
                if (stopped) break;
                Diag.log("mailbox: " + e.getMessage() + "; trying again in a few seconds");
                DatagramSocket s = sock;
                sock = null;
                if (s != null) s.close();
                try {
                    Thread.sleep(4000);
                } catch (InterruptedException ie) {
                    break;
                }
            }
        }
        DatagramSocket s = sock;
        sock = null;
        if (s != null) s.close();
    }
}
