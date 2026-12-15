package org.vmos.wg;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.security.SecureRandom;

/**
 * A running tunnel: the engine (Wg) joined to the two things it needs, the phone's virtual network interface (a stream of IP packets in and out) and a UDP socket to the relay.
 * Plain Java with the platform pieces passed in, so that the desktop test can run it against the real WireGuard and the phone app runs the same code with the VpnService's file.
 *
 * Three small threads: one reads packets the phone's apps send, one reads datagrams from the relay, one calls the engine's clock about four times a second.
 * When the phone changes network, rebind() throws the socket away and starts a new handshake at once, because the relay (and VMOS behind it) sees a new source address.
 */
public final class Tunnel implements Wg.Sink {
    /** Where the relay is. Asked again at every rebind, because a name may point somewhere else after a change of network. */
    public interface Hub {
        InetSocketAddress resolve() throws IOException;
    }

    /** A UDP socket that does not go through the tunnel itself (on the phone: protected from the VPN). */
    public interface Net {
        DatagramSocket open() throws IOException;
    }

    public interface Events {
        void log(String line);

        /** The engine used this timestamp for a handshake; keep it (it must only ever grow, also after the app restarts). */
        void timestampUsed(long ns);
    }

    private final Wg wg;
    private final InputStream tunIn;
    private final OutputStream tunOut;
    private final Net net;
    private final Hub hub;
    private final Events events;
    private final int mtu;
    private volatile DatagramSocket sock;
    private volatile InetSocketAddress hubAddr;
    private volatile boolean running;
    private long udpOut, udpIn;
    private final Object lock = new Object();

    public Tunnel(byte[] myPriv, byte[] vmosPub, byte[] psk, int keepaliveSeconds, int mtu, String[] allowedIn, long lastTimestampNs,
                  InputStream tunIn, OutputStream tunOut, Net net, Hub hub, Wg.Clock clock, Events events) {
        this.tunIn = tunIn;
        this.tunOut = tunOut;
        this.net = net;
        this.hub = hub;
        this.events = events;
        this.mtu = mtu;
        this.wg = new Wg(myPriv, vmosPub, psk, keepaliveSeconds, mtu, allowedIn, lastTimestampNs, this, clock, new SecureRandom());
    }

    public Wg.Status status() {
        return wg.status();
    }

    public synchronized void start() throws IOException {
        if (running) return;
        openSocket();
        running = true;
        thread("vmos-tun-in", new Runnable() {
            public void run() {
                byte[] buf = new byte[mtu + 100];
                while (running) {
                    try {
                        int n = tunIn.read(buf);
                        if (n < 0) break;
                        if (n > 0) wg.sendIp(buf, n);
                    } catch (IOException e) {
                        if (running) events.log("the phone's tunnel interface closed: " + e.getMessage());
                        break;
                    }
                }
                running = false;
            }
        });
        thread("vmos-timer", new Runnable() {
            public void run() {
                while (running) {
                    try {
                        wg.tick();
                        Thread.sleep(250);
                    } catch (InterruptedException e) {
                        return;
                    } catch (RuntimeException e) {
                        events.log("timer: " + e);
                    }
                }
            }
        });
        wg.start();
    }

    private void thread(String name, Runnable r) {
        Thread t = new Thread(r, name);
        t.setDaemon(true);
        t.start();
    }

    private void openSocket() throws IOException {
        InetSocketAddress addr = hub.resolve();
        final DatagramSocket s = net.open();
        synchronized (lock) {
            DatagramSocket old = sock;
            sock = s;
            hubAddr = addr;
            if (old != null) old.close();
        }
        thread("vmos-udp-in", new Runnable() {
            public void run() {
                byte[] buf = new byte[2048];
                while (!s.isClosed()) {
                    try {
                        DatagramPacket p = new DatagramPacket(buf, buf.length);
                        s.receive(p);
                        if (!p.getSocketAddress().equals(hubAddr)) continue;       // only what the relay sends: anything else on this port is not ours
                        udpIn += p.getLength();
                        wg.receiveUdp(buf, p.getLength());
                    } catch (IOException e) {
                        return;                                                      // the socket was closed
                    } catch (RuntimeException e) {
                        events.log("receive: " + e);
                    }
                }
            }
        });
    }

    /** The phone moved to another network (or woke up): a new socket, and a new handshake at once. */
    public void rebind() {
        if (!running) return;
        try {
            openSocket();
        } catch (IOException e) {
            events.log("could not open a new socket: " + e.getMessage());
            return;
        }
        wg.handshakeNow();
    }

    public void stop() {
        running = false;
        synchronized (lock) {
            if (sock != null) sock.close();
        }
        wg.close();
        try {
            tunIn.close();
        } catch (IOException e) {
            // already closed
        }
    }

    // ---- what the engine calls ------------------------------------------------------------------------------------------------

    public void udp(byte[] d, int len) {
        DatagramSocket s = sock;
        InetSocketAddress a = hubAddr;
        if (s == null || a == null) return;
        try {
            s.send(new DatagramPacket(d, len, a));
            udpOut += len;
        } catch (IOException e) {
            events.log("send failed: " + e.getMessage());                          // no network for a moment: the engine tries again by itself
        }
    }

    public void tun(byte[] p, int len) {
        try {
            synchronized (tunOut) {
                tunOut.write(p, 0, len);
            }
        } catch (IOException e) {
            events.log("could not hand a packet to the phone: " + e.getMessage());
        }
    }

    public void timestampUsed(long ns) {
        events.timestampUsed(ns);
    }

    public void log(String line) {
        events.log(line);
    }
}
