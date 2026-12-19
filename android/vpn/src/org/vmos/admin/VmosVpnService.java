package org.vmos.admin;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.HashSet;
import java.util.Set;

import org.vmos.wg.Tunnel;
import org.vmos.wg.Wg;

import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;

/**
 * The VPN itself. Android gives the app a virtual network interface; this service joins it to the WireGuard tunnel (org.vmos.wg.Tunnel).
 * What goes into the tunnel is narrow on purpose:
 *   only this app's own traffic uses the VPN (every other app on the phone is untouched and does not know it exists)
 *   the only route is the one address of VMOS inside the tunnel: nothing else the app does goes this way
 * The tunnel lives only while the app is on the screen (and two minutes after), so there is no notification to keep it alive and nothing left running in the background.
 */
public class VmosVpnService extends VpnService {
    static final String ACTION_STOP = "org.vmos.vpn.STOP";
    private static final int MTU = 1280;
    private static final long LEAVE_AFTER = 150_000;              // the screen has been away this long: switch off

    private final Object lock = new Object();
    private final Handler main = new Handler(Looper.getMainLooper());
    private Tunnel tunnel;
    private ParcelFileDescriptor tun;
    private VpnStore.Config cfg;
    private ConnectivityManager cm;
    private ConnectivityManager.NetworkCallback netCb;
    private volatile boolean alive;
    private long armedAt;
    private final Set<Network> seen = new HashSet<Network>();
    private volatile InetSocketAddress lastHub;
    private final Runnable rebind = new Runnable() {
        public void run() {
            Tunnel t = tunnel;
            if (t != null) {
                Diag.log("the phone's network changed: starting again on the new one");
                t.rebind();
            }
        }
    };

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        final VpnStore.Config c = VpnState.pending;
        VpnState.pending = null;
        if (c == null) {                                                       // started again by Android with nothing to start with: the keys are only ever handed over by the screen
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        shutdown();
        new Thread(new Runnable() {
            public void run() {
                begin(c);
            }
        }, "vmos-vpn-start").start();
        return START_NOT_STICKY;
    }

    private void begin(VpnStore.Config c) {
        synchronized (lock) {
            try {
                VpnState.reset();
                VpnState.problem = "";
                cfg = c;
                Builder b = new Builder().setSession("Yado One VPN").setMtu(MTU).addAddress(c.address, 32).addRoute(c.vmosAddress, 32).setBlocking(true);
                b.addAllowedApplication(getPackageName());                      // this app only
                tun = b.establish();
                if (tun == null) {
                    fail("Android did not allow the VPN. Open the app again and accept the VPN request.");
                    return;
                }
                final VpnStore store = new VpnStore(this, false);
                final InetSocketAddress first = new InetSocketAddress(InetAddress.getByName(c.hubHost), c.hubPort);
                lastHub = first;
                final String host = c.hubHost;
                final int port = c.hubPort;
                tunnel = new Tunnel(c.priv, c.vmosPub, c.psk, c.keepalive, MTU, new String[] {c.vmosAddress + "/32"}, c.lastTimestamp,
                        new FileInputStream(tun.getFileDescriptor()), new FileOutputStream(tun.getFileDescriptor()),
                        new Tunnel.Net() {
                            public DatagramSocket open() throws IOException {
                                DatagramSocket s = new DatagramSocket();
                                if (!protect(s)) {                              // without this the packets would go into the tunnel itself
                                    s.close();
                                    throw new IOException("Android would not keep the relay connection outside the VPN");
                                }
                                return s;
                            }
                        },
                        new Tunnel.Hub() {
                            public InetSocketAddress resolve() {
                                try {
                                    lastHub = new InetSocketAddress(InetAddress.getByName(host), port);
                                } catch (IOException e) {
                                    Diag.log("could not look up the relay's address, using the last one: " + e.getMessage());
                                }
                                return lastHub;
                            }
                        },
                        new Wg.Clock() {
                            public long mono() {
                                return SystemClock.elapsedRealtime();            // keeps counting while the phone sleeps
                            }

                            public long wall() {
                                return System.currentTimeMillis();
                            }
                        },
                        new Tunnel.Events() {
                            public void log(String line) {
                                Diag.log("tunnel: " + line);
                            }

                            public void timestampUsed(long ns) {
                                store.saveTimestamp(ns);
                            }
                        });
                alive = true;
                VpnState.running = true;
                VpnState.touch();
                watchNetworks();
                tunnel.start();
                Diag.log("the tunnel is on: this phone " + c.address + " to Yado One " + c.vmosAddress + " through the relay " + c.hubHost + ":" + c.hubPort);
                startWatcher();
            } catch (Exception e) {
                Diag.log("the tunnel could not start: " + e);
                fail("The VPN could not start: " + e.getMessage());
            }
        }
    }

    private void fail(String why) {
        VpnState.problem = why;
        shutdown();
        stopSelf();
    }

    private void startWatcher() {
        Thread t = new Thread(new Runnable() {
            public void run() {
                while (alive) {
                    Tunnel x = tunnel;
                    if (x == null) return;
                    Wg.Status st = x.status();
                    VpnState.connected = st.connected;
                    VpnState.handshaking = st.handshaking;
                    VpnState.gaveUp = st.gaveUp;
                    VpnState.lastHandshake = st.lastHandshakeWall;
                    VpnState.rx = st.rx;
                    VpnState.tx = st.tx;
                    if (System.currentTimeMillis() - VpnState.lastSeen > LEAVE_AFTER) {
                        Diag.log("the app has been out of sight for a while: switching the VPN off");
                        shutdown();
                        stopSelf();
                        return;
                    }
                    try {
                        Thread.sleep(1000);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            }
        }, "vmos-vpn-watch");
        t.setDaemon(true);
        t.start();
    }

    /** When the phone changes from Wi-Fi to mobile data (or back), the relay sees a new source address: open a new socket and shake hands again at once. */
    private void watchNetworks() {
        try {
            cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            armedAt = System.currentTimeMillis() + 3000;                       // the networks that are already there are announced first: those are not changes
            netCb = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network n) {
                    boolean fresh;
                    synchronized (seen) {
                        fresh = seen.add(n);
                    }
                    if (fresh && System.currentTimeMillis() > armedAt) changed();
                }

                @Override
                public void onLost(Network n) {
                    boolean had;
                    synchronized (seen) {
                        had = seen.remove(n);
                    }
                    if (had && System.currentTimeMillis() > armedAt) changed();
                }
            };
            cm.registerNetworkCallback(new NetworkRequest.Builder().addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET).build(), netCb);
        } catch (Exception e) {
            Diag.log("could not watch for network changes: " + e.getMessage());
        }
    }

    private void changed() {
        main.removeCallbacks(rebind);
        main.postDelayed(rebind, 1000);                                       // several announcements come together
    }

    @Override
    public void onRevoke() {
        VpnState.problem = "Android switched the Yado One VPN off (another VPN app was turned on, or it was switched off in Settings).";
        Diag.log("the VPN was switched off by Android");
        shutdown();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        shutdown();
        super.onDestroy();
    }

    private void shutdown() {
        synchronized (lock) {
            alive = false;
            main.removeCallbacks(rebind);
            if (cm != null && netCb != null) {
                try {
                    cm.unregisterNetworkCallback(netCb);
                } catch (Exception e) {
                    // not registered
                }
            }
            netCb = null;
            synchronized (seen) {
                seen.clear();
            }
            if (tunnel != null) tunnel.stop();
            tunnel = null;
            if (tun != null) {
                try {
                    tun.close();
                } catch (IOException e) {
                    // already closed
                }
            }
            tun = null;
            if (cfg != null) cfg.wipe();
            cfg = null;
            VpnState.reset();
        }
    }
}
