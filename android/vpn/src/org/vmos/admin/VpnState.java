package org.vmos.admin;

/** What the tunnel service tells the screen, and the few things the screen tells the service. Both live in the same process, so plain fields are enough. Holds no keys. */
final class VpnState {
    private VpnState() {}

    /** The settings for the next start, handed over by the screen once the person has confirmed with the screen lock. Taken (and cleared) by the service. */
    static volatile VpnStore.Config pending;

    static volatile boolean running;             // the service has built the tunnel and is working
    static volatile boolean connected;           // a WireGuard session with VMOS is up
    static volatile boolean handshaking;
    static volatile boolean gaveUp;              // no answer from the relay for 90 seconds
    static volatile long lastHandshake;          // wall clock, 0 = never
    static volatile long rx, tx;                 // bytes through the tunnel
    static volatile String problem = "";         // a sentence when the service could not start, or was switched off from outside
    static volatile long lastSeen;               // the screen was in front at this time (ms, wall clock); the service stops itself when it has not been for a while

    static void touch() {
        lastSeen = System.currentTimeMillis();
    }

    static void reset() {
        running = false;
        connected = false;
        handshaking = false;
        gaveUp = false;
        rx = 0;
        tx = 0;
    }
}
