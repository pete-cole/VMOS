package org.vmos.admin;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Tailscale addresses (100.64.0.0 to 100.127.255.255). Plain Java. */
final class Addr {
    private Addr() {}

    static boolean isTailnet(String ip) {
        String[] p = ip.split("\\.");
        if (p.length != 4) return false;
        try {
            int a = Integer.parseInt(p[0]), b = Integer.parseInt(p[1]);
            return a == 100 && b >= 64 && b <= 127;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    /** The Tailscale addresses this phone has right now: the Tailscale app gives its VPN connection one while it is switched on. Empty when it is off. */
    static List<String> tailnetIps() {
        List<String> out = new ArrayList<String>();
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                for (InetAddress a : Collections.list(ni.getInetAddresses())) {
                    if (a instanceof Inet4Address && isTailnet(a.getHostAddress())) out.add(a.getHostAddress());
                }
            }
        } catch (Exception e) {
            Diag.log("could not list network addresses: " + e.getMessage());
        }
        return out;
    }
}
