package org.vmos.admin;

import org.json.JSONObject;
import org.vmos.wg.B64;

/**
 * What VMOS hands over when this phone is paired for the VPN app (the "vpn" part of the enrol answer), checked before anything is stored or used.
 * The answer comes from a server whose certificate was pinned, so this is not defence against a stranger; it keeps a wrong or half-finished answer from ever reaching the tunnel code.
 * Plain Java (and org.json), tested on the desktop.
 *   vmos_pub       VMOS's WireGuard public key, base64, 32 bytes
 *   psk            pre-shared key made for this phone, base64, 32 bytes
 *   address        this phone's address inside the tunnel, private IPv4
 *   vmos_address   VMOS's address inside the tunnel, private IPv4: the only address this app ever sends into the tunnel
 *   portal_port    the TCP port of the VMOS page on vmos_address (default 8443)
 *   hub            {host, port}: the relay and this phone's UDP port on it
 *   keepalive      seconds between keepalives (default 25, 10 to 120)
 */
final class VpnPairing {
    final byte[] vmosPub, psk;
    final String address, vmosAddress, hubHost;
    final int portalPort, hubPort, keepalive;

    private VpnPairing(byte[] vmosPub, byte[] psk, String address, String vmosAddress, int portalPort, String hubHost, int hubPort, int keepalive) {
        this.vmosPub = vmosPub;
        this.psk = psk;
        this.address = address;
        this.vmosAddress = vmosAddress;
        this.portalPort = portalPort;
        this.hubHost = hubHost;
        this.hubPort = hubPort;
        this.keepalive = keepalive;
    }

    String portal() {
        return "https://" + vmosAddress + ":" + portalPort;
    }

    /** @throws IllegalArgumentException with a sentence saying what is wrong */
    static VpnPairing parse(JSONObject v) {
        if (v == null) throw new IllegalArgumentException("This Yado One server did not send VPN settings. Update Yado One, then pair again.");
        byte[] pub = B64.decode(v.optString("vmos_pub", ""));
        byte[] psk = B64.decode(v.optString("psk", ""));
        if (pub == null || pub.length != 32) throw new IllegalArgumentException("Yado One sent a public key that is not 32 bytes.");
        if (psk == null || psk.length != 32) throw new IllegalArgumentException("Yado One sent a pre-shared key that is not 32 bytes.");
        String a = v.optString("address", ""), m = v.optString("vmos_address", "");
        if (!privateV4(a)) throw new IllegalArgumentException("Yado One gave this phone an address that is not a private IPv4 address: " + a);
        if (!privateV4(m)) throw new IllegalArgumentException("Yado One gave its own tunnel address as something that is not a private IPv4 address: " + m);
        if (a.equals(m)) throw new IllegalArgumentException("Yado One gave this phone its own address.");
        int portal = v.optInt("portal_port", 8443);
        if (portal < 1 || portal > 65535) throw new IllegalArgumentException("Yado One sent a page port that is not valid.");
        JSONObject hub = v.optJSONObject("hub");
        if (hub == null) throw new IllegalArgumentException("Yado One sent no relay address.");
        String host = hub.optString("host", "");
        int port = hub.optInt("port", 0);
        if (!hostOk(host)) throw new IllegalArgumentException("Yado One sent a relay address that is not valid.");
        if (port < 1024 || port > 65535) throw new IllegalArgumentException("Yado One sent a relay port that is not valid.");
        int ka = v.optInt("keepalive", 25);
        if (ka < 10 || ka > 120) ka = 25;
        return new VpnPairing(pub, psk, a, m, portal, host, port, ka);
    }

    /** Only the relay's address may change later (the hub moved); keys and tunnel addresses are fixed at pairing. Returns {host, port} or null. */
    static String[] hubOnly(JSONObject v) {
        if (v == null) return null;
        JSONObject hub = v.optJSONObject("hub");
        if (hub == null) return null;
        String host = hub.optString("host", "");
        int port = hub.optInt("port", 0);
        if (!hostOk(host) || port < 1024 || port > 65535) return null;
        return new String[] {host, "" + port};
    }

    static boolean hostOk(String h) {
        if (h == null || h.length() == 0 || h.length() > 253) return false;
        for (int i = 0; i < h.length(); i++) {
            char c = h.charAt(i);
            if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-')) return false;
        }
        return !h.startsWith(".") && !h.startsWith("-") && !h.endsWith("-");
    }

    static boolean privateV4(String ip) {
        String[] p = ip.split("\\.");
        if (p.length != 4) return false;
        int[] n = new int[4];
        for (int i = 0; i < 4; i++) {
            if (p[i].length() == 0 || p[i].length() > 3) return false;
            for (int k = 0; k < p[i].length(); k++) if (p[i].charAt(k) < '0' || p[i].charAt(k) > '9') return false;
            n[i] = Integer.parseInt(p[i]);
            if (n[i] > 255) return false;
        }
        if (n[0] == 10) return true;
        if (n[0] == 172 && n[1] >= 16 && n[1] <= 31) return true;
        if (n[0] == 192 && n[1] == 168) return true;
        return n[0] == 100 && n[1] >= 64 && n[1] <= 127;
    }
}
