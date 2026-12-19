package org.vmos.admin;

import org.json.JSONObject;
import org.vmos.wg.B64;

/** Desktop check of the answer VMOS gives at pairing (VpnPairing): a good answer is accepted as it is, every kind of bad one is refused with a sentence. */
public final class VpnPairingTest {
    static int checks = 0, failed = 0;

    static void ok(boolean c, String what) {
        checks++;
        if (!c) {
            failed++;
            System.out.println("FAIL: " + what);
        }
    }

    static JSONObject good() throws Exception {
        JSONObject v = new JSONObject();
        v.put("vmos_pub", B64.encode(new byte[32]));
        byte[] psk = new byte[32];
        psk[0] = 1;
        v.put("psk", B64.encode(psk));
        v.put("address", "10.78.0.2");
        v.put("vmos_address", "10.78.0.1");
        v.put("portal_port", 8443);
        JSONObject hub = new JSONObject();
        hub.put("host", "130.61.140.128");
        hub.put("port", 51800);
        v.put("hub", hub);
        v.put("keepalive", 25);
        return v;
    }

    static boolean refused(JSONObject v) {
        try {
            VpnPairing.parse(v);
            return false;
        } catch (IllegalArgumentException e) {
            return e.getMessage() != null && e.getMessage().length() > 10;
        }
    }

    public static void main(String[] a) throws Exception {
        VpnPairing p = VpnPairing.parse(good());
        ok(p.portal().equals("https://10.78.0.1:8443") && p.hubPort == 51800 && p.hubHost.equals("130.61.140.128") && p.keepalive == 25 && p.address.equals("10.78.0.2"), "a good answer is taken as it is");
        JSONObject v = good();
        v.remove("keepalive");
        v.remove("portal_port");
        p = VpnPairing.parse(v);
        ok(p.keepalive == 25 && p.portalPort == 8443, "defaults for keepalive and port");
        v = good();
        v.put("keepalive", 1);
        ok(VpnPairing.parse(v).keepalive == 25, "an unreasonable keepalive becomes the default");
        ok(refused(null), "no vpn part");
        v = good();
        v.put("vmos_pub", "AAAA");
        ok(refused(v), "a short public key");
        v = good();
        v.put("psk", B64.encode(new byte[31]));
        ok(refused(v), "a short pre-shared key");
        v = good();
        v.remove("psk");
        ok(refused(v), "no pre-shared key");
        for (String bad : new String[] {"8.8.8.8", "127.0.0.1", "10.78.0", "10.78.0.256", "10.78.0.x", "", "10.78.0.2.3", "169.254.1.1", "0.0.0.0", "fe80::1", "10.78.0.-1", "1e1.0.0.1"}) {
            v = good();
            v.put("address", bad);
            ok(refused(v), "address " + bad);
            v = good();
            v.put("vmos_address", bad);
            ok(refused(v), "Yado One address " + bad);
        }
        v = good();
        v.put("address", "10.78.0.1");
        ok(refused(v), "the phone and Yado One cannot share an address");
        for (String okAddr : new String[] {"10.0.0.5", "172.16.3.4", "172.31.255.254", "192.168.1.9", "100.64.0.1", "100.127.255.1"}) {
            v = good();
            v.put("address", okAddr);
            ok(!refused(v), "private address " + okAddr + " is allowed");
        }
        for (String bad : new String[] {"172.15.0.1", "172.32.0.1", "100.63.0.1", "100.128.0.1", "192.169.0.1", "11.0.0.1"}) {
            v = good();
            v.put("address", bad);
            ok(refused(v), "public address " + bad);
        }
        v = good();
        v.put("portal_port", 0);
        ok(refused(v), "page port 0");
        v.put("portal_port", 70000);
        ok(refused(v), "page port 70000");
        for (String bad : new String[] {"", "a b", "host/evil", "host:80", "-x.com", ".x.com", "x.com-", "a_b.com", "x@y.com", "x\ny"}) {
            v = good();
            v.getJSONObject("hub").put("host", bad);
            ok(refused(v), "relay host '" + bad.replace("\n", "\\n") + "'");
        }
        for (int bad : new int[] {0, 80, 1023, 65536, -5}) {
            v = good();
            v.getJSONObject("hub").put("port", bad);
            ok(refused(v), "relay port " + bad);
        }
        v = good();
        v.remove("hub");
        ok(refused(v), "no relay");
        v = good();
        v.getJSONObject("hub").put("host", "hub.example.org");
        ok(VpnPairing.parse(v).hubHost.equals("hub.example.org"), "a relay by name is fine");
        String[] h = VpnPairing.hubOnly(good());
        ok(h != null && h[0].equals("130.61.140.128") && h[1].equals("51800"), "a later answer may move the relay");
        v = good();
        v.getJSONObject("hub").put("host", "bad host");
        ok(VpnPairing.hubOnly(v) == null && VpnPairing.hubOnly(null) == null && VpnPairing.hubOnly(new JSONObject()) == null, "but not to something invalid");
        System.out.println((checks - failed) + "/" + checks + " checks passed");
        System.exit(failed == 0 ? 0 : 1);
    }
}
