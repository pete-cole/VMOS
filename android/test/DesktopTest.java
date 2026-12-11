package org.vmos.admin;

import java.io.File;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Runs the app's own network code (Http, Client, Addr) on a desktop against a real VMOS server with a self-signed certificate. Only the key is different:
 * the phone keeps it in the Android Keystore; here it is a software key of the same kind (P-256, ECDSA with SHA-256, public key as X.509).
 * Usage: DesktopTest <vmos-enroll.json> <extra-claimed-tailnet-address>   Prints  key=value  lines for the Python test to read.
 */
public class DesktopTest {
    static final class Soft implements Client.Sig {
        final KeyPair kp;
        final boolean lock;
        boolean unlocked = true;                                     // false: the person has not confirmed with the fingerprint yet

        Soft() throws Exception {
            this(true);
        }

        Soft(boolean lock) throws Exception {
            this.lock = lock;
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            kp = g.generateKeyPair();
        }

        public void ready() throws Exception {
            if (lock && !unlocked) throw new Client.AuthNeeded("locked");
        }

        public boolean locked() {
            return lock;
        }

        public boolean hardware() {
            return false;
        }

        public String publicKey() {
            return Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
        }

        public String sign(String m) throws Exception {
            ready();
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(kp.getPrivate());
            s.update(m.getBytes("UTF-8"));
            return Base64.getEncoder().encodeToString(s.sign());
        }
    }

    static void out(String k, Object v) {
        System.out.println(k + "=" + v);
    }

    public static void main(String[] a) throws Exception {
        JSONObject cfg = new JSONObject(new String(Files.readAllBytes(new File(a[0]).toPath()), "UTF-8"));
        String claimed = a[1];
        List<String> bases = new ArrayList<String>();
        JSONArray sv = cfg.getJSONArray("servers");
        for (int i = 0; i < sv.length(); i++) bases.add(sv.getJSONObject(i).getString("url"));
        String pin = cfg.getString("fp");
        Soft key = new Soft();
        Client client = new Client(pin, key);
        List<String> tail = new ArrayList<String>();
        tail.add(claimed);

        // 1. a server whose certificate is not the one in the app is refused before a byte is sent
        Client wrong = new Client("00".repeat(32), key);
        Client.Result w = wrong.enroll(bases, cfg.getString("invite"), cfg.getString("install"), "Desktop phone", tail);
        out("wrong_pin_reached", w.reached);

        // 1b. a phone with no fingerprint or screen lock is refused (when the server asks for one) and the code is not used up
        Client noLock = new Client(pin, new Soft(false));
        Client.Result nl = noLock.enroll(bases, cfg.getString("invite"), cfg.getString("install"), "Desktop phone", tail);
        out("nolock_ok", nl.ok);
        out("nolock_reached", nl.reached);
        out("nolock_code", nl.data.optString("code", ""));
        out("nolock_error", nl.error);

        // 2. pairing: the first address does not answer, the next does
        List<String> tryOrder = new ArrayList<String>();
        tryOrder.add("https://127.0.0.1:1");
        tryOrder.addAll(bases);
        Client.Result e = client.enroll(tryOrder, cfg.getString("invite"), cfg.getString("install"), "Desktop phone", tail);
        out("enroll_ok", e.ok);
        out("enroll_error", e.error);
        String device = e.data.optString("device", "");
        out("device", device);
        out("enroll_state", e.data.optString("state", ""));
        out("enroll_base", e.base);

        // 3. the same code again is refused
        Client.Result again = client.enroll(bases, cfg.getString("invite"), cfg.getString("install"), "Desktop phone", tail);
        out("reuse_ok", again.ok);
        out("reuse_error", again.error);

        // 4. signing in
        Client.Result s = client.session(bases, device, tail);
        out("session_ok", s.ok);
        out("session_error", s.error);
        out("token", s.data.optString("token", ""));
        out("session_state", s.data.optString("state", ""));
        out("session_secure", s.data.has("secure") ? String.valueOf(s.data.optBoolean("secure")) : "missing");
        out("session_base", s.base);

        // 5. another phone's key cannot sign in as this one
        Client thief = new Client(pin, new Soft());
        Client.Result t = thief.session(bases, device, tail);
        out("thief_ok", t.ok);
        out("thief_error", t.error);

        // 5b. a locked key that was not confirmed is not used, and nothing is sent to the server for it
        key.unlocked = false;
        Client.Result locked = client.session(bases, device, tail);
        out("locked_ok", locked.ok);
        out("locked_need_auth", locked.needAuth);
        out("locked_reached", locked.reached);
        key.unlocked = true;
        Client.Result unlockedAgain = client.session(bases, device, tail);
        out("unlocked_ok", unlockedAgain.ok);

        // 6. the address helper
        out("addr_tailnet", Addr.isTailnet("100.101.102.103"));
        out("addr_not_tailnet_a", Addr.isTailnet("100.63.0.1"));
        out("addr_not_tailnet_b", Addr.isTailnet("100.128.0.1"));
        out("addr_not_tailnet_c", Addr.isTailnet("192.168.1.1"));
        out("diag_has_log", Diag.text().contains("/app/api/enroll"));
        out("diag_leaks_key", Diag.text().contains(key.publicKey()) || Diag.text().contains(cfg.getString("invite")));
    }
}
