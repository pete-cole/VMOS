package org.vmos.admin;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * The conversation with the VMOS server, step by step:
 *   enroll   once, with the one-time code from the QR code: hands over this phone's public key. The private key never leaves the phone.
 *   session  every time: the server sends a number to sign, the phone signs it with its private key, and the server answers with the pass the web page needs.
 * Plain Java, so the desktop test can run the very same code against a real server.
 */
final class Client {
    /** The phone's key. sign returns the signature in base64 (DER, ECDSA with SHA-256) of the UTF-8 text. */
    interface Sig {
        String publicKey() throws Exception;

        /** Throws AuthNeeded when the key is locked behind the fingerprint (or screen lock) and the phone has not just been unlocked, KeyGone when the key was erased. */
        void ready() throws Exception;

        String sign(String message) throws Exception;

        /** True when the key can only be used right after the fingerprint or screen lock. */
        boolean locked();

        /** True when the key lives in the phone's secure chip. */
        boolean hardware();
    }

    /** The key is locked: the person has to confirm with their fingerprint or screen lock first. */
    static final class AuthNeeded extends Exception {
        AuthNeeded(String why) {
            super(why);
        }
    }

    /** The key was erased by Android (the screen lock was removed). This phone has to be paired again. */
    static final class KeyGone extends Exception {
        KeyGone(String why) {
            super(why);
        }
    }

    static final class Result {
        boolean ok;
        boolean reached;                                   // some server answered (even with a refusal)
        boolean needAuth;                                  // not sent: the key wants the fingerprint (or screen lock) first
        boolean keyGone;                                   // not sent: the key was erased
        String base = "";
        String error = "";
        JSONObject data = new JSONObject();
    }

    private final String pin;
    private final Sig sig;

    Client(String pin, Sig sig) {
        this.pin = pin;
        this.sig = sig;
    }

    /** Ask each address in turn. The first that answers decides: its answer, good or bad, is the result. */
    Result call(List<String> bases, String path, JSONObject body) {
        Result r = new Result();
        String last = "no address to try";
        for (String base : bases) {
            try {
                Http.Reply rep = Http.post(base, path, body, pin, 4000, 9000);
                r.reached = true;
                r.base = base;
                r.data = rep.json();
                r.ok = rep.code >= 200 && rep.code < 300;
                if (!r.ok) r.error = rep.error();
                Diag.log(path + " at " + base + " -> " + rep.code + (r.ok ? "" : " " + r.error));
                return r;
            } catch (IOException e) {
                last = String.valueOf(e.getMessage());
                Diag.log(path + " at " + base + " failed: " + last);
            }
        }
        r.error = "Could not reach Yado One (" + last + ")";
        return r;
    }

    /** Asks whether a newer copy of the app exists. Only a phone that has just signed in can ask (the pass is the cookie the sign-in returned). */
    Result updateInfo(String base, String pass, String app, int code) {
        Result r = new Result();
        try {
            JSONObject b = new JSONObject();
            b.put("app", app);
            b.put("code", code);
            Http.Reply rep = Http.post(base, "/app/api/update", b, pin, 4000, 12000, pass);
            r.reached = true;
            r.base = base;
            r.data = rep.json();
            r.ok = rep.code >= 200 && rep.code < 300;
            if (!r.ok) r.error = rep.error();
            Diag.log("update check at " + base + " -> " + rep.code + (r.ok ? "" : " " + r.error));
        } catch (Exception e) {
            r.error = "Could not ask about updates (" + e.getMessage() + ")";
            Diag.log(r.error);
        }
        return r;
    }

    /** Fetches the update file the server named, into dest, and returns its SHA-256 (hex). */
    String fetch(String base, String path, String pass, java.io.File dest, long max) throws IOException {
        return Http.download(base, path, pin, pass, dest, max, 5000, 30000);
    }

    private static JSONArray arr(List<String> xs) {
        JSONArray a = new JSONArray();
        for (String x : xs) a.put(x);
        return a;
    }

    Result enroll(List<String> bases, String invite, String install, String name, List<String> tailnet) {
        try {
            JSONObject b = new JSONObject();
            b.put("v", 1);
            b.put("invite", invite);
            b.put("install", install);
            b.put("pub", sig.publicKey());
            b.put("name", name);
            b.put("tailnet", arr(tailnet));
            b.put("auth", sig.locked());
            b.put("hw", sig.hardware());
            return call(bases, "/app/api/enroll", b);
        } catch (Exception e) {
            return failed("Could not prepare the pairing request: " + e.getMessage());
        }
    }

    Result session(List<String> bases, String device, List<String> tailnet) {
        try {
            sig.ready();                                    // before asking the server for anything: a locked key is found out here
            JSONObject c = new JSONObject();
            c.put("device", device);
            Result ch = call(bases, "/app/api/challenge", c);
            if (!ch.ok) return ch;
            String nonce = ch.data.optString("nonce", "");
            if (nonce.length() == 0) return failed("The server did not send a number to sign.");
            JSONObject b = new JSONObject();
            b.put("device", device);
            b.put("nonce", nonce);
            b.put("sig", sig.sign("vmos-app-session\n" + device + "\n" + nonce));
            b.put("tailnet", arr(tailnet));
            List<String> same = new ArrayList<String>();
            same.add(ch.base);                              // the number is only good at the server that sent it
            return call(same, "/app/api/session", b);
        } catch (AuthNeeded e) {
            Result r = failed("Confirm with your fingerprint or screen lock first.");
            r.needAuth = true;
            return r;
        } catch (KeyGone e) {
            Result r = failed("This phone's key was erased.");
            r.keyGone = true;
            return r;
        } catch (JSONException e) {
            return failed("Could not prepare the sign-in request: " + e.getMessage());
        } catch (Exception e) {
            return failed("Could not sign with this phone's key: " + e.getMessage());
        }
    }

    private static Result failed(String why) {
        Result r = new Result();
        r.error = why;
        return r;
    }
}
