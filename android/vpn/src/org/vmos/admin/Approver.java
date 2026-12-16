package org.vmos.admin;

import java.security.SecureRandom;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.vmos.wg.B64;

/**
 * What a request from VMOS means for this phone, and how to answer it. Plain Java (no Android classes), used by the listener service and the prompt screen, and run
 * against the real server by the desktop test.
 * A request says what it is for (unlock the vault, open the admin window, keep the console unlocked), a two-digit number that VMOS shows on its own screen, and two decoy numbers.
 * The person picks the number VMOS shows: a prompt that nobody asked for cannot be approved by reflex. Only a right pick, followed by the fingerprint, releases the secret.
 */
final class Approver {
    private Approver() {}

    static final String UNLOCK = "unlock", ADMIN = "admin", LOCK = "lock", DEV = "dev", UPDATE = "update";

    /** What this version of the app can answer, told to VMOS in the state call (VMOS asks an app only for what it has said it understands): "dev" is the Developers page, "upd" an "update is ready" notice. */
    static final String[] CAPS = {DEV, "upd"};

    static final class Ask {
        byte[] rid, re, raw;
        String purpose = "", code = "", ip = "", host = "";
        String[] choices = new String[0];
        int minutes, ttl = 120;
        int newCode;                                                    // an update notice: the version code of the app VMOS has ready
        String newName = "";

        /** The admin secret answers an admin, lock window or Developers page request; the volume secret answers an unlock. */
        boolean usesAdminSecret() {
            return !UNLOCK.equals(purpose);
        }

        String what() {
            if (UNLOCK.equals(purpose)) return "Unlock the vault";
            if (DEV.equals(purpose)) return "Open the Developers page";
            return (ADMIN.equals(purpose) ? "Open the admin window for " : "Keep the console unlocked for ") + length();
        }

        String length() {
            return minutes == 15 ? "15 minutes" : minutes == 30 ? "30 minutes" : minutes == 60 ? "1 hour" : minutes == 1440 ? "24 hours" : minutes + " minutes";
        }
    }

    private static String plainText(String s, int max) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length() && b.length() < max; i++) {
            char c = s.charAt(i);
            if (c >= 0x20 && c < 0x7f) b.append(c);
        }
        return b.toString();
    }

    private static boolean twoDigits(String s) {
        return s.length() == 2 && Character.isDigit(s.charAt(0)) && Character.isDigit(s.charAt(1)) && s.charAt(0) >= '0' && s.charAt(0) <= '9' && s.charAt(1) >= '0' && s.charAt(1) <= '9';
    }

    /** Opens the sealed request and checks that it says something this app understands. Anything else is refused: the app never shows a prompt it did not fully check. */
    static Ask parse(byte[] sealed, byte[] pp, byte[] PP, byte[] VP) throws Seal.SealException {
        Seal.Opened o = Seal.openRequest(sealed, pp, PP, VP);
        JSONObject j = o.plain;
        Ask a = new Ask();
        a.rid = o.rid;
        a.re = o.re;
        a.raw = sealed;
        a.purpose = j.optString("p", "");
        if (UPDATE.equals(a.purpose)) {                                 // not an approval: no number, no fingerprint, it only says that a newer app is ready. What the app does about it is its own business (it asks the server).
            a.newCode = j.optInt("v", 0);
            if (a.newCode <= 0) throw new Seal.SealException("an update notice without a version");
            a.newName = plainText(j.optString("name", ""), 20);
            a.ttl = Math.max(10, Math.min(300, j.optInt("ttl", 150)));
            return a;
        }
        if (!(UNLOCK.equals(a.purpose) || ADMIN.equals(a.purpose) || LOCK.equals(a.purpose) || DEV.equals(a.purpose))) throw new Seal.SealException("a request for something this app does not know");
        a.code = j.optString("code", "");
        if (!twoDigits(a.code)) throw new Seal.SealException("the request has no number to pick");
        JSONArray ch = j.optJSONArray("choices");
        if (ch == null || ch.length() != 3) throw new Seal.SealException("the request has no choices");
        a.choices = new String[3];
        boolean has = false;
        for (int i = 0; i < 3; i++) {
            a.choices[i] = ch.optString(i, "");
            if (!twoDigits(a.choices[i])) throw new Seal.SealException("a choice is not a number");
            for (int k = 0; k < i; k++) if (a.choices[k].equals(a.choices[i])) throw new Seal.SealException("two choices are the same");
            if (a.choices[i].equals(a.code)) has = true;
        }
        if (!has) throw new Seal.SealException("the number to pick is not among the choices");
        a.minutes = j.optInt("min", 0);
        if ((ADMIN.equals(a.purpose) || LOCK.equals(a.purpose)) && a.minutes != 15 && a.minutes != 30 && a.minutes != 60 && a.minutes != 1440) throw new Seal.SealException("an unusual length");
        a.ttl = Math.max(10, Math.min(300, j.optInt("ttl", 120)));
        a.ip = plainText(j.optString("ip", ""), 45);
        a.host = plainText(j.optString("host", ""), 40);
        return a;
    }

    /** The sealed answer to an update notice: heard it, and this is the version this app is. */
    static byte[] replyNotice(Ask a, byte[] pp, byte[] PP, byte[] VP, int installed, SecureRandom rnd) throws Seal.SealException {
        JSONObject j = new JSONObject();
        try {
            j.put("ok", true);
            j.put("ver", installed);
        } catch (JSONException e) {
            throw new Seal.SealException("could not write the answer");
        }
        return Seal.sealReply(a.rid, j.toString(), pp, PP, VP, a.re, rnd);
    }

    /** The sealed answer: approved with the secret, or not approved ("denied", "wrong"). */
    static byte[] reply(Ask a, byte[] pp, byte[] PP, byte[] VP, boolean ok, String why, byte[] secret, SecureRandom rnd) throws Seal.SealException {
        JSONObject j = new JSONObject();
        try {
            if (ok) {
                j.put("ok", true);
                j.put("s", B64.encode(secret));
            } else {
                j.put("ok", false);
                j.put("why", why);
            }
        } catch (JSONException e) {
            throw new Seal.SealException("could not write the answer");
        }
        return Seal.sealReply(a.rid, j.toString(), pp, PP, VP, a.re, rnd);
    }
}
