package org.vmos.admin;

import java.security.SecureRandom;
import java.util.Arrays;

import org.vmos.wg.B64;
import org.vmos.wg.Crypto;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * What this phone keeps for fingerprint approval.
 *   the pairing key pair (pp, PP)   made here for this one pairing with VMOS; the private half is sealed with a keystore key that needs no fingerprint, because the listener has to be
 *                                   able to read a request in the background to show the prompt
 *   two secrets (s_vol, s_adm)      32 random bytes each, made here, given to VMOS once so that it can wrap the vault's keys with them (VMOS forgets them again), and kept here
 *                                   sealed with a keystore key that is locked behind the screen lock: they cannot be read without the fingerprint (or PIN) just given
 *   VMOS's public key (VP)          from VMOS, when approvals were switched on
 * Nothing here is sent anywhere except the two public values and, once, the two secrets, over the app's signed-in, pinned-certificate connection.
 */
final class ApprovalStore {
    /** How long after a confirmation the two secrets can be read. The prompt screen asks for the confirmation each time, right before. */
    static final int SECRET_SECONDS = 30;
    private static final int KEEP = 40;

    private final SharedPreferences prefs;
    private final KeyBox chan = new KeyBox("vmos-appr-chan", false, 0);
    private final KeyBox secrets = new KeyBox("vmos-appr-secrets", true, SECRET_SECONDS);

    /** The new values, in the clear, only for as long as it takes to send them to VMOS. */
    static final class Fresh {
        byte[] PP, sVol, sAdm;

        void wipe() {
            if (sVol != null) Arrays.fill(sVol, (byte) 0);
            if (sAdm != null) Arrays.fill(sAdm, (byte) 0);
        }
    }

    ApprovalStore(Context c) {
        this.prefs = c.getSharedPreferences("vmosappr", Context.MODE_PRIVATE);
    }

    boolean on() {
        return prefs.getBoolean("on", false) && prefs.contains("pp") && prefs.contains("s_vol") && prefs.contains("s_adm") && prefs.contains("VP");
    }

    String vmosName() {
        return prefs.getString("name", "Yado One");
    }

    byte[] chanPublic() {
        return B64.decode(prefs.getString("PP", ""));
    }

    byte[] vmosPublic() {
        return B64.decode(prefs.getString("VP", ""));
    }

    /** The private half of the pairing key. Needs no fingerprint. @throws Client.KeyGone when Android erased the keystore key */
    byte[] chanPrivate() throws Exception {
        return chan.open("pp", prefs.getString("pp", ""));
    }

    /**
     * Makes the pairing key pair and the two secrets and keeps them (not yet switched on). The secrets are sealed with the screen-lock key, so the screen lock must have been
     * confirmed a moment ago. @throws Client.AuthNeeded when it was not
     */
    Fresh prepare() throws Exception {
        SecureRandom rnd = new SecureRandom();
        byte[] pp = Crypto.newPrivateKey(rnd);
        Fresh f = new Fresh();
        f.PP = Crypto.publicKey(pp);
        f.sVol = new byte[32];
        f.sAdm = new byte[32];
        rnd.nextBytes(f.sVol);
        rnd.nextBytes(f.sAdm);
        try {
            String sv = secrets.seal("s_vol", f.sVol), sa = secrets.seal("s_adm", f.sAdm), sp = chan.seal("pp", pp);
            prefs.edit().clear().putString("pp", sp).putString("PP", B64.encode(f.PP)).putString("s_vol", sv).putString("s_adm", sa).putBoolean("on", false).apply();
        } catch (Exception e) {
            f.wipe();
            throw e;
        } finally {
            Arrays.fill(pp, (byte) 0);
        }
        return f;
    }

    /** VMOS accepted the new values: switch on. */
    void commit(byte[] VP, String name) {
        prefs.edit().putString("VP", B64.encode(VP)).putString("name", name == null || name.length() == 0 ? "Yado One" : name).putBoolean("on", true).apply();
        Diag.log("fingerprint approval is on");
    }

    /** One of the two secrets. @throws Client.AuthNeeded when the screen lock was not confirmed in the last 30 seconds, Client.KeyGone when Android erased the key */
    byte[] secret(boolean admin) throws Exception {
        return secrets.open(admin ? "s_adm" : "s_vol", prefs.getString(admin ? "s_adm" : "s_vol", ""));
    }

    /** Throws away everything and both keystore keys. */
    void erase() {
        prefs.edit().clear().apply();
        chan.delete();
        secrets.delete();
        Diag.log("fingerprint approval was erased from this phone");
    }

    // ------------------------------------------------------------------------------------------------------------------------ which requests were seen and answered
    private synchronized boolean listHas(String name, String id) {
        return ("," + prefs.getString(name, "") + ",").contains("," + id + ",");
    }

    private synchronized void listAdd(String name, String id) {
        String[] have = prefs.getString(name, "").split(",");
        StringBuilder b = new StringBuilder();
        int from = Math.max(0, have.length - (KEEP - 1));
        for (int i = from; i < have.length; i++) if (have[i].length() > 0) b.append(have[i]).append(',');
        prefs.edit().putString(name, b.append(id).toString()).apply();
    }

    /** True the first time a request is seen: the hub hands a message over again at every hello until it is told it is done, and the prompt must come once. */
    synchronized boolean firstSight(byte[] rid) {
        String id = Crypto.hex(rid);
        if (listHas("seen", id)) return false;
        listAdd("seen", id);
        return true;
    }

    synchronized boolean answered(byte[] rid) {
        return listHas("answered", Crypto.hex(rid));
    }

    /** True the first time a request is answered: one request gets one answer. */
    synchronized boolean firstAnswer(byte[] rid) {
        String id = Crypto.hex(rid);
        if (listHas("answered", id)) return false;
        listAdd("answered", id);
        return true;
    }
}
