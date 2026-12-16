package org.vmos.admin;

import java.io.ByteArrayOutputStream;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.UnrecoverableKeyException;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import org.vmos.wg.B64;
import org.vmos.wg.Crypto;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.UserNotAuthenticatedException;

/**
 * Where the VPN's secrets live: the tunnel's private key (made on this phone, never sent anywhere) and the pre-shared key VMOS made for this phone.
 * Both are kept encrypted with an AES key inside the Android keystore, which cannot be read out of the phone, not even by this app. With the fingerprint lock on, that key is
 * also locked behind the phone's screen lock, the same as the key that signs the pairing: the tunnel cannot be started without confirming with fingerprint or PIN first.
 * Public values and settings are kept as they are.
 */
final class VpnStore {
    private static final String ALIAS = "vmos-vpn-wrap";
    private static final String P = "vmosvpn";

    /** Everything the tunnel needs to start. Holds the unwrapped secrets: kept only in memory, only while the tunnel runs. */
    static final class Config {
        byte[] priv, psk, vmosPub;
        String address, vmosAddress, hubHost;
        int hubPort, portalPort, keepalive;
        long lastTimestamp;

        void wipe() {
            if (priv != null) java.util.Arrays.fill(priv, (byte) 0);
            if (psk != null) java.util.Arrays.fill(psk, (byte) 0);
        }
    }

    private final SharedPreferences prefs;
    private final boolean requireAuth;

    VpnStore(Context c, boolean requireAuth) {
        this.prefs = c.getSharedPreferences(P, Context.MODE_PRIVATE);
        this.requireAuth = requireAuth;
    }

    boolean paired() {
        return prefs.contains("psk") && prefs.contains("vmos_pub") && prefs.contains("wgpriv");
    }

    private KeyStore open() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks;
    }

    private SecretKey key(boolean create) throws Exception {
        KeyStore ks = open();
        if (!ks.containsAlias(ALIAS)) {
            if (!create) throw new Client.KeyGone("the VPN's key is gone");
            KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256);
            if (requireAuth) b.setUserAuthenticationRequired(true).setUserAuthenticationValidityDurationSeconds(KeystoreSig.VALID_SECONDS);
            g.init(b.build());
            g.generateKey();
            Diag.log("made the key that protects the VPN keys" + (requireAuth ? " (locked behind the screen lock)" : ""));
        }
        try {
            return (SecretKey) ks.getKey(ALIAS, null);
        } catch (UnrecoverableKeyException e) {
            throw new Client.KeyGone("unrecoverable");
        }
    }

    private String seal(String label, byte[] plain) throws Exception {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key(true));
            c.updateAAD(label.getBytes("UTF-8"));
            byte[] ct = c.doFinal(plain);
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            o.write(c.getIV());
            o.write(ct);
            return B64.encode(o.toByteArray());
        } catch (UserNotAuthenticatedException e) {
            throw new Client.AuthNeeded("locked");
        } catch (KeyPermanentlyInvalidatedException e) {
            throw new Client.KeyGone("invalidated");
        }
    }

    private byte[] open(String label, String sealed) throws Exception {
        byte[] all = B64.decode(sealed);
        if (all == null || all.length < 12 + 16) throw new Client.KeyGone("the stored key is damaged");
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key(false), new GCMParameterSpec(128, all, 0, 12));
            c.updateAAD(label.getBytes("UTF-8"));
            return c.doFinal(all, 12, all.length - 12);
        } catch (UserNotAuthenticatedException e) {
            throw new Client.AuthNeeded("locked");
        } catch (KeyPermanentlyInvalidatedException e) {
            throw new Client.KeyGone("invalidated");
        } catch (javax.crypto.AEADBadTagException e) {
            throw new Client.KeyGone("the stored key does not verify");
        }
    }

    /**
     * The tunnel private key for pairing: the one made on an earlier try (so that a pairing that stopped half way is not stranded), or a new one, stored at once.
     * Needs the screen lock to have been confirmed a moment ago when the fingerprint lock is on.
     */
    byte[] privateKeyForPairing() throws Exception {
        String s = prefs.getString("wgpriv", "");
        if (s.length() > 0) return open("wgpriv", s);
        byte[] k = Crypto.newPrivateKey(new SecureRandom());
        prefs.edit().putString("wgpriv", seal("wgpriv", k)).apply();
        return k;
    }

    void savePairing(VpnPairing p) throws Exception {
        prefs.edit().putString("psk", seal("psk", p.psk)).putString("vmos_pub", B64.encode(p.vmosPub)).putString("address", p.address).putString("vmos_address", p.vmosAddress)
                .putInt("portal_port", p.portalPort).putString("hub_host", p.hubHost).putInt("hub_port", p.hubPort).putInt("keepalive", p.keepalive).apply();
    }

    void setHub(String host, int port) {
        prefs.edit().putString("hub_host", host).putInt("hub_port", port).apply();
    }

    /** The whole configuration, with the secrets unwrapped. @throws Client.AuthNeeded when the screen lock must be confirmed first, Client.KeyGone when Android erased the key */
    Config load() throws Exception {
        if (!paired()) throw new Client.KeyGone("not paired for the VPN");
        Config c = new Config();
        c.priv = open("wgpriv", prefs.getString("wgpriv", ""));
        c.psk = open("psk", prefs.getString("psk", ""));
        c.vmosPub = B64.decode(prefs.getString("vmos_pub", ""));
        c.address = prefs.getString("address", "");
        c.vmosAddress = prefs.getString("vmos_address", "");
        c.hubHost = prefs.getString("hub_host", "");
        c.hubPort = prefs.getInt("hub_port", 0);
        c.portalPort = prefs.getInt("portal_port", 8443);
        c.keepalive = prefs.getInt("keepalive", 25);
        c.lastTimestamp = prefs.getLong("ts", 0);
        if (c.vmosPub == null || c.vmosPub.length != 32 || c.priv.length != 32 || c.psk.length != 32) throw new Client.KeyGone("the stored settings are damaged");
        return c;
    }

    /** Where the relay is and the VMOS key its mailbox check is made from: {host, port, vmos public key in base64}. Nothing secret. Null before pairing. */
    String[] hubInfo() {
        String host = prefs.getString("hub_host", ""), pub = prefs.getString("vmos_pub", "");
        int port = prefs.getInt("hub_port", 0);
        if (host.length() == 0 || port <= 0 || pub.length() == 0) return null;
        return new String[] {host, String.valueOf(port), pub};
    }

    static byte[] vmosPubOf(Context c) {
        return B64.decode(c.getSharedPreferences(P, Context.MODE_PRIVATE).getString("vmos_pub", ""));
    }

    String portal() {
        return "https://" + prefs.getString("vmos_address", "") + ":" + prefs.getInt("portal_port", 8443);
    }

    void saveTimestamp(long ns) {
        prefs.edit().putLong("ts", ns).apply();
    }

    /** Throw everything away: a pairing that was forgotten. */
    void erase() {
        prefs.edit().clear().apply();
        try {
            KeyStore ks = open();
            if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS);
        } catch (Exception e) {
            Diag.log("could not erase the VPN's key: " + e.getMessage());
        }
        Diag.log("erased the VPN keys");
    }
}
