package org.vmos.admin;

import java.io.ByteArrayOutputStream;
import java.security.KeyStore;
import java.security.UnrecoverableKeyException;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import org.vmos.wg.B64;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.UserNotAuthenticatedException;

/**
 * One AES key inside the Android keystore (it cannot be read out of the phone, not even by this app) and the two things it is for: sealing a small secret into text that can be kept in
 * the app's settings, and opening it again. With `auth` the key is also locked behind the phone's screen lock: Android refuses to use it unless the person confirmed with their
 * fingerprint (or PIN, pattern or password) within the last `validSeconds`. Same method as VpnStore, for the keys of fingerprint approval.
 */
final class KeyBox {
    private final String alias;
    private final boolean auth;
    private final int validSeconds;

    KeyBox(String alias, boolean auth, int validSeconds) {
        this.alias = alias;
        this.auth = auth;
        this.validSeconds = validSeconds;
    }

    private KeyStore store() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks;
    }

    private SecretKey key(boolean create) throws Exception {
        KeyStore ks = store();
        if (!ks.containsAlias(alias)) {
            if (!create) throw new Client.KeyGone("the key " + alias + " is gone");
            KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256);
            if (auth) b.setUserAuthenticationRequired(true).setUserAuthenticationValidityDurationSeconds(validSeconds);
            g.init(b.build());
            g.generateKey();
            Diag.log("made the key " + alias + (auth ? " (locked behind the screen lock)" : ""));
        }
        try {
            return (SecretKey) ks.getKey(alias, null);
        } catch (UnrecoverableKeyException e) {
            throw new Client.KeyGone("unrecoverable");
        }
    }

    boolean exists() {
        try {
            return store().containsAlias(alias);
        } catch (Exception e) {
            return false;
        }
    }

    void delete() {
        try {
            KeyStore ks = store();
            if (ks.containsAlias(alias)) ks.deleteEntry(alias);
        } catch (Exception e) {
            Diag.log("could not erase the key " + alias + ": " + e.getMessage());
        }
    }

    /** @throws Client.AuthNeeded when the screen lock must be confirmed first */
    String seal(String label, byte[] plain) throws Exception {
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

    /** @throws Client.AuthNeeded when the screen lock must be confirmed first, Client.KeyGone when Android erased the key */
    byte[] open(String label, String sealed) throws Exception {
        byte[] all = B64.decode(sealed);
        if (all == null || all.length < 12 + 16) throw new Client.KeyGone("the stored value is damaged");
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
            throw new Client.KeyGone("the stored value does not verify");
        }
    }
}
