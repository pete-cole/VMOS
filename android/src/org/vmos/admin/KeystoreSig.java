package org.vmos.admin;

import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.UnrecoverableKeyException;
import java.security.spec.ECGenParameterSpec;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.UserNotAuthenticatedException;
import android.util.Base64;

/**
 * This phone's own key, made inside the Android keystore the first time it is needed. The private half cannot be read out, even by this app.
 * When the fingerprint lock is on, the key is also locked behind the phone's own lock screen: Android refuses to sign unless the person confirmed
 * with their fingerprint (or PIN, pattern or password) within the last minute. Even a flaw in this app cannot get around that, because the check is made by Android.
 */
final class KeystoreSig implements Client.Sig {
    private static final String ALIAS = "vmos-app-device-key";
    /** How long after a confirmation the key may be used. Long enough for a slow connection, short enough that a phone put down is locked again. */
    static final int VALID_SECONDS = 60;

    private final boolean requireAuth;

    KeystoreSig(boolean requireAuth) {
        this.requireAuth = requireAuth;
    }

    private KeyStore open() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks;
    }

    private KeyStore store() throws Exception {
        KeyStore ks = open();
        if (!ks.containsAlias(ALIAS)) {
            KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256);
            if (requireAuth) b.setUserAuthenticationRequired(true).setUserAuthenticationValidityDurationSeconds(VALID_SECONDS);
            g.initialize(b.build());
            g.generateKeyPair();
            Diag.log("made this phone's key" + (requireAuth ? " (locked behind the screen lock)" : ""));
        }
        return ks;
    }

    boolean exists() {
        try {
            return open().containsAlias(ALIAS);
        } catch (Exception e) {
            return false;
        }
    }

    /** Throw the key away (a pairing that was forgotten, or a key that no longer works). A new one is made the next time it is needed. */
    void erase() {
        try {
            KeyStore ks = open();
            if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS);
            Diag.log("erased this phone's key");
        } catch (Exception e) {
            Diag.log("could not erase the key: " + e.getMessage());
        }
    }

    /** Before pairing: a key made earlier without the lock is replaced, so the phone does not claim a lock it does not have. */
    void matchSetting() {
        try {
            if (exists() && locked() != requireAuth) erase();
        } catch (Exception e) {
            Diag.log("could not check the key: " + e.getMessage());
        }
    }

    private KeyInfo info() throws Exception {
        PrivateKey k = (PrivateKey) store().getKey(ALIAS, null);
        return KeyFactory.getInstance(k.getAlgorithm(), "AndroidKeyStore").getKeySpec(k, KeyInfo.class);
    }

    @Override
    public boolean locked() {
        try {
            return info().isUserAuthenticationRequired();
        } catch (Exception e) {
            Diag.log("could not read the key's settings: " + e.getMessage());
            return false;
        }
    }

    @Override
    public boolean hardware() {
        try {
            return info().isInsideSecureHardware();
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public String publicKey() throws Exception {
        return Base64.encodeToString(store().getCertificate(ALIAS).getPublicKey().getEncoded(), Base64.NO_WRAP);
    }

    private Signature start() throws Exception {
        PrivateKey k;
        try {
            KeyStore ks = open();                                // never make a new key here: a paired phone whose key vanished must be paired again, not given a different key
            k = ks.containsAlias(ALIAS) ? (PrivateKey) ks.getKey(ALIAS, null) : null;
        } catch (UnrecoverableKeyException e) {
            throw new Client.KeyGone("unrecoverable");
        }
        if (k == null) throw new Client.KeyGone("the key is gone");
        Signature s = Signature.getInstance("SHA256withECDSA");
        try {
            s.initSign(k);
        } catch (UserNotAuthenticatedException e) {
            throw new Client.AuthNeeded("locked");
        } catch (KeyPermanentlyInvalidatedException e) {
            throw new Client.KeyGone("invalidated");
        } catch (InvalidKeyException e) {
            Throwable c = e.getCause();                       // some Android versions wrap the reason
            if (c instanceof UserNotAuthenticatedException) throw new Client.AuthNeeded("locked");
            if (c instanceof KeyPermanentlyInvalidatedException) throw new Client.KeyGone("invalidated");
            throw e;
        }
        return s;
    }

    @Override
    public void ready() throws Exception {
        start();
    }

    @Override
    public String sign(String message) throws Exception {
        Signature s = start();
        s.update(message.getBytes("UTF-8"));
        return Base64.encodeToString(s.sign(), Base64.NO_WRAP);
    }
}
