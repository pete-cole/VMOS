package org.vmos.admin;

import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

/** This phone's own key, made inside the Android keystore the first time it is needed. The private half cannot be read out, even by this app. */
final class KeystoreSig implements Client.Sig {
    private static final String ALIAS = "vmos-app-device-key";

    private KeyStore store() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (!ks.containsAlias(ALIAS)) {
            KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            g.initialize(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .build());
            g.generateKeyPair();
            Diag.log("made this phone's key");
        }
        return ks;
    }

    boolean exists() {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            return ks.containsAlias(ALIAS);
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public String publicKey() throws Exception {
        return Base64.encodeToString(store().getCertificate(ALIAS).getPublicKey().getEncoded(), Base64.NO_WRAP);
    }

    @Override
    public String sign(String message) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign((PrivateKey) store().getKey(ALIAS, null));
        s.update(message.getBytes("UTF-8"));
        return Base64.encodeToString(s.sign(), Base64.NO_WRAP);
    }
}
