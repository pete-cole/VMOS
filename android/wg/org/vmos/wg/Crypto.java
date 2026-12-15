package org.vmos.wg;

import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * The building blocks of WireGuard's handshake, taken from the platform wherever the platform has them:
 *   X25519 and ChaCha20-Poly1305   from Android's own provider (Android 13 and newer; the same names work on a desktop JDK 11 or newer)
 *   BLAKE2s, HMAC and the key derivation   from Blake2s.java
 *   HChaCha20 (for the cookie reply)   written here, 25 lines, checked against the published test vector and against the Go implementation
 * Nothing here is invented: the construction is the one in the WireGuard paper (section 5.4). There is no fallback X25519: if the phone cannot do it, it says so.
 */
public final class Crypto {
    private Crypto() {}

    static final byte[] CONSTRUCTION = ascii("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s");
    static final byte[] IDENTIFIER = ascii("WireGuard v1 zx2c4 Jason@zx2c4.com");
    static final byte[] LABEL_MAC1 = ascii("mac1----");
    static final byte[] LABEL_COOKIE = ascii("cookie--");
    static final byte[] ZERO32 = new byte[32];
    private static final byte[] SPKI_X25519 = hex("302a300506032b656e032100");
    private static final byte[] PKCS8_X25519 = hex("302e020100300506032b656e04220420");
    private static final byte[] BASEPOINT = new byte[32];

    static {
        BASEPOINT[0] = 9;
    }

    static byte[] ascii(String s) {
        byte[] b = new byte[s.length()];
        for (int i = 0; i < b.length; i++) b[i] = (byte) s.charAt(i);
        return b;
    }

    public static byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    public static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x & 0xff));
        return s.toString();
    }

    static byte[] cat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int o = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, o, p.length);
            o += p.length;
        }
        return out;
    }

    // ---- X25519 -----------------------------------------------------------------------------------------------------------

    /** A new private key: 32 random bytes, clamped the way `wg genkey` does it. */
    public static byte[] newPrivateKey(SecureRandom rnd) {
        byte[] k = new byte[32];
        rnd.nextBytes(k);
        k[0] &= (byte) 248;
        k[31] = (byte) ((k[31] & 127) | 64);
        return k;
    }

    /** The shared secret of a private key and a public key. Refuses the all-zero answer (a public key of low order), which is how a hostile key shows itself. */
    public static byte[] dh(byte[] priv, byte[] pub) {
        try {
            KeyFactory kf = KeyFactory.getInstance("X25519");
            PrivateKey sk = kf.generatePrivate(new PKCS8EncodedKeySpec(cat(PKCS8_X25519, priv)));
            PublicKey pk = kf.generatePublic(new X509EncodedKeySpec(cat(SPKI_X25519, pub)));
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(sk);
            ka.doPhase(pk, true);
            byte[] z = ka.generateSecret();
            if (MessageDigest.isEqual(z, ZERO32)) throw new SecurityException("the other side's key has a weak value");
            return z;
        } catch (InvalidKeyException e) {
            throw new SecurityException("the other side's key has a weak value");          // some providers refuse a low-order point outright, others return all zeros (caught above)
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("This Android version cannot do X25519 (" + e.getMessage() + "). The VMOS VPN app needs Android 13 or newer.", e);
        }
    }

    public static byte[] publicKey(byte[] priv) {
        return dh(priv, BASEPOINT);                                       // the public key is the private key applied to the base point
    }

    // ---- hashing and key derivation ---------------------------------------------------------------------------------------

    public static byte[] hash(byte[]... parts) {
        return Blake2s.hash(parts);
    }

    /** HKDF with HMAC-BLAKE2s as the WireGuard paper defines it: n outputs of 32 bytes. */
    static byte[][] kdf(byte[] key, byte[] input, int n) {
        byte[] t0 = Blake2s.hmac(key, input);
        byte[][] out = new byte[n][];
        byte[] prev = new byte[0];
        for (int i = 1; i <= n; i++) {
            out[i - 1] = Blake2s.hmac(t0, prev, new byte[] {(byte) i});
            prev = out[i - 1];
        }
        Arrays.fill(t0, (byte) 0);
        return out;
    }

    // ---- ChaCha20-Poly1305 ------------------------------------------------------------------------------------------------

    private static byte[] nonce12(long counter) {
        byte[] n = new byte[12];
        for (int i = 0; i < 8; i++) n[4 + i] = (byte) (counter >>> (8 * i));
        return n;
    }

    /** One direction of a session: a cipher object that is set up again for each packet (a new nonce each time). Not shared between threads. */
    static final class Aead {
        private final byte[] key;
        private final Cipher c;

        Aead(byte[] key) {
            this.key = key.clone();
            try {
                this.c = Cipher.getInstance("ChaCha20-Poly1305");
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("This Android version has no ChaCha20-Poly1305 (" + e.getMessage() + ").", e);
            }
        }

        byte[] seal(byte[] nonce12, byte[] aad, byte[] in, int off, int len) {
            try {
                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce12));
                if (aad != null && aad.length > 0) c.updateAAD(aad);
                return c.doFinal(in, off, len);
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("encryption failed: " + e.getMessage(), e);
            }
        }

        /** The plaintext, or null when the tag does not match. */
        byte[] open(byte[] nonce12, byte[] aad, byte[] in, int off, int len) {
            try {
                c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce12));
                if (aad != null && aad.length > 0) c.updateAAD(aad);
                return c.doFinal(in, off, len);
            } catch (AEADBadTagException e) {
                return null;
            } catch (GeneralSecurityException e) {
                return null;
            }
        }

        void wipe() {
            Arrays.fill(key, (byte) 0);
        }
    }

    static byte[] seal(byte[] key, long counter, byte[] aad, byte[] plain) {
        return new Aead(key).seal(nonce12(counter), aad, plain, 0, plain.length);
    }

    static byte[] open(byte[] key, long counter, byte[] aad, byte[] in, int off, int len) {
        return new Aead(key).open(nonce12(counter), aad, in, off, len);
    }

    static byte[] nonceFor(long counter) {
        return nonce12(counter);
    }

    // ---- XChaCha20-Poly1305, for the cookie reply -------------------------------------------------------------------------

    static int rotl(int v, int n) {
        return (v << n) | (v >>> (32 - n));
    }

    static void qr(int[] s, int a, int b, int c, int d) {
        s[a] += s[b];
        s[d] = rotl(s[d] ^ s[a], 16);
        s[c] += s[d];
        s[b] = rotl(s[b] ^ s[c], 12);
        s[a] += s[b];
        s[d] = rotl(s[d] ^ s[a], 8);
        s[c] += s[d];
        s[b] = rotl(s[b] ^ s[c], 7);
    }

    /** HChaCha20: a 32-byte key and the first 16 bytes of a 24-byte nonce make the subkey for the rest. */
    static byte[] hchacha20(byte[] key, byte[] nonce16) {
        int[] s = new int[16];
        s[0] = 0x61707865;
        s[1] = 0x3320646e;
        s[2] = 0x79622d32;
        s[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) s[4 + i] = le32(key, 4 * i);
        for (int i = 0; i < 4; i++) s[12 + i] = le32(nonce16, 4 * i);
        for (int i = 0; i < 10; i++) {
            qr(s, 0, 4, 8, 12);
            qr(s, 1, 5, 9, 13);
            qr(s, 2, 6, 10, 14);
            qr(s, 3, 7, 11, 15);
            qr(s, 0, 5, 10, 15);
            qr(s, 1, 6, 11, 12);
            qr(s, 2, 7, 8, 13);
            qr(s, 3, 4, 9, 14);
        }
        byte[] out = new byte[32];
        int[] w = {s[0], s[1], s[2], s[3], s[12], s[13], s[14], s[15]};
        for (int i = 0; i < 8; i++) put32(out, 4 * i, w[i]);
        return out;
    }

    static byte[] xopen(byte[] key, byte[] nonce24, byte[] aad, byte[] in, int off, int len) {
        byte[] sub = hchacha20(key, Arrays.copyOfRange(nonce24, 0, 16));
        byte[] n = new byte[12];
        System.arraycopy(nonce24, 16, n, 4, 8);
        Aead a = new Aead(sub);
        byte[] r = a.open(n, aad, in, off, len);
        a.wipe();
        return r;
    }

    static byte[] xseal(byte[] key, byte[] nonce24, byte[] aad, byte[] plain) {
        byte[] sub = hchacha20(key, Arrays.copyOfRange(nonce24, 0, 16));
        byte[] n = new byte[12];
        System.arraycopy(nonce24, 16, n, 4, 8);
        Aead a = new Aead(sub);
        byte[] r = a.seal(n, aad, plain, 0, plain.length);
        a.wipe();
        return r;
    }

    // ---- bytes ------------------------------------------------------------------------------------------------------------

    static int le32(byte[] b, int o) {
        return (b[o] & 0xff) | (b[o + 1] & 0xff) << 8 | (b[o + 2] & 0xff) << 16 | (b[o + 3] & 0xff) << 24;
    }

    static void put32(byte[] b, int o, int v) {
        b[o] = (byte) v;
        b[o + 1] = (byte) (v >>> 8);
        b[o + 2] = (byte) (v >>> 16);
        b[o + 3] = (byte) (v >>> 24);
    }

    static boolean same(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }
}
