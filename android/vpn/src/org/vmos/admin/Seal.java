package org.vmos.admin;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.json.JSONException;
import org.json.JSONObject;
import org.vmos.wg.Crypto;

/**
 * The sealed messages VMOS and this phone send each other for fingerprint approval (the same format as vmos/sealed.py on the server, which has the long description).
 * The cloud relay carries them and can read none of them. Both ends hold a fixed X25519 key pair made for this one pairing and know the other's public key; every message
 * also uses a fresh key pair of the sender, so a message cannot be re-sent to another request. The keys come from X25519 and HKDF-SHA256, the message is ChaCha20-Poly1305.
 *
 *   request, VMOS to phone:  key = HKDF( X25519(re, PP) || X25519(vp, PP) ), the phone computes it as X25519(pp, RE) || X25519(pp, VP)
 *   reply,   phone to VMOS:  key = HKDF( X25519(pe, RE) || X25519(pp, RE) )
 *   salt = the public keys that took part;  header (the first 51 bytes) is the additional data.
 *
 * Layout:  "A1" | kind (1 request, 2 reply) | request id (16) | sender's one-time public key (32) | nonce (12) | ciphertext + tag (16)
 * Only this phone's half is here: it opens requests and seals replies. Plain Java (no Android classes), so the desktop test runs it against the server's own Python.
 */
final class Seal {
    private Seal() {}

    static final int REQUEST = 1, REPLY = 2;
    private static final int HEAD = 2 + 1 + 16 + 32 + 12;
    private static final byte[] INFO_REQUEST = ascii("vmos-approve-v1 request"), INFO_REPLY = ascii("vmos-approve-v1 reply");

    /** The message is not one of ours, not for this pairing, or was changed. */
    static final class SealException extends Exception {
        SealException(String why) {
            super(why);
        }
    }

    /** A request that opened: its id, the one-time key of VMOS that the reply goes back to, and what it says. */
    static final class Opened {
        final byte[] rid, re;
        final JSONObject plain;

        Opened(byte[] rid, byte[] re, JSONObject plain) {
            this.rid = rid;
            this.re = re;
            this.plain = plain;
        }
    }

    private static byte[] ascii(String s) {
        byte[] b = new byte[s.length()];
        for (int i = 0; i < b.length; i++) b[i] = (byte) s.charAt(i);
        return b;
    }

    private static byte[] cat(byte[]... parts) {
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

    /** HKDF with SHA-256, one block of output (32 bytes): extract with the salt, expand with the info. */
    static byte[] hkdf(byte[] salt, byte[] info, byte[] ikm) throws GeneralSecurityException {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] prk = m.doFinal(ikm);
        m.init(new SecretKeySpec(prk, "HmacSHA256"));
        m.update(info);
        m.update((byte) 1);
        byte[] out = m.doFinal();
        Arrays.fill(prk, (byte) 0);
        return out;
    }

    private static byte[] dh(byte[] priv, byte[] pub) throws SealException {
        try {
            return Crypto.dh(priv, pub);
        } catch (SecurityException e) {
            throw new SealException("not a usable key");
        }
    }

    /** The request in `msg`, if it was made by the paired VMOS (VP) for this phone's pairing key (pp, PP). */
    static Opened openRequest(byte[] msg, byte[] pp, byte[] PP, byte[] VP) throws SealException {
        if (msg == null || msg.length < HEAD + 16 || msg[0] != 'A' || msg[1] != '1' || msg[2] != REQUEST) throw new SealException("not one of our messages");
        byte[] rid = Arrays.copyOfRange(msg, 3, 19), RE = Arrays.copyOfRange(msg, 19, 51), nonce = Arrays.copyOfRange(msg, 51, 63);
        byte[] one = dh(pp, RE), two = dh(pp, VP), ikm = cat(one, two), key = null;
        try {
            key = hkdf(cat(RE, PP, VP), INFO_REQUEST, ikm);
            Cipher c = Cipher.getInstance("ChaCha20-Poly1305");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
            c.updateAAD(msg, 0, HEAD - 12);
            byte[] plain = c.doFinal(msg, HEAD, msg.length - HEAD);
            return new Opened(rid, RE, new JSONObject(new String(plain, "UTF-8")));
        } catch (AEADBadTagException e) {
            throw new SealException("the message does not belong to this pairing, or was changed");
        } catch (JSONException e) {
            throw new SealException("the message is not what was expected");
        } catch (GeneralSecurityException e) {
            throw new SealException("the message could not be opened (" + e.getMessage() + ")");
        } catch (java.io.UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        } finally {
            Arrays.fill(one, (byte) 0);
            Arrays.fill(two, (byte) 0);
            Arrays.fill(ikm, (byte) 0);
            if (key != null) Arrays.fill(key, (byte) 0);
        }
    }

    /** The reply to the request whose id is `rid` and whose one-time public key was `RE`. Needs a fresh key pair every time (made here). */
    static byte[] sealReply(byte[] rid, String json, byte[] pp, byte[] PP, byte[] VP, byte[] RE, SecureRandom rnd) throws SealException {
        if (rid == null || rid.length != 16) throw new SealException("the request id must be 16 bytes");
        byte[] pe = Crypto.newPrivateKey(rnd), PE = Crypto.publicKey(pe);
        byte[] one = dh(pe, RE), two = dh(pp, RE), ikm = cat(one, two), key = null;
        try {
            key = hkdf(cat(PE, RE, PP, VP), INFO_REPLY, ikm);
            byte[] nonce = new byte[12];
            rnd.nextBytes(nonce);
            byte[] head = cat(new byte[] {'A', '1', (byte) REPLY}, rid, PE);
            Cipher c = Cipher.getInstance("ChaCha20-Poly1305");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
            c.updateAAD(head);
            return cat(head, nonce, c.doFinal(json.getBytes("UTF-8")));
        } catch (GeneralSecurityException e) {
            throw new SealException("the reply could not be sealed (" + e.getMessage() + ")");
        } catch (java.io.UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        } finally {
            Arrays.fill(pe, (byte) 0);
            Arrays.fill(one, (byte) 0);
            Arrays.fill(two, (byte) 0);
            Arrays.fill(ikm, (byte) 0);
            if (key != null) Arrays.fill(key, (byte) 0);
        }
    }
}
