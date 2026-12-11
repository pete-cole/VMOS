package org.vmos.admin;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import org.json.JSONException;
import org.json.JSONObject;

/**
 * The only place the app talks to the VMOS server. HTTPS only, and the server is recognised by its certificate's fingerprint (written into the app when the
 * QR code was made), not by a name: VMOS uses its own certificate and is reached by an address. A server whose certificate has any other fingerprint is refused.
 * Plain Java (and org.json), so the same code runs in the desktop test.
 */
final class Http {
    private Http() {}

    static final class Reply {
        final int code;
        final String body;

        Reply(int code, String body) {
            this.code = code;
            this.body = body;
        }

        JSONObject json() {
            try {
                return new JSONObject(body);
            } catch (JSONException e) {
                return new JSONObject();
            }
        }

        /** The sentence the server gave, or a plain one made from the status. */
        String error() {
            String e = json().optString("error", "");
            return e.length() > 0 ? e : "The server answered " + code + ".";
        }
    }

    static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x & 0xff));
        return s.toString();
    }

    static String fingerprint(X509Certificate c) throws GeneralSecurityException {
        return hex(MessageDigest.getInstance("SHA-256").digest(c.getEncoded()));
    }

    /** Accepts exactly one certificate: the one whose SHA-256 fingerprint is pin. */
    static SSLSocketFactory pinned(final String pin) throws GeneralSecurityException {
        TrustManager tm = new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                throw new CertificateException("no client certificates");
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                if (chain == null || chain.length == 0) throw new CertificateException("the server sent no certificate");
                String got;
                try {
                    got = fingerprint(chain[0]);
                } catch (GeneralSecurityException e) {
                    throw new CertificateException(e);
                }
                if (pin == null || pin.length() != 64 || !got.equalsIgnoreCase(pin)) throw new CertificateException("this is not your VMOS server (its certificate is different)");
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[] {tm}, null);
        return ctx.getSocketFactory();
    }

    static Reply post(String base, String path, JSONObject body, String pin, int connectMs, int readMs) throws IOException {
        if (!base.startsWith("https://")) throw new IOException("only https addresses are used");
        HttpsURLConnection c = null;
        try {
            c = (HttpsURLConnection) new URL(base + path).openConnection();
            c.setSSLSocketFactory(pinned(pin));
            c.setHostnameVerifier(new HostnameVerifier() {          // the fingerprint is the identity; the server is reached by address
                @Override
                public boolean verify(String host, SSLSession session) {
                    return true;
                }
            });
            c.setConnectTimeout(connectMs);
            c.setReadTimeout(readMs);
            c.setInstanceFollowRedirects(false);
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "application/json");
            c.setRequestProperty("X-VMOS", "1");
            c.setRequestProperty("Accept", "application/json");
            byte[] out = body.toString().getBytes("UTF-8");
            OutputStream os = c.getOutputStream();
            os.write(out);
            os.close();
            int code = c.getResponseCode();
            InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
            return new Reply(code, in == null ? "" : slurp(in));
        } catch (GeneralSecurityException e) {
            throw new IOException(e.getMessage() == null ? "TLS problem" : e.getMessage());
        } finally {
            if (c != null) c.disconnect();
        }
    }

    private static String slurp(InputStream in) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n, total = 0;
        while ((n = in.read(buf)) > 0) {
            total += n;
            if (total > (1 << 20)) throw new IOException("the answer is too large");
            o.write(buf, 0, n);
        }
        in.close();
        return o.toString("UTF-8");
    }
}
