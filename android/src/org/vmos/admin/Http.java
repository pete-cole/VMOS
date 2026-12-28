package org.vmos.admin;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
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

    /**
     * The one public name this server can also be reached by (a Cloudflare tunnel, for example yado.one), or "". For that exact name and no other address, the phone accepts the normal public
     * certificate and checks the name the usual way, because Cloudflare, not this server, answers on it. Every other address keeps the old rule: only the server's own certificate, by fingerprint.
     */
    private static volatile String publicHost = "";

    /** A name that can be a public address: lower-case letters, digits, hyphens and dots, with at least one dot, and not an IP address. Returns it, or "" when it cannot be one. */
    static String publicName(String host) {
        if (host == null) return "";
        String h = host.trim().toLowerCase();
        if (h.length() < 4 || h.length() > 253 || !h.matches("[a-z0-9]([a-z0-9.-]*[a-z0-9])?") || h.indexOf('.') < 0 || h.contains("..")) return "";
        if (h.matches("[0-9]+(\\.[0-9]+)*")) return "";                       // an address made of numbers is never a public name
        return h;
    }

    /** Called once at start with the name the server wrote into the app. */
    static void trustPublic(String host) {
        publicHost = publicName(host);
    }

    /** True only for exactly https://<the public name>: no port, no path, no user name, nothing after it. */
    static boolean isPublic(String base) {
        String p = publicHost;
        return p.length() > 0 && base != null && base.equals("https://" + p);
    }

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
                if (pin == null || pin.length() != 64 || !got.equalsIgnoreCase(pin)) throw new CertificateException("this is not your Yado One server (its certificate is different)");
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
        return post(base, path, body, pin, connectMs, readMs, null);
    }

    /** The pass the server gave at sign-in, as the cookie it expects. Only the characters the server uses are allowed, so nothing can be smuggled into a header. */
    private static void pass(HttpsURLConnection c, String pass) throws IOException {
        if (pass == null) return;
        if (!pass.matches("[A-Za-z0-9_-]{16,100}")) throw new IOException("the pass is not valid");
        c.setRequestProperty("Cookie", "vmos_dev=" + pass);
    }

    private static HttpsURLConnection open(String base, String path, String pin, int connectMs, int readMs) throws IOException, GeneralSecurityException {
        if (!base.startsWith("https://")) throw new IOException("only https addresses are used");
        HttpsURLConnection c = (HttpsURLConnection) new URL(base + path).openConnection();
        if (!isPublic(base)) {                                  // the public name keeps Java's normal checks: a public certificate for that name
            c.setSSLSocketFactory(pinned(pin));
            c.setHostnameVerifier(new HostnameVerifier() {      // the fingerprint is the identity; the server is reached by address
                @Override
                public boolean verify(String host, SSLSession session) {
                    return true;
                }
            });
        }
        c.setConnectTimeout(connectMs);
        c.setReadTimeout(readMs);
        c.setInstanceFollowRedirects(false);
        return c;
    }

    /**
     * Fetches one file into dest and returns its SHA-256 (hex). At most max bytes are accepted; anything else is thrown away. The pass is sent, so only a phone that has
     * signed in can ask.
     */
    static String download(String base, String path, String pin, String pass, File dest, long max, int connectMs, int readMs) throws IOException {
        HttpsURLConnection c = null;
        try {
            c = open(base, path, pin, connectMs, readMs);
            c.setRequestMethod("GET");
            c.setRequestProperty("X-VMOS", "1");
            pass(c, pass);
            int code = c.getResponseCode();
            if (code != 200) {
                InputStream err = c.getErrorStream();
                throw new IOException(new Reply(code, err == null ? "" : slurp(err)).error());
            }
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            InputStream in = c.getInputStream();
            FileOutputStream out = new FileOutputStream(dest);
            long total = 0;
            try {
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) > 0) {
                    total += n;
                    if (total > max) throw new IOException("the file is larger than the server said");
                    md.update(buf, 0, n);
                    out.write(buf, 0, n);
                }
                out.getFD().sync();
            } finally {
                out.close();
                in.close();
            }
            return hex(md.digest());
        } catch (IOException e) {
            dest.delete();
            throw e;
        } catch (GeneralSecurityException e) {
            dest.delete();
            throw new IOException(e.getMessage() == null ? "TLS problem" : e.getMessage());
        } finally {
            if (c != null) c.disconnect();
        }
    }

    static Reply post(String base, String path, JSONObject body, String pin, int connectMs, int readMs, String pass) throws IOException {
        HttpsURLConnection c = null;
        try {
            c = open(base, path, pin, connectMs, readMs);
            pass(c, pass);
            c.setRequestProperty("X-VMOS", "1");
            c.setRequestProperty("Accept", "application/json");
            if (body != null) {
                c.setRequestMethod("POST");
                c.setDoOutput(true);
                c.setRequestProperty("Content-Type", "application/json");
                byte[] out = body.toString().getBytes("UTF-8");
                OutputStream os = c.getOutputStream();
                os.write(out);
                os.close();
            } else {
                c.setRequestMethod("GET");                      // a null body means a GET (e.g. polling the unlock request); never call body.toString() on it
            }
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
