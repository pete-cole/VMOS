package org.vmos.wg;

/** Standard base64 (with padding), the form `wg` prints keys in. Plain Java: java.util.Base64 needs a newer Android than the one this is compiled against. Strict: anything else is refused. */
public final class B64 {
    private B64() {}

    private static final String A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    public static String encode(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (int i = 0; i < b.length; i += 3) {
            int n = (b[i] & 0xff) << 16 | (i + 1 < b.length ? (b[i + 1] & 0xff) << 8 : 0) | (i + 2 < b.length ? b[i + 2] & 0xff : 0);
            s.append(A.charAt(n >> 18 & 63)).append(A.charAt(n >> 12 & 63));
            s.append(i + 1 < b.length ? A.charAt(n >> 6 & 63) : '=').append(i + 2 < b.length ? A.charAt(n & 63) : '=');
        }
        return s.toString();
    }

    /** The bytes, or null when the text is not exactly valid padded base64. */
    public static byte[] decode(String s) {
        if (s == null || s.length() % 4 != 0) return null;
        int pad = s.endsWith("==") ? 2 : s.endsWith("=") ? 1 : 0;
        byte[] out = new byte[s.length() / 4 * 3 - pad];
        int o = 0;
        for (int i = 0; i < s.length(); i += 4) {
            int n = 0;
            for (int j = 0; j < 4; j++) {
                char c = s.charAt(i + j);
                int v;
                if (c == '=') {
                    if (i + 4 != s.length() || j < 4 - pad) return null;
                    v = 0;
                } else {
                    v = A.indexOf(c);
                    if (v < 0) return null;
                }
                n = n << 6 | v;
            }
            if (o < out.length) out[o++] = (byte) (n >> 16);
            if (o < out.length) out[o++] = (byte) (n >> 8);
            if (o < out.length) out[o++] = (byte) n;
        }
        return out;
    }
}
