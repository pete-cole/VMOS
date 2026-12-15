package org.vmos.admin;

import java.util.Locale;

import org.json.JSONObject;

/**
 * What the server says about a newer copy of the app, and when the app may ask. Plain Java, so the desktop test runs the very same code.
 * The rule the person asked for: the app asks the server once a day, the first time it connects. If there is an update it offers it; "Later" means ask again in 24 hours.
 */
final class UpdateInfo {
    static final long DAY = 24L * 3600 * 1000, RETRY = 3600L * 1000, MAX_BYTES = 24L << 20;

    final int code;
    final String name, notes, sha256, path;
    final long size;

    private UpdateInfo(int code, String name, String notes, String sha256, String path, long size) {
        this.code = code;
        this.name = name;
        this.notes = notes;
        this.sha256 = sha256;
        this.path = path;
        this.size = size;
    }

    /** True when the app may ask the server now. A "next" time far in the future (the phone's clock was set back) does not lock the check out. */
    static boolean due(long now, long next) {
        return next <= 0 || now >= next || next - now > DAY + 3600000L;
    }

    /** The offer, or null when there is nothing to install or the answer is not one the app will act on. The file is only ever asked for at the one path the server names for this version. */
    static UpdateInfo parse(JSONObject d, int installed) {
        if (d == null || !d.optBoolean("available", false)) return null;
        int code = d.optInt("code", 0);
        long size = d.optLong("size", 0);
        String sha = d.optString("sha256", "").toLowerCase(Locale.US);
        String path = d.optString("path", "");
        if (code <= installed || size <= 0 || size > MAX_BYTES) return null;
        if (!sha.matches("[0-9a-f]{64}")) return null;
        if (!path.equals("/app/api/update/apk/" + code)) return null;
        return new UpdateInfo(code, clean(d.optString("name", ""), 20), clean(d.optString("notes", ""), 300), sha, path, size);
    }

    /** Text from the server is shown as plain text: control characters are dropped and the length is limited. */
    static String clean(String s, int max) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length() && b.length() < max; i++) {
            char c = s.charAt(i);
            if (c >= 32 && c != 127) b.append(c);
        }
        return b.toString().trim();
    }
}
