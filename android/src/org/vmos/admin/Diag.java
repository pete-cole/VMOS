package org.vmos.admin;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** What the app has done, in plain words, newest last. Shown on the Diagnostics screen so a failed step can be named. Never holds a key, a token or a password. */
final class Diag {
    private static final StringBuilder SB = new StringBuilder();
    private static final SimpleDateFormat CLOCK = new SimpleDateFormat("HH:mm:ss", Locale.US);

    private Diag() {}

    static synchronized void log(String line) {
        SB.append(CLOCK.format(new Date())).append("  ").append(line).append('\n');
        if (SB.length() > 14000) SB.delete(0, SB.length() - 10000);
    }

    static synchronized String text() {
        return SB.length() == 0 ? "(nothing yet)" : SB.toString();
    }
}
