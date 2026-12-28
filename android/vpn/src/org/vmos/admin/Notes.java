package org.vmos.admin;

import android.app.Notification;
import android.app.NotificationManager;
import android.content.Context;
import android.os.Build;

/**
 * Notifications for fingerprint approval. The app is built against Android 6's class library (the only one the build tools here have), so what came later (notification channels,
 * which Android 8 and newer require) is reached by name at run time. Nothing here is secret: what is shown is "Yado One asks to unlock the vault".
 */
final class Notes {
    private Notes() {}

    static final String ASK = "vmos-appr-ask", LISTEN = "vmos-appr-listen", UPDATES = "vmos-app-updates2";   // new id: a channel's importance is fixed once created, so raising it needs a fresh channel

    static void channels(Context c) {
        if (Build.VERSION.SDK_INT < 26) return;
        try {
            NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
            Class<?> cc = Class.forName("android.app.NotificationChannel");
            Object ask = cc.getConstructor(String.class, CharSequence.class, int.class).newInstance(ASK, "Approval requests", 4);          // IMPORTANCE_HIGH: a banner with a sound
            cc.getMethod("setDescription", String.class).invoke(ask, "Yado One asks you to approve unlocking the vault or opening an admin window");
            cc.getMethod("enableVibration", boolean.class).invoke(ask, true);
            Object listen = cc.getConstructor(String.class, CharSequence.class, int.class).newInstance(LISTEN, "Waiting for requests", 2);   // IMPORTANCE_LOW: quiet
            cc.getMethod("setDescription", String.class).invoke(listen, "Shown while this phone waits for Yado One to ask for approval");
            Object upd = cc.getConstructor(String.class, CharSequence.class, int.class).newInstance(UPDATES, "App updates", 4);                // IMPORTANCE_HIGH: a heads-up banner with a sound, so a pushed update is actually seen
            cc.getMethod("setDescription", String.class).invoke(upd, "Yado One tells you when a newer version of this app is ready");
            cc.getMethod("enableVibration", boolean.class).invoke(upd, true);
            NotificationManager.class.getMethod("createNotificationChannel", cc).invoke(nm, upd);
            NotificationManager.class.getMethod("createNotificationChannel", cc).invoke(nm, ask);
            NotificationManager.class.getMethod("createNotificationChannel", cc).invoke(nm, listen);
        } catch (Exception e) {
            Diag.log("could not make the notification channels: " + e);
        }
    }

    static Notification.Builder builder(Context c, String channel) {
        Notification.Builder b = null;
        if (Build.VERSION.SDK_INT >= 26) {
            try {
                b = Notification.Builder.class.getConstructor(Context.class, String.class).newInstance(c, channel);
            } catch (Exception e) {
                Diag.log("no channel-aware notification builder: " + e);
            }
        }
        if (b == null) b = new Notification.Builder(c);
        b.setSmallIcon(icon(c));
        return b;
    }

    /** The notification number of a request: the same in the service that shows it and the screen that answers it. */
    static int idFor(byte[] rid) {
        return 8000 + (java.util.Arrays.hashCode(rid) & 0xfffff);
    }

    static int icon(Context c) {
        int id = c.getResources().getIdentifier("ic_stat", "drawable", c.getPackageName());
        if (id == 0) id = c.getResources().getIdentifier("ic_launcher", "drawable", c.getPackageName());
        return id != 0 ? id : android.R.drawable.ic_dialog_info;
    }
}
