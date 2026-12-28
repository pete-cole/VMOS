package org.vmos.admin;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;

import org.vmos.wg.B64;

/**
 * Listens for VMOS while fingerprint approval is on: it keeps one small connection to this phone's mailbox on the cloud hub (Mailbox), opens each request that arrives (Approver),
 * and shows a notification that opens the prompt (ApprovalActivity). It is a foreground service, which Android shows as a quiet standing notification; without it Android would stop the
 * listener soon after the app left the screen. The hub and the network can only carry sealed messages: nothing here is readable on the way.
 * Honest limit: a phone that has been asleep a long time may hear the request late. VMOS says so on its own screen and the password still works.
 */
public class ApprovalService extends Service implements Mailbox.Listener {
    static final String ACTION_STOP = "org.vmos.vpn.APPROVAL_STOP";
    private static final int ONGOING = 7001;
    private static final long RECHECK_MS = 60000;

    private ApprovalStore store;
    private Mailbox mb;
    private String mbWhere = "";
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Runnable recheck = new Runnable() {
        public void run() {
            watch();
            ui.postDelayed(this, RECHECK_MS);
        }
    };

    /** Starts it from anywhere (the screen, the boot receiver). Never throws: Android may refuse to start a service from the background, and then the next time the app opens it starts. */
    static void start(Context c) {
        Intent i = new Intent(c, ApprovalService.class);
        try {
            if (Build.VERSION.SDK_INT >= 26) Context.class.getMethod("startForegroundService", Intent.class).invoke(c, i);
            else c.startService(i);
        } catch (Exception e) {
            Diag.log("could not start the approval listener: " + e);
        }
    }

    /** Stops it from anywhere. (stopService, not a start with a "stop" action: Android refuses to start a service from the background, and stopping one is always allowed.) */
    static void stop(Context c) {
        try {
            c.stopService(new Intent(c, ApprovalService.class));
        } catch (Exception e) {
            Diag.log("could not stop the approval listener: " + e);
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        store = new ApprovalStore(this);
        Notes.channels(this);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            shutDown();
            return START_NOT_STICKY;
        }
        startForeground(ONGOING, ongoing());                              // within five seconds of being started, or Android stops the app
        if (!store.on()) {
            shutDown();
            return START_NOT_STICKY;
        }
        watch();
        ui.removeCallbacks(recheck);
        ui.postDelayed(recheck, RECHECK_MS);
        return START_STICKY;
    }

    private Notification ongoing() {
        Intent open = new Intent(this, VpnActivity.class);
        PendingIntent pi = PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b = Notes.builder(this, Notes.LISTEN).setContentTitle("Yado One fingerprint approval is on")
                .setContentText("Waiting for Yado One to ask. Tap to open the app.").setOngoing(true).setContentIntent(pi);
        return b.build();
    }

    private void shutDown() {
        if (mb != null) mb.stop();
        mb = null;
        ui.removeCallbacks(recheck);
        stopForeground(true);
        stopSelf();
    }

    /** Keeps the mailbox pointed at the hub address the VPN settings name now (VMOS can tell the app the relay moved). */
    private void watch() {
        if (!store.on()) {
            shutDown();
            return;
        }
        String[] hub = new VpnStore(this, false).hubInfo();
        if (hub == null) return;
        String where = hub[0] + ":" + hub[1] + ":" + hub[2];
        if (mb != null && where.equals(mbWhere)) return;
        if (mb != null) mb.stop();
        byte[] vmosPub = B64.decode(hub[2]);
        if (vmosPub == null || vmosPub.length != 32) return;
        mb = new Mailbox(hub[0], Integer.parseInt(hub[1]), vmosPub, this);
        mbWhere = where;
        mb.start();
    }

    @Override
    public void onMessage(byte[] sealed) {
        try {
            byte[] pp = store.chanPrivate(), PP = store.chanPublic(), VP = store.vmosPublic();
            Approver.Ask a;
            try {
                a = Approver.parse(sealed, pp, PP, VP);
            } catch (Seal.SealException e) {
                Diag.log("a message that is not for this phone: " + e.getMessage());
                if (mb != null) mb.drop(sealed);                          // so the hub stops handing it over
                return;
            } finally {
                java.util.Arrays.fill(pp, (byte) 0);
            }
            if (!store.firstSight(a.rid)) return;                        // handed over again by the hub; the prompt is already there (or was answered)
            if (Approver.UPDATE.equals(a.purpose)) {
                heardUpdate(a, sealed);
                return;
            }
            show(a, sealed);
        } catch (Exception e) {
            Diag.log("could not read a request: " + e);
        }
    }

    /**
     * VMOS says a newer copy of this app is ready. Nothing is installed from here and nothing in the notice is trusted beyond "go and ask the server": the notification opens the app, which
     * asks the server as it does every day (pinned certificate, size and checksum, signed by the server's key) and then Android asks the person to confirm. The phone answers that it heard,
     * and which version it runs, so that VMOS stops telling it; if it already runs that version or a newer one there is no notification at all.
     */
    private void heardUpdate(Approver.Ask a, byte[] sealed) {
        int have = 0;
        try {
            have = getPackageManager().getPackageInfo(getPackageName(), 0).versionCode;
        } catch (Exception e) {
            Diag.log("could not read this app's version: " + e);
        }
        if (have > 0 && have < a.newCode) {
            Intent i = new Intent(this, VpnActivity.class).putExtra("update_now", true).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            PendingIntent pi = PendingIntent.getActivity(this, 7002, i, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            Notification.Builder b = Notes.builder(this, Notes.UPDATES).setContentTitle("Yado One app update ready")
                    .setContentText("Version " + (a.newName.length() > 0 ? a.newName : "" + a.newCode) + " is ready on your Yado One server. Tap to update.").setAutoCancel(true).setContentIntent(pi)
                    .setPriority(Notification.PRIORITY_HIGH).setDefaults(Notification.DEFAULT_ALL).setCategory(Notification.CATEGORY_RECOMMENDATION);   // a heads-up banner (pre-channel phones too), like the approval prompt
            ((NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE)).notify(7002, b.build());
            // Also clear the in-app update check's once-a-day throttle, so that even if the OS hides the notification, opening the app and signing in offers the update at once (Updater reads "upd_next" in the "vmos" prefs).
            try { getSharedPreferences("vmos", MODE_PRIVATE).edit().putLong("upd_next", 0L).apply(); } catch (Exception ex) { Diag.log("could not arm the in-app update check: " + ex); }
            Diag.log("Yado One says an update is ready: " + a.newName + " (" + a.newCode + "), this app is " + have);
        } else {
            Diag.log("Yado One says an update is ready, but this app is already " + have);
        }
        try {
            byte[] pp = store.chanPrivate(), PP = store.chanPublic(), VP = store.vmosPublic();
            final byte[] ans = Approver.replyNotice(a, pp, PP, VP, have, new java.security.SecureRandom());
            java.util.Arrays.fill(pp, (byte) 0);
            final Mailbox m = mb;
            if (m != null) {
                m.drop(sealed);                                          // so the hub stops handing the notice over
                new Thread(new Runnable() {
                    public void run() {
                        for (int n = 0; n < 3; n++) {                    // three times: one datagram can be lost (a repeat is ignored by VMOS)
                            m.send(ans);
                            try {
                                Thread.sleep(n == 0 ? 900 : 2000);
                            } catch (InterruptedException e) {
                                return;
                            }
                        }
                    }
                }, "vmos-notice-reply").start();
            }
        } catch (Exception e) {
            Diag.log("could not answer the update notice: " + e);
        }
    }

    private void show(final Approver.Ask a, byte[] sealed) {
        final long got = System.currentTimeMillis();
        Intent i = new Intent(this, ApprovalActivity.class).putExtra("msg", B64.encode(sealed)).putExtra("got", got).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        final int id = Notes.idFor(a.rid);
        PendingIntent pi = PendingIntent.getActivity(this, id, i, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b = Notes.builder(this, Notes.ASK).setContentTitle("Yado One: " + a.what()).setContentText("Tap to answer. Pick the number Yado One is showing.")
                .setAutoCancel(true).setContentIntent(pi).setPriority(Notification.PRIORITY_HIGH).setDefaults(Notification.DEFAULT_ALL).setCategory(Notification.CATEGORY_MESSAGE)
                .setFullScreenIntent(pi, true);                          // on a locked phone with the screen off, the prompt comes up by itself where Android allows it
        final NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        nm.notify(id, b.build());
        Diag.log("a request to " + a.purpose + " is waiting for an answer");
        ui.postDelayed(new Runnable() {
            public void run() {
                nm.cancel(id);                                           // after its time the request is gone: so is the notification
            }
        }, a.ttl * 1000L);
    }

    @Override
    public void onDestroy() {
        if (mb != null) mb.stop();
        ui.removeCallbacks(recheck);
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
