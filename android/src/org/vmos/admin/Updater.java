package org.vmos.admin;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.PendingIntent;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.net.Uri;
import android.os.Build;
import android.widget.Toast;

/**
 * Once a day, the first time the app connects: "An update is available. Update now / Later". Later means ask again in 24 hours.
 *
 * The update is this same app, made by the VMOS server for this phone and signed with the server's key. Android refuses to install an update that is signed by anyone else,
 * so the file cannot be swapped for another program. On top of that the app checks, before it hands the file to Android's installer, that it is the size and the SHA-256 the
 * server announced, that it is this app, and that it is newer. Android itself shows its usual confirmation: the app installs nothing without it.
 * The file travels the same way the sign-in does: over HTTPS to the server whose certificate fingerprint was written into the app (and, for the VPN app, through its tunnel).
 */
final class Updater {
    private static final String NEXT = "upd_next";
    private final Activity act;
    private final SharedPreferences prefs;
    private final Client client;
    private final String app;
    private volatile boolean busy;

    Updater(Activity act, SharedPreferences prefs, Client client, String app) {
        this.act = act;
        this.prefs = prefs;
        this.client = client;
        this.app = app;
    }

    private int installedCode() {
        try {
            return act.getPackageManager().getPackageInfo(act.getPackageName(), 0).versionCode;
        } catch (Exception e) {
            return 0;
        }
    }

    private void next(long when) {
        prefs.edit().putLong(NEXT, when).apply();
    }

    /** Called after every successful sign-in. Does nothing unless a day has passed since the last check or the last "Later". Never blocks the caller. */
    void check(final String base, final String pass) {
        run(base, pass, false);
    }

    /** The same, without waiting for the day to pass: VMOS told this phone that an update is ready (the person tapped the notification). */
    void checkNow(final String base, final String pass) {
        run(base, pass, true);
    }

    private void run(final String base, final String pass, final boolean now_) {
        final long now = System.currentTimeMillis();
        if (busy || (!now_ && !UpdateInfo.due(now, prefs.getLong(NEXT, 0)))) return;
        busy = true;
        new Thread(new Runnable() {
            public void run() {
                boolean asked = false;
                try {
                    int have = installedCode();
                    if (have <= 0) return;
                    Client.Result r = client.updateInfo(base, pass, app, have);
                    if (!r.ok) {
                        next(System.currentTimeMillis() + UpdateInfo.RETRY);        // the server was busy or does not know about updates: try again in an hour
                        return;
                    }
                    UpdateInfo u = UpdateInfo.parse(r.data, have);
                    next(System.currentTimeMillis() + UpdateInfo.DAY);
                    if (u == null) {
                        Diag.log("update check: this app is the newest one");
                        if (now_) act.runOnUiThread(new Runnable() {
                            public void run() {
                                Toast.makeText(act, "This app is already the newest one.", Toast.LENGTH_LONG).show();
                            }
                        });
                        return;
                    }
                    Diag.log("update check: version " + u.name + " (" + u.code + ") is available");
                    asked = ask(u, base, pass);
                } catch (RuntimeException e) {
                    Diag.log("update check failed: " + e.getMessage());
                } finally {
                    if (!asked) busy = false;
                }
            }
        }, "update-check").start();
    }

    /** Shows the question on the screen. Returns true when it is showing (it clears busy itself when it is closed). */
    private boolean ask(final UpdateInfo u, final String base, final String pass) {
        if (act.isFinishing()) return false;
        act.runOnUiThread(new Runnable() {
            public void run() {
                try {
                    AlertDialog.Builder b = new AlertDialog.Builder(act);
                    b.setTitle("An update is available");
                    b.setMessage("A newer Yado One app" + (u.name.length() > 0 ? " (" + u.name + ")" : "") + " is ready on your Yado One server." + (u.notes.length() > 0 ? "\n\n" + u.notes : "")
                            + "\n\nUpdate now downloads it from your server, and Android asks you to confirm the install. Later asks again in 24 hours.");
                    b.setPositiveButton("Update now", new DialogInterface.OnClickListener() {
                        public void onClick(DialogInterface d, int w) {
                            start(u, base, pass);
                        }
                    });
                    b.setNegativeButton("Later", new DialogInterface.OnClickListener() {
                        public void onClick(DialogInterface d, int w) {
                            next(System.currentTimeMillis() + UpdateInfo.DAY);
                            busy = false;
                        }
                    });
                    b.setOnCancelListener(new DialogInterface.OnCancelListener() {
                        public void onCancel(DialogInterface d) {
                            next(System.currentTimeMillis() + UpdateInfo.DAY);
                            busy = false;
                        }
                    });
                    b.show();
                } catch (RuntimeException e) {
                    Diag.log("could not show the update question: " + e.getMessage());
                    busy = false;
                }
            }
        });
        return true;
    }

    private boolean mayInstall() {
        if (Build.VERSION.SDK_INT < 26) return true;
        try {
            return ((Boolean) PackageManager.class.getMethod("canRequestPackageInstalls").invoke(act.getPackageManager())).booleanValue();
        } catch (Exception e) {
            return true;                                                    // cannot tell: Android's installer will say if it is not allowed
        }
    }

    private void tell(final String text) {
        act.runOnUiThread(new Runnable() {
            public void run() {
                Toast.makeText(act, text, Toast.LENGTH_LONG).show();
            }
        });
    }

    private void start(final UpdateInfo u, final String base, final String pass) {
        if (!mayInstall()) {                                                // Android asks for this once per app: "Allow from this source"
            next(0);                                                         // ask again next time the app connects, once the person has allowed it
            try {
                Intent i = new Intent("android.settings.MANAGE_UNKNOWN_APP_SOURCES", Uri.parse("package:" + act.getPackageName()));
                act.startActivity(i);
                tell("Switch on “Allow from this source” for this app, then open it again to finish the update.");
            } catch (RuntimeException e) {
                tell("Allow this app to install updates in Android Settings (Apps, this app, Install unknown apps), then open it again.");
            }
            busy = false;
            return;
        }
        tell("Downloading the update…");
        new Thread(new Runnable() {
            public void run() {
                File f = new File(act.getCacheDir(), "update");
                try {
                    f.mkdirs();
                    f = new File(f, "vmos-update.apk");
                    f.delete();
                    String sha = client.fetch(base, u.path, pass, f, u.size + 1024);
                    if (!sha.equalsIgnoreCase(u.sha256) || f.length() != u.size) throw new IOException("the file is not the one the server announced");
                    verify(f, u);
                    install(f);
                    Diag.log("update handed to Android's installer");
                } catch (Exception e) {
                    f.delete();
                    Diag.log("update failed: " + e.getMessage());
                    next(System.currentTimeMillis() + UpdateInfo.RETRY);
                    tell("The update did not work: " + e.getMessage());
                } finally {
                    busy = false;
                }
            }
        }, "update-fetch").start();
    }

    /** Is this file this app, and newer, and signed by the same key? (Android checks the last one again when it installs.) */
    private void verify(File f, UpdateInfo u) throws IOException {
        PackageManager pm = act.getPackageManager();
        PackageInfo got = pm.getPackageArchiveInfo(f.getPath(), PackageManager.GET_SIGNATURES);
        if (got == null || !act.getPackageName().equals(got.packageName)) throw new IOException("the file is not this app");
        if (got.versionCode != u.code || got.versionCode <= installedCode()) throw new IOException("the file is not a newer version");
        try {
            Signature[] mine = pm.getPackageInfo(act.getPackageName(), PackageManager.GET_SIGNATURES).signatures;
            if (got.signatures != null && got.signatures.length > 0 && mine != null && mine.length > 0 && !Arrays.equals(got.signatures[0].toByteArray(), mine[0].toByteArray())) {
                throw new IOException("the file is signed by someone else");
            }
        } catch (PackageManager.NameNotFoundException e) {
            throw new IOException("this app could not look itself up");
        }
    }

    private void install(File f) throws IOException {
        PackageInstaller pi = act.getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams p = new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        p.setAppPackageName(act.getPackageName());
        p.setSize(f.length());
        int id = pi.createSession(p);
        PackageInstaller.Session s = pi.openSession(id);
        try {
            OutputStream out = s.openWrite("vmos-update.apk", 0, f.length());
            InputStream in = new FileInputStream(f);
            try {
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                s.fsync(out);
            } finally {
                in.close();
                out.close();
            }
            Intent back = new Intent(act, UpdateResult.class);
            int flags = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 31 ? 0x02000000 : 0);      // FLAG_MUTABLE: Android adds the result to it
            PendingIntent pend = PendingIntent.getBroadcast(act, id, back, flags);
            s.commit(pend.getIntentSender());
            next(System.currentTimeMillis() + UpdateInfo.DAY);
        } catch (IOException e) {
            s.abandon();
            throw e;
        } catch (RuntimeException e) {
            s.abandon();
            throw new IOException(e.getMessage() == null ? "the installer refused" : e.getMessage());
        } finally {
            s.close();
        }
    }
}
