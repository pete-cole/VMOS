package org.vmos.admin;

import java.security.SecureRandom;
import java.util.Arrays;

import org.vmos.wg.B64;

import android.app.Activity;
import android.app.KeyguardManager;
import android.app.NotificationManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * The prompt: VMOS asks to unlock the vault, open the admin window, or keep the console unlocked. The screen shows what is asked and three numbers; VMOS is showing one of them on its
 * own screen. The person taps that one (a prompt nobody asked for cannot be approved by reflex), then confirms with the fingerprint (or PIN) on Android's own screen, and only then is
 * the secret that VMOS needs released, sealed so that only VMOS can open it, and sent back through the cloud hub. A wrong number, or "No", sends a refusal and releases nothing.
 */
public class ApprovalActivity extends Activity {
    private static final int BG = 0xFF0B0F19, PANEL = 0xFF151B2B, TEXT = 0xFFE8ECF6, DIM = 0xFF9AA6C4, GOOD = 0xFF6EE7A8, WARN = 0xFFFFC857, BAD = 0xFFFF7A8A, ACCENT = 0xFF3DDBB0;
    private static final int REQ_AUTH = 61;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private ApprovalStore store;
    private Approver.Ask ask;
    private byte[] pp, PP, VP;
    private long deadline;
    private boolean done, authing;
    private TextView head, detail, status;
    private Button[] pick = new Button[3];
    private Button no;
    private final Runnable tick = new Runnable() {
        public void run() {
            if (done) return;
            long left = (deadline - System.currentTimeMillis()) / 1000;
            if (left <= 0) {
                end("This request has expired. Nothing was approved.", WARN, false);
                return;
            }
            if (!authing) status.setText("Expires in " + left + " seconds");
            ui.postDelayed(this, 1000);
        }
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED | WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON | WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        try {                                                                      // the newer way to say the same (Android 8.1 and newer); the flags above cover older ones
            Activity.class.getMethod("setShowWhenLocked", boolean.class).invoke(this, true);
            Activity.class.getMethod("setTurnScreenOn", boolean.class).invoke(this, true);
        } catch (Exception e) {
            Diag.log("could not ask to be shown over the lock screen: " + e);
        }
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        store = new ApprovalStore(this);
        build();
        load(getIntent());
    }

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        setIntent(i);
        load(i);
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    private TextView text(String s, int sp, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private Button button(String label, int size, int bg, View.OnClickListener l) {
        Button x = new Button(this);
        x.setText(label);
        x.setTextSize(TypedValue.COMPLEX_UNIT_SP, size);
        x.setAllCaps(false);
        x.setTextColor(0xFF111111);
        x.setBackgroundColor(bg);
        x.setOnClickListener(l);
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.topMargin = dp(12);
        x.setLayoutParams(p);
        return x;
    }

    private void build() {
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setBackgroundColor(BG);
        col.setPadding(dp(24), dp(48), dp(24), dp(24));
        col.setGravity(Gravity.CENTER_HORIZONTAL);
        col.addView(text("Yado One", 16, ACCENT, true));
        head = text("", 24, TEXT, true);
        head.setGravity(Gravity.CENTER);
        head.setPadding(0, dp(12), 0, dp(6));
        col.addView(head);
        detail = text("", 14, DIM, false);
        detail.setGravity(Gravity.CENTER);
        col.addView(detail);
        TextView how = text("Tap the number that Yado One is showing on its screen.", 17, TEXT, false);
        how.setGravity(Gravity.CENTER);
        how.setPadding(0, dp(28), 0, dp(8));
        col.addView(how);
        for (int i = 0; i < 3; i++) {
            final int n = i;
            pick[i] = button("··", 38, ACCENT, new View.OnClickListener() {
                public void onClick(View v) {
                    chosen(pick[n].getText().toString());
                }
            });
            col.addView(pick[i]);
        }
        no = button("No, this was not me", 16, 0xFF2A3350, new View.OnClickListener() {
            public void onClick(View v) {
                refuse("denied", "Refused. Nothing was approved.");
            }
        });
        no.setTextColor(TEXT);
        col.addView(no);
        status = text("", 14, DIM, false);
        status.setGravity(Gravity.CENTER);
        status.setPadding(0, dp(18), 0, 0);
        col.addView(status);
        setContentView(col);
    }

    private void enable(boolean on) {
        for (Button x : pick) x.setEnabled(on);
        no.setEnabled(on);
    }

    private void load(Intent i) {
        done = false;
        authing = false;
        ui.removeCallbacks(tick);
        enable(false);
        try {
            if (!store.on()) {
                end("Fingerprint approval is switched off on this phone.", WARN, false);
                return;
            }
            byte[] sealed = B64.decode(i.getStringExtra("msg"));
            long got = i.getLongExtra("got", 0);
            pp = store.chanPrivate();
            PP = store.chanPublic();
            VP = store.vmosPublic();
            ask = Approver.parse(sealed, pp, PP, VP);
            deadline = got + ask.ttl * 1000L;
            if (store.answered(ask.rid)) {
                end("This request was already answered.", WARN, false);
                return;
            }
            if (System.currentTimeMillis() >= deadline) {
                end("This request has expired. Nothing was approved.", WARN, false);
                return;
            }
        } catch (Exception e) {
            Diag.log("the prompt could not be shown: " + e);
            end("This request could not be read. Nothing was approved.", BAD, false);
            return;
        }
        head.setText(ask.what());
        detail.setText((ask.host.length() > 0 ? "Asked by " + ask.host : "Asked by Yado One") + (ask.ip.length() > 0 ? " · from " + ask.ip : ""));
        for (int k = 0; k < 3; k++) pick[k].setText(ask.choices[k]);
        status.setTextColor(DIM);
        enable(true);
        ui.post(tick);
    }

    // ------------------------------------------------------------------------------------------------------------------------ answering
    private void chosen(String number) {
        if (done || ask == null) return;
        if (!number.equals(ask.code)) {
            refuse("wrong", "That is not the number Yado One shows. Nothing was approved.");
            return;
        }
        KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
        Intent confirm = km == null || !km.isDeviceSecure() ? null : km.createConfirmDeviceCredentialIntent("Yado One", ask.what() + (ask.host.length() > 0 ? " on " + ask.host : ""));
        if (confirm == null) {
            status.setTextColor(BAD);
            status.setText("This phone has no screen lock to confirm with. Nothing was approved.");
            return;
        }
        enable(false);
        authing = true;
        status.setTextColor(DIM);
        status.setText("Confirm with your fingerprint…");
        try {
            startActivityForResult(confirm, REQ_AUTH);
        } catch (Exception e) {
            authing = false;
            Diag.log("could not show the lock screen: " + e.getMessage());
            status.setTextColor(BAD);
            status.setText("Could not ask for your fingerprint. Unlock the phone, then tap the number again.");
            enable(true);
        }
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req != REQ_AUTH) return;
        authing = false;
        if (done) return;
        if (res != RESULT_OK) {
            status.setTextColor(WARN);
            status.setText("Not confirmed. Tap the number again, or No.");
            enable(true);
            return;
        }
        release();
    }

    private void release() {
        byte[] secret = null;
        try {
            secret = store.secret(ask.usesAdminSecret());
            reply(true, "", secret, "Approved. Yado One is opening.", GOOD);
        } catch (Client.AuthNeeded e) {
            status.setTextColor(WARN);
            status.setText("Android wants the fingerprint again. Tap the number again.");
            enable(true);
        } catch (Client.KeyGone e) {
            end("Android erased the key that protects this approval (the screen lock was removed or reset). In Yado One, switch fingerprint approval off and on again for this phone.", BAD, false);
        } catch (Exception e) {
            Diag.log("could not release the secret: " + e);
            end("Could not approve (" + e.getMessage() + "). Nothing was approved.", BAD, false);
        } finally {
            if (secret != null) Arrays.fill(secret, (byte) 0);
        }
    }

    private void refuse(String why, String message) {
        if (done || ask == null) return;
        reply(false, why, null, message, why.equals("denied") ? DIM : WARN);
    }

    private void reply(boolean ok, String why, byte[] secret, String message, int color) {
        if (!store.firstAnswer(ask.rid)) {
            end("This request was already answered.", WARN, false);
            return;
        }
        try {
            final byte[] sealed = Approver.reply(ask, pp, PP, VP, ok, why, secret, new SecureRandom());
            final byte[] raw = ask.raw;
            final String[] hub = new VpnStore(this, false).hubInfo();
            final byte[] vmosPub = VpnStore.vmosPubOf(this);
            new Thread(new Runnable() {                                           // the network is not for the screen's thread; the reply goes three times, as one datagram can be lost
                public void run() {
                    for (int n = 0; n < 3; n++) {
                        Mailbox m = Mailbox.current();
                        if (m != null) {
                            m.send(sealed);
                            if (n == 0) m.drop(raw);
                        } else if (hub != null && vmosPub != null) {
                            Mailbox.sendOnce(hub[0], Integer.parseInt(hub[1]), vmosPub, sealed);
                        }
                        try {
                            Thread.sleep(n == 0 ? 900 : 2000);
                        } catch (InterruptedException e) {
                            return;
                        }
                    }
                }
            }, "vmos-reply").start();
        } catch (Exception e) {
            Diag.log("could not seal the answer: " + e);
            end("Could not send the answer. Nothing was approved.", BAD, false);
            return;
        }
        end(message, color, ok);
    }

    private void end(String message, int color, boolean ok) {
        done = true;
        authing = false;
        ui.removeCallbacks(tick);
        enable(false);
        status.setTextColor(color);
        status.setText(message);
        if (ask != null) ((NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE)).cancel(Notes.idFor(ask.rid));
        ui.postDelayed(new Runnable() {
            public void run() {
                finish();
            }
        }, ok ? 1500 : 3500);
    }

    @Override
    protected void onDestroy() {
        ui.removeCallbacksAndMessages(null);
        if (pp != null) Arrays.fill(pp, (byte) 0);
        super.onDestroy();
    }
}
