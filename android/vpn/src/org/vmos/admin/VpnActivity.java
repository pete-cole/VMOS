package org.vmos.admin;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import org.json.JSONArray;
import org.json.JSONObject;
import org.vmos.wg.B64;
import org.vmos.wg.Crypto;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.net.VpnService;
import android.net.http.SslCertificate;
import android.net.http.SslError;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.SslErrorHandler;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

/**
 * VMOS on the phone, through its own VPN (no Tailscale needed). It shows where it is in three steps (phone key, tunnel, VMOS), then opens the VMOS admin console in a web view.
 * Pairing is the same as in the Tailscale app (a one-time code from the QR code, a key that lives in the Android keystore), plus a second key for the tunnel made on this phone.
 * The tunnel goes through a relay in the cloud that only passes encrypted packets; it can neither read nor change them. VMOS decides who gets in.
 * Android allows one VPN at a time: while this app's VPN is on, the Tailscale app's VPN is off, and the other way round.
 */
public class VpnActivity extends Activity {
    private static final int BG = 0xFF0B0F19, PANEL = 0xFF151B2B, TEXT = 0xFFE8ECF6, DIM = 0xFF9AA6C4, GOOD = 0xFF6EE7A8, WARN = 0xFFFFC857, BAD = 0xFFFF7A8A, ACCENT = 0xFF3DDBB0;
    private static final int REQ_AUTH = 41, REQ_VPN = 42, REQ_NOTIFY = 43;
    private static final long AUTH_FRESH = 20000, AWAY_LOCKS = 30000, PASS_STALE = 10L * 3600 * 1000;

    private SharedPreferences prefs;
    private JSONObject cfg = new JSONObject();
    private String pin = "";
    private KeystoreSig keys;
    private VpnStore store;
    private Client client;
    private Updater updater;                                // once a day, the first time the app connects: is there a newer app?
    private boolean updateNow;                              // opened from the "update ready" notification: ask at the first sign-in without waiting for the day
    private ApprovalStore approvals;                        // fingerprint approval: what this phone keeps for it

    private FrameLayout root;
    private ScrollView panel;
    private TextView note, diag;
    private final TextView[] rows = new TextView[3];
    private Button retry, diagBtn, copy, forget, unlockBtn;
    private LinearLayout bar;                                // under the page: the state of fingerprint approval and the switch for it
    private TextView barText;
    private Button barBtn;
    private volatile String passToken = "", passBase = "";   // the sign-in this screen has just made: the approval calls use it
    private volatile boolean serverArmed, approvalBusy, offered;
    private final LinkedBlockingQueue<Boolean> notifyQ = new LinkedBlockingQueue<Boolean>();
    private WebView web;

    private volatile boolean busy;
    private boolean authRequired;
    private final LinkedBlockingQueue<Boolean> authQ = new LinkedBlockingQueue<Boolean>(), vpnQ = new LinkedBlockingQueue<Boolean>();
    private volatile boolean authing;                      // the phone's own lock screen, or Android's VPN question, is showing
    private volatile long lastAuth;
    private long pausedAt;
    private volatile boolean quiet;                        // a refresh of the pass while the page is showing: no flicker, no panel
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Runnable refresher = new Runnable() {
        public void run() {
            connect(true);
            ui.postDelayed(this, 150000);
        }
    };
    private final Runnable toucher = new Runnable() {          // tells the tunnel service the app is in front: it switches itself off when this stops
        public void run() {
            VpnState.touch();
            ui.postDelayed(this, 2000);
        }
    };
    private long lastSession, lastAuto;
    private volatile String base = "";   // written on the connect worker thread (success and locked paths), read on the unlock worker thread
    private boolean webShown;
    private volatile long lastTouch;
    private View fullView;
    private WebChromeClient.CustomViewCallback fullBack;
    private int barsBefore;

    // ------------------------------------------------------------------------------------------------------------------------ screen
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        prefs = getSharedPreferences("vmos", MODE_PRIVATE);
        updateNow = getIntent() != null && getIntent().getBooleanExtra("update_now", false);
        build();
        try {
            cfg = new JSONObject(readAsset("vmos-enroll.json"));
            pin = cfg.optString("fp", "");
            authRequired = cfg.optBoolean("auth", false);
            keys = new KeystoreSig(authRequired);
            store = new VpnStore(this, authRequired);
            approvals = new ApprovalStore(this);
            if (approvals.on()) ApprovalService.start(this);              // (also started again after the phone restarts and after an update: BootReceiver)
            applySecure(prefs.contains("secure") ? prefs.getBoolean("secure", false) : cfg.optBoolean("secure", false));
            if (prefs.getString("install", "").length() == 0) prefs.edit().putString("install", cfg.optString("install", "")).apply();
            client = new Client(pin, keys);
            updater = new Updater(this, prefs, client, "vpn");
            Diag.log("VPN app started; " + (paired() ? "paired" : "not paired yet"));
        } catch (Exception e) {
            say("This copy of the app has no pairing information. Scan a new QR code from the APP page in Yado One to install it again.", BAD);
            Diag.log("no pairing information in the app: " + e.getMessage());
            return;
        }
        connect(false);
    }

    private boolean paired() {
        return prefs.getString("device", "").length() > 0 && store.paired();
    }

    private void applySecure(boolean on) {
        if (on) getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        else getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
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

    private Button button(String label, View.OnClickListener l) {
        Button x = new Button(this);
        x.setText(label);
        x.setAllCaps(false);
        x.setTextColor(0xFF111111);
        x.setBackgroundColor(ACCENT);
        x.setOnClickListener(l);
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.topMargin = dp(10);
        x.setLayoutParams(p);
        return x;
    }

    private void build() {
        root = new FrameLayout(this);
        root.setBackgroundColor(BG);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(22), dp(40), dp(22), dp(28));
        col.addView(text("Yado One VPN", 34, ACCENT, true));
        col.addView(text("Connect to Yado One without Tailscale", 15, DIM, false));
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundColor(PANEL);
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cp.topMargin = dp(26);
        card.setLayoutParams(cp);
        String[] names = {"Phone key", "Tunnel to Yado One", "Yado One"};
        for (int i = 0; i < rows.length; i++) {
            rows[i] = text("• " + names[i], 16, DIM, false);
            rows[i].setPadding(0, dp(6), 0, dp(6));
            card.addView(rows[i]);
        }
        col.addView(card);
        note = text("", 15, TEXT, false);
        note.setPadding(0, dp(18), 0, dp(4));
        col.addView(note);
        retry = button("Try again", new View.OnClickListener() {
            public void onClick(View v) {
                connect(false);
            }
        });
        diagBtn = button("Diagnostics", new View.OnClickListener() {
            public void onClick(View v) {
                boolean show = diag.getVisibility() != View.VISIBLE;
                diag.setText(Diag.text());
                diag.setVisibility(show ? View.VISIBLE : View.GONE);
                copy.setVisibility(show ? View.VISIBLE : View.GONE);
            }
        });
        copy = button("Copy diagnostics", new View.OnClickListener() {
            public void onClick(View v) {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                cm.setPrimaryClip(ClipData.newPlainText("Yado One diagnostics", Diag.text()));
                Toast.makeText(VpnActivity.this, "Copied", Toast.LENGTH_SHORT).show();
            }
        });
        forget = button("Forget this pairing", new View.OnClickListener() {
            public void onClick(View v) {
                stopTunnel();
                prefs.edit().remove("device").apply();
                if (store != null) store.erase();
                if (approvals != null) approvals.erase();
                ApprovalService.stop(VpnActivity.this);
                if (keys != null) keys.erase();
                Diag.log("pairing forgotten on this phone");
                say("Forgotten. Remove this phone on the APP page in Yado One if it is still listed, then scan a new QR code and install the app again.", WARN);
                forget.setVisibility(View.GONE);
            }
        });
        unlockBtn = button("Unlock Yado One", new View.OnClickListener() {
            public void onClick(View v) {
                unlockVault();
            }
        });
        unlockBtn.setVisibility(View.GONE);
        copy.setVisibility(View.GONE);
        forget.setVisibility(View.GONE);
        diag = text("", 12, DIM, false);
        diag.setTypeface(Typeface.MONOSPACE);
        diag.setTextIsSelectable(true);
        diag.setVisibility(View.GONE);
        diag.setPadding(0, dp(12), 0, 0);
        col.addView(unlockBtn);
        col.addView(retry);
        col.addView(diagBtn);
        col.addView(copy);
        col.addView(forget);
        col.addView(diag);
        panel = new ScrollView(this);
        panel.addView(col);
        root.addView(panel, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        web = new WebView(this);
        web.setVisibility(View.GONE);
        web.setBackgroundColor(BG);
        WebSettings ws = web.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setAllowFileAccess(false);
        ws.setAllowContentAccess(false);
        ws.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        ws.setSaveFormData(false);
        ws.setUserAgentString(ws.getUserAgentString() + " VMOSApp/1 VMOSVpn/1");
        web.setOnTouchListener(new View.OnTouchListener() {
            @Override
            public boolean onTouch(View v, android.view.MotionEvent ev) {
                lastTouch = System.currentTimeMillis();
                return false;
            }
        });
        web.addJavascriptInterface(new Object() {
            @JavascriptInterface
            public String clipboard() {
                if (System.currentTimeMillis() - lastTouch > 4000) return "";
                try {
                    ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    ClipData d = cm == null ? null : cm.getPrimaryClip();
                    if (d == null || d.getItemCount() == 0) return "";
                    CharSequence t = d.getItemAt(0).coerceToText(VpnActivity.this);
                    return t == null ? "" : t.toString();
                } catch (Exception e) {
                    return "";
                }
            }
        }, "VMOSPhone");
        CookieManager.getInstance().setAcceptCookie(true);
        CookieManager.getInstance().setAcceptThirdPartyCookies(web, false);
        web.setWebViewClient(new WebViewClient() {
            @Override
            public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) {
                if (certMatches(e.getCertificate())) h.proceed();           // our own server, recognised by its fingerprint
                else {
                    h.cancel();
                    Diag.log("the page's certificate did not match the pinned one");
                }
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView v, String url) {
                return !url.startsWith(base);                                // nothing but VMOS is opened inside the app
            }

            @Override
            public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError e) {
                if (r.isForMainFrame()) {
                    Diag.log("page failed: " + e.getDescription());
                    showPanel();
                    say("The connection to Yado One dropped (" + e.getDescription() + "). Trying the tunnel again.", BAD);
                    long now = System.currentTimeMillis();
                    if (now - lastAuto > 15000) {
                        lastAuto = now;
                        connect(false);
                    }
                }
            }

            @Override
            public void onReceivedHttpError(WebView v, WebResourceRequest r, WebResourceResponse resp) {
                // The console answered, but with a locked/not-signed-in status (e.g. after a Publish Live restart the tunnel gate returns {"code":"no-pass"} for /admin). Don't render that raw
                // JSON: re-run the sign-in, which lands on the native "Unlock Yado One" screen when the vault is sealed, or re-opens the console once it is in.
                int sc = resp != null ? resp.getStatusCode() : 0;
                if (!r.isForMainFrame() || (sc != 401 && sc != 403)) return;
                Diag.log("console returned HTTP " + sc + "; re-checking Yado One (likely locked after a restart)");
                long now = System.currentTimeMillis();
                if (now - lastAuto > 15000) {
                    lastAuto = now;
                    showPanel();
                    connect(false);
                }
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onShowCustomView(View view, CustomViewCallback cb) {
                if (fullView != null) {
                    cb.onCustomViewHidden();
                    return;
                }
                fullView = view;
                fullBack = cb;
                bar.setVisibility(View.GONE);
                view.setBackgroundColor(Color.BLACK);
                root.addView(view, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
                View d = getWindow().getDecorView();
                barsBefore = d.getSystemUiVisibility();
                d.setSystemUiVisibility(View.SYSTEM_UI_FLAG_LAYOUT_STABLE | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                        | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION | View.SYSTEM_UI_FLAG_FULLSCREEN | View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY);
            }

            @Override
            public void onHideCustomView() {
                endFull();
            }
        });
        root.addView(web, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(android.view.Gravity.CENTER_VERTICAL);
        bar.setBackgroundColor(PANEL);
        bar.setPadding(dp(14), dp(4), dp(8), dp(4));
        barText = text("", 13, DIM, false);
        barText.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                if (approvals != null && approvals.on() && batteryRestricted()) batteryDialog();
            }
        });
        bar.addView(barText, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        barBtn = new Button(this);
        barBtn.setAllCaps(false);
        barBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        barBtn.setTextColor(0xFF111111);
        barBtn.setBackgroundColor(ACCENT);
        barBtn.setMinHeight(0);
        barBtn.setMinimumHeight(0);
        barBtn.setPadding(dp(14), dp(6), dp(14), dp(6));
        barBtn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                if (approvals != null && approvals.on()) turnOffApproval();
                else turnOnApproval();
            }
        });
        bar.addView(barBtn);
        bar.setVisibility(View.GONE);
        LinearLayout outer = new LinearLayout(this);
        outer.setOrientation(LinearLayout.VERTICAL);
        outer.setBackgroundColor(BG);
        outer.addView(root, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        outer.addView(bar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        setContentView(outer);
    }

    private void endFull() {
        if (fullView == null) return;
        View v = fullView;
        WebChromeClient.CustomViewCallback cb = fullBack;
        fullView = null;
        fullBack = null;
        root.removeView(v);
        getWindow().getDecorView().setSystemUiVisibility(barsBefore);
        if (cb != null) cb.onCustomViewHidden();
        paintBar();
    }

    private boolean certMatches(SslCertificate sc) {
        try {
            byte[] der = SslCertificate.saveState(sc).getByteArray("x509-certificate");
            X509Certificate c = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
            return Http.fingerprint(c).equalsIgnoreCase(pin);
        } catch (Exception e) {
            return false;
        }
    }

    private String readAsset(String name) throws Exception {
        InputStream in = getAssets().open(name);
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] buf = new byte[2048];
        int n;
        while ((n = in.read(buf)) > 0) o.write(buf, 0, n);
        in.close();
        return o.toString("UTF-8");
    }

    private void say(String s, int color) {
        note.setText(s);
        note.setTextColor(color);
    }

    private void step(final int i, final String marker, final int color, final String label) {
        runOnUiThread(new Runnable() {
            public void run() {
                rows[i].setText(marker + " " + label);
                rows[i].setTextColor(color);
            }
        });
    }

    private void showPanel() {
        endFull();
        web.setVisibility(View.GONE);
        panel.setVisibility(View.VISIBLE);
        webShown = false;
        paintBar();
    }

    // ------------------------------------------------------------------------------------------------------------------------ the connection
    private void connect(final boolean refresh) {
        if (busy || client == null) return;
        busy = true;
        quiet = refresh && webShown;
        if (!quiet) runOnUiThread(new Runnable() {
            public void run() {
                retry.setEnabled(false);
                say("Connecting…", DIM);
                for (int i = 0; i < rows.length; i++) rows[i].setTextColor(DIM);
            }
        });
        new Thread(new Runnable() {
            public void run() {
                try {
                    work();
                } catch (Throwable t) {
                    Diag.log("unexpected: " + t);
                    fail("Something unexpected went wrong: " + t.getMessage());
                } finally {
                    busy = false;
                    runOnUiThread(new Runnable() {
                        public void run() {
                            retry.setEnabled(true);
                        }
                    });
                }
            }
        }).start();
    }

    private void fail(final String why) {
        if (quiet) {                                                          // the page is showing: leave it be, it says for itself what is wrong
            Diag.log("refreshing the pass failed: " + why);
            return;
        }
        runOnUiThread(new Runnable() {
            public void run() {
                showPanel();
                say(why, BAD);
            }
        });
    }

    private void forgetButton() {
        runOnUiThread(new Runnable() {
            public void run() {
                forget.setVisibility(View.VISIBLE);
            }
        });
    }

    /** The vault is sealed. The app holds the volume secret, so it can unlock Yado One itself: show the button rather than sending the person to the computer. */
    private void offerUnlock() {
        if (quiet) {                                                          // a background refresh: do not pop a prompt; it will be offered when the person next opens the app
            Diag.log("vault locked; unlock offered on the next open");
            return;
        }
        runOnUiThread(new Runnable() {
            public void run() {
                showPanel();
                say("Yado One's vault is locked. Tap Unlock Yado One, pick the number and use your fingerprint \u2014 no need to go to the computer.", WARN);
                unlockBtn.setVisibility(View.VISIBLE);
            }
        });
    }

    /** Start an unlock approval and poll it. The app's own approval service shows the number + fingerprint prompt; when the vault opens, sign in again and continue. */
    private void unlockVault() {
        runOnUiThread(new Runnable() {
            public void run() {
                unlockBtn.setVisibility(View.GONE);
            }
        });
        step(2, "\u2026", WARN, "Yado One: unlocking");
        new Thread(new Runnable() {
            public void run() {
                try {
                    Http.Reply start = Http.post(base, "/api/approve/unlock", new JSONObject(), pin, 4000, 12000);
                    if (start.code < 200 || start.code >= 300) {
                        unlockFailed("Could not start the unlock (" + start.error() + ").");
                        return;
                    }
                    JSONObject sj = start.json();
                    String token = sj.optString("token"), code = sj.optString("code");
                    if (token.length() == 0) {
                        unlockFailed("Could not start the unlock.");
                        return;
                    }
                    step(2, "\u2026", WARN, "Pick number " + code + ", then your fingerprint");
                    long deadline = System.currentTimeMillis() + 120000;
                    while (System.currentTimeMillis() < deadline) {
                        Thread.sleep(1500);
                        Http.Reply pr = Http.post(base, "/api/approve/unlock/" + token, null, pin, 4000, 12000);   // null body = GET
                        if (pr.code < 200 || pr.code >= 300) continue;
                        JSONObject pj = pr.json();
                        String st = pj.optString("state");
                        if (pj.optBoolean("unlocked", false) || st.equals("done")) {
                            Diag.log("vault unlocked from the app; signing in");
                            connect(false);                                   // the vault is open: run the sign-in again and continue into the app
                            return;
                        }
                        if (st.equals("failed") || st.equals("denied") || st.equals("cancelled") || st.equals("expired") || st.equals("wrong")) {
                            String why = pj.optString("why");
                            unlockFailed("The unlock was not completed" + (why.length() == 0 ? "." : ": " + why));
                            return;
                        }
                    }
                    unlockFailed("The unlock timed out.");
                } catch (Exception e) {
                    unlockFailed("Could not unlock Yado One (" + e.getMessage() + ").");
                }
            }
        }).start();
    }

    private void unlockFailed(final String why) {
        runOnUiThread(new Runnable() {
            public void run() {
                showPanel();
                say(why + " You can try again, or unlock Yado One at the computer.", BAD);
                unlockBtn.setVisibility(View.VISIBLE);
            }
        });
    }

    /** The addresses the phone was paired through (home Wi-Fi or Tailscale, written into the app by VMOS). Only used once, at pairing. */
    private List<String> pairingServers() {
        List<String> out = new ArrayList<String>();
        try {
            JSONArray a = cfg.optJSONArray("servers");
            for (int i = 0; a != null && i < a.length(); i++) out.add(a.getJSONObject(i).getString("url"));
        } catch (Exception e) {
            Diag.log("server list unreadable: " + e.getMessage());
        }
        return out;
    }

    private void work() throws Exception {
        if (authRequired && !deviceSecure()) {
            step(0, "✗", BAD, "Phone key: no screen lock");
            quiet = false;
            fail("Yado One keeps this phone's keys behind a fingerprint or screen lock, and this phone has none. In Android Settings, under Security, add a fingerprint or a PIN, then tap Try again.");
            return;
        }
        if (!paired() && !pair()) return;
        step(0, "✓", GOOD, "Phone key: paired");
        if (!VpnState.running) {
            if (!startTunnel()) return;
        } else if (!VpnState.connected && !waitConnected()) {                 // running, but between sessions (a change of network): give it time, do not start over
            step(1, "✗", BAD, "Tunnel to Yado One: not up");
            fail("The tunnel is not up. Yado One may be off, the cloud relay may be down, or this phone is not listed (APP page and Cloud hub card in Yado One). Open Diagnostics for details, then tap Try again.");
            return;
        }
        step(1, "✓", GOOD, "Tunnel to Yado One: up");
        String device = prefs.getString("device", "");
        List<String> via = new ArrayList<String>();
        via.add(store.portal());
        step(2, "…", WARN, "Yado One: signing in");
        if (authRequired && !recentAuth() && (!quiet || System.currentTimeMillis() - lastSession > PASS_STALE)) {
            step(2, "…", WARN, "Yado One: waiting for your fingerprint");
            if (!authenticate()) {
                step(2, "✗", BAD, "Yado One: locked");
                fail("Yado One is locked. Tap Try again, then confirm with your fingerprint or screen lock.");
                return;
            }
        }
        Client.Result s = client.session(via, device, new ArrayList<String>());
        if (s.needAuth) {
            if (quiet) {
                Diag.log("the pass was not refreshed: the key is locked");
                return;
            }
            step(2, "…", WARN, "Yado One: waiting for your fingerprint");
            if (authenticate()) s = client.session(via, device, new ArrayList<String>());
            if (s.needAuth) {
                step(2, "✗", BAD, "Yado One: locked");
                fail("Yado One is locked. Tap Try again, then confirm with your fingerprint or screen lock.");
                return;
            }
        }
        if (s.keyGone) {
            quiet = false;
            step(2, "✗", BAD, "Yado One: key erased");
            forgetButton();
            fail("Android erased this phone's key, which happens when the screen lock is removed or reset. Tap Forget this pairing, remove the phone on the APP page in Yado One, then scan a new QR code and install the app again.");
            return;
        }
        if (!s.ok) {
            if (s.reached && s.data.optString("code").equals("locked")) {     // the vault is sealed: offer to unlock it from here (the app holds the volume secret) instead of sending the person to the computer
                step(2, "✗", BAD, "Yado One: locked");
                base = s.base;                                                // the https address the probe just reached; the unlock calls (Http.post) use it, since the signed-in base is not set while the vault is locked
                offerUnlock();
                return;
            }
            step(2, "✗", BAD, "Yado One: could not sign in");
            boolean gone = s.reached && (s.data.optString("code").equals("unknown-device") || s.data.optString("code").equals("revoked"));
            if (gone) {
                quiet = false;
                forgetButton();
            }
            fail(s.reached ? s.error : "The tunnel is up but Yado One did not answer (" + s.error + "). Is Yado One running, and is this phone still listed on its APP page?");
            return;
        }
        String[] hub = VpnPairing.hubOnly(s.data.optJSONObject("vpn"));      // VMOS may say the relay moved
        if (hub != null) store.setHub(hub[0], Integer.parseInt(hub[1]));
        if (s.data.has("secure")) {
            final boolean sec = s.data.optBoolean("secure", false);
            prefs.edit().putBoolean("secure", sec).apply();
            runOnUiThread(new Runnable() {
                public void run() {
                    applySecure(sec);
                }
            });
        }
        final String token = s.data.optString("token");
        final String where = s.base;
        lastSession = System.currentTimeMillis();
        passToken = token;
        passBase = where;
        step(2, "✓", GOOD, "Yado One: connected");
        if (updater != null) {
            if (updateNow) {                                                         // the person tapped "Yado One app update ready": ask the server now, not tomorrow
                updateNow = false;
                updater.checkNow(where, token);
            } else {
                updater.check(where, token);
            }
        }
        runOnUiThread(new Runnable() {
            public void run() {
                String old = base;
                base = where;
                CookieManager cm = CookieManager.getInstance();
                cm.setCookie(where, "vmos_dev=" + token + "; Path=/; Secure; HttpOnly");
                cm.flush();
                if (!webShown || !where.equals(old)) {
                    web.loadUrl(where + "/");
                    webShown = true;
                }
                panel.setVisibility(View.GONE);
                web.setVisibility(View.VISIBLE);
                forget.setVisibility(View.GONE);
                paintBar();
            }
        });
        syncApprovals();                                                     // after the page is up: it asks VMOS once more, and may offer to turn fingerprint approval on
    }

    /** First time: make the tunnel key on this phone, hand its public half and the one-time code to VMOS, keep what VMOS answers (checked first). Returns false after showing why not. */
    private boolean pair() throws Exception {
        step(0, "…", WARN, "Phone key: pairing with Yado One");
        if (authRequired && !recentAuth()) {
            step(0, "…", WARN, "Phone key: waiting for your fingerprint");
            if (!authenticate()) {
                step(0, "✗", BAD, "Phone key: locked");
                fail("Yado One is locked. Tap Try again, then confirm with your fingerprint or screen lock.");
                return false;
            }
        }
        keys.matchSetting();
        byte[] priv;
        try {
            priv = store.privateKeyForPairing();
        } catch (Client.AuthNeeded e) {
            step(0, "✗", BAD, "Phone key: locked");
            fail("Yado One is locked. Tap Try again, then confirm with your fingerprint or screen lock.");
            return false;
        } catch (Client.KeyGone e) {
            store.erase();
            step(0, "✗", BAD, "Phone key: erased");
            fail("Android erased the key that protects this app's keys (this happens when the screen lock is removed or reset). Tap Try again to start the pairing again.");
            return false;
        }
        String wgPub = B64.encode(Crypto.publicKey(priv));
        Arrays.fill(priv, (byte) 0);
        List<String> bases = pairingServers();
        if (bases.isEmpty()) {
            fail("This app has no server address. Scan a new QR code from the APP page in Yado One.");
            return false;
        }
        JSONObject b = new JSONObject();
        b.put("v", 1);
        b.put("invite", cfg.optString("invite"));
        b.put("install", prefs.getString("install", ""));
        b.put("pub", keys.publicKey());
        b.put("name", (Build.MANUFACTURER + " " + Build.MODEL).trim());
        b.put("tailnet", new JSONArray());
        b.put("auth", keys.locked());
        b.put("hw", keys.hardware());
        b.put("wg_pub", wgPub);
        b.put("app", "vpn");
        Client.Result e;
        try {
            Http.trustPublic(cfg.optString("public", ""));                    // a QR code made for the public name: that one name (no port) may answer with its normal certificate, for this one call
            e = client.call(bases, "/app/api/enroll", b);
        } finally {
            Http.trustPublic("");                                            // nothing after pairing, update checks and approvals included, ever goes to the public name
        }
        if (!e.ok) {
            step(0, "✗", BAD, "Phone key: not paired");
            fail(e.reached ? "Yado One would not pair this phone: " + e.error
                    : "Yado One can't be reached to pair. Pairing needs a normal way in just once: join your home Wi-Fi (or switch Tailscale on), or scan a QR code made for the public address, then tap Try again. (" + e.error + ")");
            return false;
        }
        VpnPairing p;
        try {
            p = VpnPairing.parse(e.data.optJSONObject("vpn"));
        } catch (IllegalArgumentException x) {
            step(0, "✗", BAD, "Phone key: Yado One sent something unusable");
            fail(x.getMessage());
            return false;
        }
        try {
            try {
                store.savePairing(p);
            } catch (Client.AuthNeeded x) {                                  // a slow pairing: the confirmation ran out
                if (!authenticate()) throw x;
                store.savePairing(p);
            }
        } catch (Exception x) {
            Diag.log("could not keep the VPN settings: " + x);
            step(0, "✗", BAD, "Phone key: could not keep the settings");
            forgetButton();
            fail("Yado One paired this phone, but the phone could not keep the VPN settings (" + x.getMessage() + "). Tap Forget this pairing, remove the phone on the APP page in Yado One, then scan a new QR code.");
            return false;
        }
        prefs.edit().putString("device", e.data.optString("device")).apply();
        Diag.log("paired as " + e.data.optString("device"));
        return true;
    }

    /** Ask Android for the VPN permission (once), unlock the keys, start the service and wait until a session with VMOS is up. */
    private boolean startTunnel() throws Exception {
        step(1, "…", WARN, "Tunnel to Yado One: starting");
        Intent consent = VpnService.prepare(this);
        if (consent != null) {
            step(1, "…", WARN, "Tunnel to Yado One: waiting for Android's VPN question");
            if (!askVpn(consent)) {
                step(1, "✗", BAD, "Tunnel to Yado One: not allowed");
                fail("Android's VPN question was not accepted, so the tunnel can't start. Tap Try again and choose OK. (Starting this VPN switches the Tailscale app's VPN off while it is on.)");
                return false;
            }
        }
        if (authRequired && !recentAuth()) {
            step(1, "…", WARN, "Tunnel to Yado One: waiting for your fingerprint");
            if (!authenticate()) {
                step(1, "✗", BAD, "Tunnel to Yado One: locked");
                fail("Yado One is locked. Tap Try again, then confirm with your fingerprint or screen lock.");
                return false;
            }
        }
        VpnStore.Config c;
        try {
            c = store.load();
        } catch (Client.AuthNeeded e) {
            if (!authenticate()) {
                step(1, "✗", BAD, "Tunnel to Yado One: locked");
                fail("Yado One is locked. Tap Try again, then confirm with your fingerprint or screen lock.");
                return false;
            }
            c = store.load();
        } catch (Client.KeyGone e) {
            step(1, "✗", BAD, "Tunnel to Yado One: key erased");
            quiet = false;
            forgetButton();
            fail("Android erased the keys of the tunnel (this happens when the screen lock is removed or reset). Tap Forget this pairing, remove the phone on the APP page in Yado One, then scan a new QR code and install the app again.");
            return false;
        }
        VpnState.problem = "";
        VpnState.pending = c;
        VpnState.touch();
        startService(new Intent(this, VmosVpnService.class));
        step(1, "…", WARN, "Tunnel to Yado One: contacting the relay");
        if (waitConnected()) return true;
        String why = VpnState.problem;
        stopTunnel();
        step(1, "✗", BAD, "Tunnel to Yado One: not up");
        fail(why.length() > 0 ? why : "The tunnel did not come up in 30 seconds. Yado One may be off, the cloud relay may be down, or this phone is not listed (APP page and Cloud hub card in Yado One). Open Diagnostics for details, then tap Try again.");
        return false;
    }

    /** Waits up to 30 seconds for a session with VMOS. */
    private boolean waitConnected() throws InterruptedException {
        long end = System.currentTimeMillis() + 30000;
        while (System.currentTimeMillis() < end) {
            if (VpnState.running && VpnState.connected) return true;
            if (VpnState.problem.length() > 0) return false;
            if (VpnState.gaveUp) return false;
            Thread.sleep(200);
        }
        return false;
    }

    private void stopTunnel() {
        try {
            startService(new Intent(this, VmosVpnService.class).setAction(VmosVpnService.ACTION_STOP));
        } catch (Exception e) {
            Diag.log("could not tell the tunnel to stop: " + e.getMessage());
        }
    }

    private boolean askVpn(final Intent i) throws InterruptedException {
        vpnQ.clear();
        authing = true;
        try {
            runOnUiThread(new Runnable() {
                public void run() {
                    try {
                        startActivityForResult(i, REQ_VPN);
                    } catch (Exception e) {
                        Diag.log("could not show Android's VPN question: " + e.getMessage());
                        vpnQ.offer(Boolean.FALSE);
                    }
                }
            });
            Boolean r = vpnQ.poll(120, TimeUnit.SECONDS);
            return r != null && r.booleanValue();
        } finally {
            authing = false;
        }
    }

    // ------------------------------------------------------------------------------------------------------------------------ fingerprint approval
    // VMOS side: vmos/approvals.py. Switched on in VMOS first (APP page, admin password), then here within five minutes. The two secrets are made on this phone and kept behind the
    // screen lock; VMOS gets them once, wraps its vault keys with them and forgets them. Requests come through the cloud hub and are answered by ApprovalService and ApprovalActivity.

    /** Asks VMOS where it stands (the sign-in is fresh), and keeps this phone in step: if VMOS switched it off, so does the phone. */
    private void syncApprovals() {
        if (approvals == null || passToken.length() == 0) return;
        try {
            JSONObject mine = new JSONObject();
            JSONArray caps = new JSONArray();
            for (String c : Approver.CAPS) caps.put(c);
            mine.put("caps", caps);                                                  // what this version can answer: VMOS asks only for that
            try {
                android.content.pm.PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
                mine.put("ver", pi.versionCode);                                     // which version this is: the APP page shows it, and VMOS tells this phone when a newer one is ready
                mine.put("ver_name", pi.versionName == null ? "" : pi.versionName);
            } catch (Exception e) {
                Diag.log("could not read this app's version: " + e);
            }
            Client.Result r = ApprovalApi.call(passBase, passToken, pin, "state", mine);
            if (r.ok) {
                serverArmed = r.data.optBoolean("armed", false);
                if (!r.data.optBoolean("on", false) && approvals.on()) {
                    approvals.erase();
                    ApprovalService.stop(this);
                    Diag.log("Yado One says fingerprint approval is off for this phone: switched off here too");
                }
            }
        } catch (Exception e) {
            Diag.log("could not ask Yado One about fingerprint approval: " + e);
        }
        paintBar();
        if (serverArmed && !approvals.on() && !offered) {
            offered = true;
            runOnUiThread(new Runnable() {
                public void run() {
                    new AlertDialog.Builder(VpnActivity.this).setTitle("Fingerprint approval").setMessage("Yado One is ready to turn on fingerprint approval for this phone. Turn it on now?")
                            .setPositiveButton("Turn on", new DialogInterface.OnClickListener() {
                                public void onClick(DialogInterface d, int w) {
                                    turnOnApproval();
                                }
                            }).setNegativeButton("Not now", null).show();
                }
            });
        }
    }

    /** While the app is on the screen the bar's "listening" part is looked at again every few seconds (the hub's answer to the phone's hello comes and goes). */
    private final Runnable barTick = new Runnable() {
        public void run() {
            if (approvals != null && approvals.on()) paintBar();
            ui.postDelayed(this, 5000);
        }
    };

    private void paintBar() {
        runOnUiThread(new Runnable() {
            public void run() {
                // shown with the page, and also on the status screen when fingerprint approval is on (VMOS locked: the app cannot sign in, but it can still hear VMOS, and this says whether it does)
                if (approvals == null || client == null || fullView != null || !paired() || (!webShown && !approvals.on())) {
                    bar.setVisibility(View.GONE);
                    return;
                }
                bar.setVisibility(View.VISIBLE);
                boolean on = approvals.on();
                if (on) {
                    Mailbox m = Mailbox.current();
                    boolean hearing = m != null && m.reachable();               // the cloud hub has answered this phone's hello in the last 90 seconds
                    barText.setText(hearing ? "Fingerprint approval is on · listening" + (batteryRestricted() ? " · tap: battery tip" : "")
                            : "Fingerprint approval is on · not reaching the cloud hub (is it updated to 1.1?)");
                    barText.setTextColor(hearing ? GOOD : WARN);
                    barBtn.setText("Turn off");
                } else {
                    barText.setText(serverArmed ? "Yado One is ready to turn on fingerprint approval" : "Fingerprint approval is off");
                    barText.setTextColor(serverArmed ? WARN : DIM);
                    barBtn.setText("Turn on");
                }
                barBtn.setEnabled(!approvalBusy);
            }
        });
    }

    private void notice(final String message) {
        runOnUiThread(new Runnable() {
            public void run() {
                new AlertDialog.Builder(VpnActivity.this).setMessage(message).setPositiveButton("OK", null).show();
            }
        });
    }

    private void turnOnApproval() {
        if (approvalBusy || client == null || approvals == null) return;
        approvalBusy = true;
        paintBar();
        new Thread(new Runnable() {
            public void run() {
                try {
                    enableApproval();
                } catch (Throwable t) {
                    Diag.log("could not turn fingerprint approval on: " + t);
                    notice("Could not turn it on: " + t.getMessage());
                } finally {
                    approvalBusy = false;
                    paintBar();
                }
            }
        }).start();
    }

    private void enableApproval() throws Exception {
        if (!deviceSecure()) {
            notice("Fingerprint approval needs a fingerprint or screen lock on this phone. In Android Settings, under Security, add one, then tap Turn on again.");
            return;
        }
        if (passToken.length() == 0) {
            notice("This phone is not signed in to Yado One yet. Wait for the page to load, then tap Turn on again.");
            return;
        }
        if (!notificationsAllowed() && !askNotifications()) {
            notice("Without permission to show notifications the request cannot reach you. Allow notifications for Yado One VPN, then tap Turn on again.");
            return;
        }
        if (!authenticate()) {
            notice("Not confirmed with the screen lock. Nothing was changed.");
            return;
        }
        ApprovalStore.Fresh f;
        try {
            f = approvals.prepare();
        } catch (Client.AuthNeeded e) {
            if (!authenticate()) {
                notice("Not confirmed with the screen lock. Nothing was changed.");
                return;
            }
            f = approvals.prepare();
        }
        String answer;
        try {
            JSONObject b = new JSONObject();
            b.put("chan_pub", B64.encode(f.PP));
            b.put("s_vol", B64.encode(f.sVol));
            b.put("s_adm", B64.encode(f.sAdm));
            Client.Result r = ApprovalApi.call(passBase, passToken, pin, "enable", b);
            if (!r.ok) {
                approvals.erase();
                notice(r.reached ? r.error : "Yado One could not be reached. " + r.error);
                return;
            }
            byte[] vp = B64.decode(r.data.optString("vmos_pub"));
            if (vp == null || vp.length != 32) {
                approvals.erase();
                notice("Yado One sent something this app cannot use. Nothing was changed.");
                return;
            }
            approvals.commit(vp, r.data.optString("name", "Yado One"));
            answer = r.data.optString("name", "Yado One");
        } finally {
            f.wipe();
        }
        serverArmed = false;
        ApprovalService.start(this);
        notice("Fingerprint approval is on. When you ask " + answer + " to unlock, or to open an admin window, this phone shows a prompt and asks for your fingerprint. The passwords still work too.");
        if (batteryRestricted()) runOnUiThread(new Runnable() {
            public void run() {
                batteryDialog();
            }
        });
    }

    private void turnOffApproval() {
        new AlertDialog.Builder(this).setTitle("Turn off fingerprint approval?").setMessage("Yado One will no longer be able to unlock or open admin windows with this phone. The passwords still work. Turning it on again needs the admin password in Yado One.")
                .setPositiveButton("Turn off", new DialogInterface.OnClickListener() {
                    public void onClick(DialogInterface d, int w) {
                        new Thread(new Runnable() {
                            public void run() {
                                String told = "";
                                if (passToken.length() > 0) {
                                    Client.Result r = ApprovalApi.call(passBase, passToken, pin, "disable", new JSONObject());
                                    if (!r.ok) told = " Yado One could not be told (" + r.error + "): switch it off on the APP page in Yado One too.";
                                } else {
                                    told = " Yado One was not reachable: switch it off on the APP page in Yado One too.";
                                }
                                approvals.erase();
                                ApprovalService.stop(VpnActivity.this);
                                serverArmed = false;
                                paintBar();
                                notice("Fingerprint approval is off on this phone." + told);
                            }
                        }).start();
                    }
                }).setNegativeButton("Cancel", null).show();
    }

    private boolean notificationsAllowed() {
        return Build.VERSION.SDK_INT < 33 || checkSelfPermission("android.permission.POST_NOTIFICATIONS") == PackageManager.PERMISSION_GRANTED;
    }

    private boolean askNotifications() throws InterruptedException {
        notifyQ.clear();
        authing = true;
        try {
            runOnUiThread(new Runnable() {
                public void run() {
                    requestPermissions(new String[] {"android.permission.POST_NOTIFICATIONS"}, REQ_NOTIFY);
                }
            });
            Boolean r = notifyQ.poll(120, TimeUnit.SECONDS);
            return r != null && r.booleanValue();
        } finally {
            authing = false;
        }
    }

    @Override
    public void onRequestPermissionsResult(int req, String[] perms, int[] grants) {
        super.onRequestPermissionsResult(req, perms, grants);
        if (req == REQ_NOTIFY) notifyQ.offer(grants.length > 0 && grants[0] == PackageManager.PERMISSION_GRANTED);
    }

    private boolean batteryRestricted() {
        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        return Build.VERSION.SDK_INT >= 23 && pm != null && !pm.isIgnoringBatteryOptimizations(getPackageName());
    }

    private void batteryDialog() {
        new AlertDialog.Builder(this).setTitle("Hear Yado One when the phone is idle").setMessage("Android puts apps to sleep to save battery, which can make a request from Yado One arrive late. To hear it as soon as it is sent, let Yado One VPN run without battery limits. Android asks you once. If you say no, requests still arrive, but may wait until the phone wakes up.")
                .setPositiveButton("Allow", new DialogInterface.OnClickListener() {
                    public void onClick(DialogInterface d, int w) {
                        try {
                            startActivity(new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:" + getPackageName())));
                        } catch (Exception e) {
                            try {
                                startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
                            } catch (Exception e2) {
                                Diag.log("could not open the battery settings: " + e2);
                            }
                        }
                    }
                }).setNegativeButton("Not now", null).show();
    }

    // ------------------------------------------------------------------------------------------------------------------------ the fingerprint lock
    private boolean deviceSecure() {
        KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
        return km != null && km.isDeviceSecure();
    }

    private boolean recentAuth() {
        return System.currentTimeMillis() - lastAuth < AUTH_FRESH;
    }

    private boolean authenticate() {
        KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
        final Intent i = km == null ? null : km.createConfirmDeviceCredentialIntent("Yado One", "Confirm it's you to open Yado One");
        if (i == null) {
            Diag.log("no screen lock to confirm with");
            return false;
        }
        authQ.clear();
        authing = true;
        boolean ok = false;
        try {
            runOnUiThread(new Runnable() {
                public void run() {
                    try {
                        startActivityForResult(i, REQ_AUTH);
                    } catch (Exception e) {
                        Diag.log("could not show the lock screen: " + e.getMessage());
                        authQ.offer(Boolean.FALSE);
                    }
                }
            });
            Boolean r = authQ.poll(120, TimeUnit.SECONDS);
            ok = r != null && r.booleanValue();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            authing = false;
        }
        if (ok) lastAuth = System.currentTimeMillis();
        Diag.log(ok ? "confirmed with the screen lock" : "not confirmed with the screen lock");
        return ok;
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == REQ_AUTH) authQ.offer(res == RESULT_OK ? Boolean.TRUE : Boolean.FALSE);
        if (req == REQ_VPN) vpnQ.offer(res == RESULT_OK ? Boolean.TRUE : Boolean.FALSE);
    }

    // ------------------------------------------------------------------------------------------------------------------------ lifecycle
    @Override
    protected void onResume() {
        super.onResume();
        paintBar();
        ui.removeCallbacks(barTick);
        ui.postDelayed(barTick, 5000);
        VpnState.touch();
        ui.removeCallbacks(toucher);
        ui.postDelayed(toucher, 2000);
        if (client == null) return;
        long now = System.currentTimeMillis();
        long away = pausedAt == 0 ? 0 : now - pausedAt;
        pausedAt = 0;
        if (authRequired && webShown && !busy && away > AWAY_LOCKS) {
            endFull();
            web.setVisibility(View.GONE);
            panel.setVisibility(View.VISIBLE);
            say("Locked. Confirm it's you to open Yado One.", DIM);
            lastAuth = 0;
            connect(false);
        } else {
            long age = now - lastSession;
            boolean tunnelGone = webShown && !VpnState.running;                    // it switched itself off while the app was away
            if (tunnelGone && !busy) {
                endFull();
                showPanel();                                                       // shows the steps again; the page is loaded afresh once the tunnel is up
                say("Connecting…", DIM);
            }
            if (!busy && (!webShown || tunnelGone || age > 4 * 60 * 1000)) connect(webShown && !tunnelGone);
        }
        ui.removeCallbacks(refresher);
        ui.postDelayed(refresher, 150000);
    }

    @Override
    protected void onPause() {
        ui.removeCallbacks(barTick);
        if (!authing) pausedAt = System.currentTimeMillis();
        ui.removeCallbacks(refresher);
        ui.removeCallbacks(toucher);
        super.onPause();
    }

    @Override
    protected void onStop() {
        if (isFinishing()) stopTunnel();                                          // left with Back: no reason to keep the tunnel for another two minutes
        super.onStop();
    }

    @Override
    public void onBackPressed() {
        if (fullView != null) endFull();
        else if (webShown && web.getVisibility() == View.VISIBLE && web.canGoBack()) web.goBack();
        else super.onBackPressed();
    }
}
