package org.vmos.admin;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import org.json.JSONArray;
import org.json.JSONObject;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.Uri;
import android.net.http.SslCertificate;
import android.net.http.SslError;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.SslErrorHandler;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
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
 * VMOS on the phone. It shows where it is in three steps (Tailscale app, Tailscale connection, VMOS), then opens the VMOS admin console in a web view.
 * The web view carries a pass that only this phone can get: it proves itself to the server with a key that lives in the Android keystore.
 * The administrator still signs in on the phone, the same way as at the computer.
 */
public class MainActivity extends Activity {
    private static final String TAILSCALE = "com.tailscale.ipn";
    private static final int BG = 0xFF0B0F19, PANEL = 0xFF151B2B, TEXT = 0xFFE8ECF6, DIM = 0xFF9AA6C4, GOOD = 0xFF6EE7A8, WARN = 0xFFFFC857, BAD = 0xFFFF7A8A, ACCENT = 0xFFFFC857;

    private SharedPreferences prefs;
    private JSONObject cfg = new JSONObject();
    private String pin = "";
    private KeystoreSig keys;
    private Client client;
    private Updater updater;                                // once a day, the first time the app connects: is there a newer app?

    private FrameLayout root;
    private ScrollView panel;
    private TextView note, diag;
    private final TextView[] rows = new TextView[3];
    private Button retry, tailscale, diagBtn, copy, forget;
    private WebView web;

    private volatile boolean busy;
    private boolean authRequired;                          // the fingerprint lock is on for this copy of the app
    private final LinkedBlockingQueue<Boolean> authQ = new LinkedBlockingQueue<Boolean>();
    private volatile boolean authing;                      // the phone's own lock screen is showing
    private volatile long lastAuth;                        // when the person last confirmed with fingerprint or screen lock
    private long pausedAt;                                 // when the app went out of sight (0 = in sight)
    private static final int REQ_AUTH = 41;
    private static final long AUTH_FRESH = 20000, AWAY_LOCKS = 30000, PASS_STALE = 10L * 3600 * 1000;
    private volatile boolean quiet;                        // a refresh of the pass while the page is showing: no flicker, no panel
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Runnable refresher = new Runnable() {
        public void run() {
            connect(true);                                   // a fresh pass every few minutes, so that a restarted server does not leave the page without one
            ui.postDelayed(this, 150000);
        }
    };
    private long lastSession, lastAuto;
    private String base = "";
    private volatile String lastToken = "";                // the pass from the last sign-in, so the "Check for updates" button can ask the server
    private boolean webShown;
    private volatile long lastTouch;                       // when a finger last touched the page: the clipboard is only handed over just after one
    private View fullView;                                  // the page's own full-screen view (the machine's screen), while it is shown
    private WebChromeClient.CustomViewCallback fullBack;
    private int barsBefore;

    // ------------------------------------------------------------------------------------------------------------------------ screen
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        prefs = getSharedPreferences("vmos", MODE_PRIVATE);
        build();
        try {
            cfg = new JSONObject(readAsset("vmos-enroll.json"));
            pin = cfg.optString("fp", "");
            Http.trustPublic(prefs.contains("public") ? prefs.getString("public", "") : cfg.optString("public", ""));   // the server's public name, if it has one: the only address that is not pinned
            authRequired = cfg.optBoolean("auth", false);
            keys = new KeystoreSig(authRequired);
            applySecure(prefs.contains("secure") ? prefs.getBoolean("secure", false) : cfg.optBoolean("secure", false));
            if (prefs.getString("install", "").length() == 0) prefs.edit().putString("install", cfg.optString("install", "")).apply();
            client = new Client(pin, keys);
            updater = new Updater(this, prefs, client, "tailscale");
            Diag.log("app started; " + (prefs.getString("device", "").length() > 0 ? "paired" : "not paired yet"));
        } catch (Exception e) {
            say("This copy of the app has no pairing information. Scan a new QR code from the APP page in Yado One to install it again.", BAD);
            Diag.log("no pairing information in the app: " + e.getMessage());
            return;
        }
        connect(false);
    }

    /** Screenshots, screen recording and the recent-apps picture are blocked only when the administrator asked for it in VMOS (APP page). The server says so at every sign-in. */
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
        col.addView(text("Yado One", 34, ACCENT, true));
        col.addView(text("Your encrypted machines, in your pocket", 15, DIM, false));
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundColor(PANEL);
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cp.topMargin = dp(26);
        card.setLayoutParams(cp);
        String[] names = {"Tailscale app", "Tailscale connection", "Yado One"};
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
        tailscale = button("Open Tailscale", new View.OnClickListener() {
            public void onClick(View v) {
                openTailscale();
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
                Toast.makeText(MainActivity.this, "Copied", Toast.LENGTH_SHORT).show();
            }
        });
        forget = button("Forget this pairing", new View.OnClickListener() {
            public void onClick(View v) {
                prefs.edit().remove("device").apply();
                if (keys != null) keys.erase();
                Diag.log("pairing forgotten on this phone");
                say("Forgotten. Remove this phone on the APP page in Yado One if it is still listed, then scan a new QR code and install the app again.", WARN);
                forget.setVisibility(View.GONE);
            }
        });
        copy.setVisibility(View.GONE);
        forget.setVisibility(View.GONE);
        diag = text("", 12, DIM, false);
        diag.setTypeface(Typeface.MONOSPACE);
        diag.setTextIsSelectable(true);
        diag.setVisibility(View.GONE);
        diag.setPadding(0, dp(12), 0, 0);
        col.addView(retry);
        col.addView(tailscale);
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
        ws.setUserAgentString(ws.getUserAgentString() + " VMOSApp/1");
        web.setOnTouchListener(new View.OnTouchListener() {
            @Override
            public boolean onTouch(View v, android.view.MotionEvent ev) {
                lastTouch = System.currentTimeMillis();
                return false;
            }
        });
        // The page's Paste key asks for the phone's clipboard, which a web view cannot read by itself. Only VMOS is ever shown in this web view, and the clipboard is handed
        // over only within a few seconds of a touch, so a page cannot read it in the background.
        web.addJavascriptInterface(new Object() {
            @JavascriptInterface
            public String clipboard() {
                if (System.currentTimeMillis() - lastTouch > 4000) return "";
                try {
                    ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    ClipData d = cm == null ? null : cm.getPrimaryClip();
                    if (d == null || d.getItemCount() == 0) return "";
                    CharSequence t = d.getItemAt(0).coerceToText(MainActivity.this);
                    return t == null ? "" : t.toString();
                } catch (Exception e) {
                    return "";
                }
            }

            // The console's APP page shows a "Check for updates" button when it is open inside this app; it calls this. The check runs on its own thread and, if a newer app is
            // ready, shows the usual "Update now / Later" question (Android still asks you to confirm the install). Only VMOS is ever loaded in this web view, so only VMOS can call it.
            @JavascriptInterface
            public void checkForUpdates() {
                if (updater != null && base.length() > 0) updater.checkNow(base, lastToken);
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
                return !(url.equals(base) || url.startsWith(base + "/") || url.startsWith(base + "?") || url.startsWith(base + "#"));   // nothing but VMOS is opened inside the app (https://yado.one.example.com is not VMOS)
            }

            @Override
            public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError e) {
                if (r.isForMainFrame()) {
                    Diag.log("page failed: " + e.getDescription());
                    showPanel();
                    say("The connection to Yado One dropped (" + e.getDescription() + "). Check Tailscale, then try again.", BAD);
                    long now = System.currentTimeMillis();
                    if (now - lastAuto > 15000) {                          // the phone may just have moved from Wi-Fi to 5G: look for the server again by itself, once
                        lastAuto = now;
                        connect(false);
                    }
                }
            }
        });
        // Without this the page's "Full screen" button cannot work in a web view. The page asks, and the screen is shown over everything with the status and navigation bars hidden.
        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onShowCustomView(View view, CustomViewCallback cb) {
                if (fullView != null) {
                    cb.onCustomViewHidden();
                    return;
                }
                fullView = view;
                fullBack = cb;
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
        setContentView(root);
    }

    /** Puts the page back after its full screen: the bars come back, the screen goes back into the page. Safe to call when there is no full screen. */
    private void endFull() {
        if (fullView == null) return;
        View v = fullView;
        WebChromeClient.CustomViewCallback cb = fullBack;
        fullView = null;
        fullBack = null;
        root.removeView(v);
        getWindow().getDecorView().setSystemUiVisibility(barsBefore);
        if (cb != null) cb.onCustomViewHidden();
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
    }

    // ------------------------------------------------------------------------------------------------------------------------ Tailscale
    private boolean tailscaleInstalled() {
        try {
            getPackageManager().getPackageInfo(TAILSCALE, 0);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private void openTailscale() {
        try {
            Intent i = getPackageManager().getLaunchIntentForPackage(TAILSCALE);
            if (i != null) {
                startActivity(i);
                return;
            }
        } catch (Exception e) {
            Diag.log("could not open Tailscale: " + e.getMessage());
        }
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("market://details?id=" + TAILSCALE)));
        } catch (ActivityNotFoundException e) {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://play.google.com/store/apps/details?id=" + TAILSCALE)));
        }
    }

    // ------------------------------------------------------------------------------------------------------------------------ the connection
    /** This phone's Tailscale addresses. Read two ways, because newer Android versions show an app fewer network interfaces: the interface list, and what Android knows about each network. */
    private List<String> localTailnet() {
        List<String> out = new ArrayList<String>(Addr.tailnetIps());
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            Network[] nets = cm == null ? null : cm.getAllNetworks();
            if (nets != null) {
                for (Network n : nets) {
                    LinkProperties lp = cm.getLinkProperties(n);
                    if (lp == null) continue;
                    for (LinkAddress la : lp.getLinkAddresses()) {
                        InetAddress a = la.getAddress();
                        String ip = a.getHostAddress();
                        if (a instanceof Inet4Address && Addr.isTailnet(ip) && !out.contains(ip)) out.add(ip);
                    }
                }
            }
        } catch (Exception e) {
            Diag.log("could not read the phone's networks: " + e.getMessage());
        }
        return out;
    }

    /** The addresses to try, best first. With Tailscale on: Tailscale, then the public name, then the home network. Without it: the public name, then the home network, then Tailscale. The home addresses come after the public name because they are the ones that time out when the phone is away. */
    private List<String> servers(boolean viaTailnet) {
        List<String> tail = new ArrayList<String>(), lan = new ArrayList<String>(), pub = new ArrayList<String>();
        try {
            JSONArray a = new JSONArray(prefs.getString("servers", cfg.optJSONArray("servers") == null ? "[]" : cfg.optJSONArray("servers").toString()));
            for (int i = 0; i < a.length(); i++) {
                JSONObject o = a.getJSONObject(i);
                String url = o.getString("url");
                String kind = o.optString("kind");
                if (kind.equals("public")) {
                    if (Http.isPublic(url)) pub.add(url);                      // only the exact name the app was made for, never another one the server might name later
                } else {
                    (kind.equals("tailnet") ? tail : lan).add(url);
                }
            }
        } catch (Exception e) {
            Diag.log("server list unreadable: " + e.getMessage());
        }
        List<String> out = new ArrayList<String>();
        if (viaTailnet) out.addAll(tail);
        out.addAll(pub);
        out.addAll(lan);
        if (!viaTailnet) out.addAll(tail);
        return out;
    }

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
                    fail("Something unexpected went wrong: " + t.getMessage(), true);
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

    private void fail(final String why, final boolean tsHint) {
        if (quiet) {                                                          // the page is showing: leave it be, it says for itself what is wrong
            Diag.log("refreshing the pass failed: " + why);
            return;
        }
        runOnUiThread(new Runnable() {
            public void run() {
                showPanel();
                say(why, BAD);
                tailscale.setVisibility(tsHint ? View.VISIBLE : View.GONE);
            }
        });
    }

    private void work() throws Exception {
        List<String> tail = localTailnet();
        boolean installed = tailscaleInstalled();
        step(0, installed ? "✓" : "•", installed ? GOOD : WARN, installed ? "Tailscale app: installed" : "Tailscale app: not installed");
        step(1, tail.isEmpty() ? "•" : "✓", tail.isEmpty() ? WARN : GOOD, tail.isEmpty() ? "Tailscale connection: off" : "Tailscale connection: on (" + tail.get(0) + ")");
        Diag.log("tailscale installed=" + installed + " addresses=" + tail);
        List<String> bases = servers(!tail.isEmpty());
        if (bases.isEmpty()) {
            fail("This app has no server address. Scan a new QR code from the APP page in Yado One.", false);
            return;
        }
        step(2, "…", WARN, "Yado One: looking for your server");
        if (authRequired && !deviceSecure()) {
            step(2, "✗", BAD, "Yado One: no screen lock");
            quiet = false;
            fail("Yado One keeps this phone's key behind a fingerprint or screen lock, and this phone has none. In Android Settings, under Security, add a fingerprint or a PIN, then tap Try again.", false);
            return;
        }
        String device = prefs.getString("device", "");
        if (device.length() == 0) {
            keys.matchSetting();
            String name = (Build.MANUFACTURER + " " + Build.MODEL).trim();
            Client.Result e = client.enroll(bases, cfg.optString("invite"), prefs.getString("install", ""), name, tail);
            if (!e.ok) {
                step(2, "✗", BAD, "Yado One: not paired");
                fail(e.reached ? "Yado One would not pair this phone: " + e.error : unreachable(installed, tail, e.error), !e.reached);
                return;
            }
            device = e.data.optString("device");
            prefs.edit().putString("device", device).apply();
            remember(e.data, e.base);
            Diag.log("paired as " + device);
        }
        if (authRequired && !recentAuth() && (!quiet || System.currentTimeMillis() - lastSession > PASS_STALE)) {
            step(2, "…", WARN, "Yado One: waiting for your fingerprint");
            if (!authenticate()) {
                step(2, "✗", BAD, "Yado One: locked");
                fail("Yado One is locked. Tap Try again, then confirm with your fingerprint or screen lock.", false);
                return;
            }
        }
        Client.Result s = client.session(servers(!tail.isEmpty()), device, tail);
        if (s.needAuth) {                                                       // the confirmation ran out before the key was used (a slow connection)
            if (quiet) {
                Diag.log("the pass was not refreshed: the key is locked");
                return;
            }
            step(2, "…", WARN, "Yado One: waiting for your fingerprint");
            if (authenticate()) s = client.session(servers(!tail.isEmpty()), device, tail);
            if (s.needAuth) {
                step(2, "✗", BAD, "Yado One: locked");
                fail("Yado One is locked. Tap Try again, then confirm with your fingerprint or screen lock.", false);
                return;
            }
        }
        if (s.keyGone) {
            quiet = false;
            step(2, "✗", BAD, "Yado One: key erased");
            runOnUiThread(new Runnable() {
                public void run() {
                    forget.setVisibility(View.VISIBLE);
                }
            });
            fail("Android erased this phone's key, which happens when the screen lock is removed or reset. Tap Forget this pairing, remove the phone on the APP page in Yado One, then scan a new QR code and install the app again.", false);
            return;
        }
        if (!s.ok) {
            step(2, "✗", BAD, "Yado One: could not sign in");
            boolean gone = s.reached && (s.data.optString("code").equals("unknown-device") || s.data.optString("code").equals("revoked"));
            if (gone) quiet = false;                                      // removed in VMOS: say so, even though a page is showing
            if (gone) runOnUiThread(new Runnable() {
                public void run() {
                    forget.setVisibility(View.VISIBLE);
                }
            });
            fail(s.reached ? s.error : unreachable(installed, tail, s.error), !s.reached);
            return;
        }
        remember(s.data, s.base);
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
        final String state = s.data.optString("state");
        lastSession = System.currentTimeMillis();
        step(2, "✓", GOOD, "Yado One: connected");
        if (updater != null) updater.check(where, token);
        runOnUiThread(new Runnable() {
            public void run() {
                String old = base;
                base = where;
                lastToken = token;
                CookieManager cm = CookieManager.getInstance();
                cm.setCookie(where, "vmos_dev=" + token + "; Path=/; Secure; HttpOnly");
                cm.flush();
                if (!webShown || !where.equals(old)) {                        // first time, or the way in changed (home Wi-Fi to Tailscale)
                    web.loadUrl(where + "/");
                    webShown = true;
                }
                panel.setVisibility(View.GONE);
                web.setVisibility(View.VISIBLE);
                forget.setVisibility(View.GONE);
                if (!quiet && state.equals("waiting-tailnet") && !Http.isPublic(where)) Toast.makeText(MainActivity.this, "Paired. Turn on Tailscale to use Yado One away from home.", Toast.LENGTH_LONG).show();
            }
        });
    }

    // ------------------------------------------------------------------------------------------------------------------------ the fingerprint lock
    private boolean deviceSecure() {
        KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
        return km != null && km.isDeviceSecure();
    }

    private boolean recentAuth() {
        return System.currentTimeMillis() - lastAuth < AUTH_FRESH;
    }

    /** Shows the phone's own lock screen (fingerprint where the phone offers it, otherwise PIN, pattern or password) and waits for the answer. Runs on the worker thread, never the screen thread. */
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
    }

    private String unreachable(boolean installed, List<String> tail, String detail) {
        if (!installed) return "Yado One can't be reached. Install the Tailscale app (tap the button), sign in with your Google or Apple account, and switch it on. At home you can also join your Wi-Fi. (" + detail + ")";
        if (tail.isEmpty()) return "Yado One can't be reached and Tailscale is off. Open Tailscale, sign in if it asks (Google or Apple), and switch it on, then come back and try again. (" + detail + ")";
        return "Tailscale is on, but this phone can't reach Yado One. Is the server on, and is Yado One access switched on in its APP page? (" + detail + ")";
    }

    private void remember(JSONObject d, String base) {
        JSONArray s = d.optJSONArray("servers");
        if (s != null && s.length() > 0) prefs.edit().putString("servers", s.toString()).apply();
        if (d.has("public") && !Http.isPublic(base)) {                    // the server may add (or take away) its public name, but only in an answer that came over the pinned connection
            String name = Http.publicName(d.optString("public", ""));
            prefs.edit().putString("public", name).apply();
            Http.trustPublic(name);
        }
    }

    // ------------------------------------------------------------------------------------------------------------------------ lifecycle
    @Override
    protected void onResume() {
        super.onResume();
        if (client == null) return;
        long now = System.currentTimeMillis();
        long away = pausedAt == 0 ? 0 : now - pausedAt;
        pausedAt = 0;
        if (authRequired && webShown && !busy && away > AWAY_LOCKS) {          // out of sight for a while: cover VMOS and ask again
            endFull();
            web.setVisibility(View.GONE);
            panel.setVisibility(View.VISIBLE);
            say("Locked. Confirm it's you to open Yado One.", DIM);
            lastAuth = 0;
            connect(false);
        } else {
            long age = now - lastSession;
            if (!busy && (!webShown || age > 4 * 60 * 1000)) connect(webShown);   // a fresh pass when coming back; the page keeps what it was showing
        }   // a fresh pass when coming back; the page keeps what it was showing
        ui.removeCallbacks(refresher);
        ui.postDelayed(refresher, 150000);
    }

    @Override
    protected void onPause() {
        if (!authing) pausedAt = System.currentTimeMillis();
        ui.removeCallbacks(refresher);
        super.onPause();
    }

    @Override
    public void onBackPressed() {
        if (fullView != null) endFull();                                   // back leaves the full screen first
        else if (webShown && web.getVisibility() == View.VISIBLE && web.canGoBack()) web.goBack();
        else super.onBackPressed();
    }
}
