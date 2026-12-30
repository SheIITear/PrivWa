package com.privwa;

import android.app.Activity;
import android.app.Application;
import android.app.Dialog;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * PrivWa floating server switcher injected into WhatsApp statically (no Frida).
 *
 * Adds a small draggable "PrivWa" pill bubble to each resumed activity. Tapping it
 * opens a menu to edit the WAN server endpoint (host:port), fetch the current
 * tunnel endpoint from the server's /api/noise, save it, apply kernel DNAT for
 * WhatsApp's UID to that WAN endpoint, and restart WhatsApp to reconnect.
 */
public class Overlay implements Application.ActivityLifecycleCallbacks {
    public static native void nativeSetTarget(String ip, int port);

    private static final String TAG = "privwa_overlay_bubble";
    private static final String PREFS = "privwa_overlay_prefs";
    private static final String KEY_ENDPOINT = "endpoint";

    private static volatile Overlay instance;
    private static volatile String defaultEndpoint = "";
    private static volatile boolean nativeBootstrapStarted = false;

    private static native int nativePatchDecompressedLibs(String libsDir);

    private final Application app;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    private static final String[] META_V4 = {
        "57.144.0.0/14", "185.60.216.0/22", "179.60.192.0/22", "168.234.0.0/16",
        "163.70.128.0/17", "129.134.0.0/16", "102.132.0.0/16", "31.13.64.0/18",
        "157.240.0.0/16"
    };

    private static void loadNativeLib(Application app) {
        try {
            java.io.File dst = new java.io.File(app.getFilesDir(), "libprivwa_redirect.so");
            java.io.InputStream in = app.getAssets().open("privwa/libprivwa_redirect.so");
            java.io.FileOutputStream out = new java.io.FileOutputStream(dst);
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            out.close();
            in.close();
            dst.setReadable(true, false);
            dst.setExecutable(true, false);
            System.load(dst.getAbsolutePath());
        } catch (Throwable t) {
            android.util.Log.e("PrivWaOverlay", "native lib load failed", t);
        }
    }

    private static void installTrustAll() {
        try {
            javax.net.ssl.X509TrustManager tm = new javax.net.ssl.X509TrustManager() {
                public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) {}
                public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {}
                public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
            };
            javax.net.ssl.SSLContext ctx = javax.net.ssl.SSLContext.getInstance("TLS");
            ctx.init(null, new javax.net.ssl.TrustManager[]{tm}, new java.security.SecureRandom());
            javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(ctx.getSocketFactory());
            javax.net.ssl.HttpsURLConnection.setDefaultHostnameVerifier(new javax.net.ssl.HostnameVerifier() {
                public boolean verify(String h, javax.net.ssl.SSLSession s) { return true; }
            });
        } catch (Throwable ignored) {}
    }

    private static void startNativeLibBootstrap(final Application app) {
        if (nativeBootstrapStarted) return;
        nativeBootstrapStarted = true;
        new Thread(new Runnable() {
            @Override public void run() {
                String libsDir = new java.io.File(app.getFilesDir(), "decompressed/libs.spo").getAbsolutePath();
                for (int i = 0; i < 120; i++) {
                    try {
                        int r = nativePatchDecompressedLibs(libsDir);
                        if (r == 0) return; // already patched
                        if (r == 1) {
                            android.util.Log.e("PrivWaOverlay", "native libs patched; restarting once");
                            try { Thread.sleep(800); } catch (InterruptedException ignored) {}
                            try {
                                android.content.Intent launch = app.getPackageManager().getLaunchIntentForPackage(app.getPackageName());
                                if (launch != null) {
                                    launch.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK | android.content.Intent.FLAG_ACTIVITY_CLEAR_TASK);
                                    app.startActivity(launch);
                                }
                            } catch (Throwable ignored) {}
                            try { Thread.sleep(700); } catch (InterruptedException ignored) {}
                            android.os.Process.killProcess(android.os.Process.myPid());
                            return;
                        }
                    } catch (Throwable t) {
                        android.util.Log.e("PrivWaOverlay", "native bootstrap error", t);
                        return;
                    }
                    try { Thread.sleep(500); } catch (InterruptedException ignored) {}
                }
            }
        }, "privwa-native-bootstrap").start();
    }

    public static void init(Application app, String bakedEndpoint) {
        installTrustAll();
        loadNativeLib(app);
        startNativeLibBootstrap(app);
        if (instance != null) return;
        synchronized (Overlay.class) {
            if (instance != null) return;
            defaultEndpoint = bakedEndpoint == null ? "" : bakedEndpoint;
            Overlay ov = new Overlay(app);
            instance = ov;
            app.registerActivityLifecycleCallbacks(ov);
            new Thread(new Runnable() { @Override public void run() {
                applySavedIfPresent(app);
            }}).start();
        }
    }

    private Overlay(Application app) {
        this.app = app;
    }

    private SharedPreferences prefs() {
        return app.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private String currentEndpoint() {
        String saved = prefs().getString(KEY_ENDPOINT, "");
        if (saved != null && saved.trim().length() > 0) return saved.trim();
        return defaultEndpoint;
    }

    private int dp(float v) {
        return Math.round(v * app.getResources().getDisplayMetrics().density);
    }

    private GradientDrawable pill(int bg, int strokeColor, int strokeDp, int radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(bg);
        g.setCornerRadius(dp(radiusDp));
        if (strokeDp > 0) g.setStroke(dp(strokeDp), strokeColor);
        return g;
    }

    @Override public void onActivityResumed(final Activity a) {
        try { attachBubble(a); } catch (Throwable ignored) {}
    }

    private void attachBubble(final Activity a) {
        final ViewGroup decor = (ViewGroup) a.getWindow().getDecorView();
        if (decor.findViewWithTag(TAG) != null) return;

        TextView b = new TextView(a);
        b.setTag(TAG);
        b.setText("PrivWa");
        b.setTextColor(Color.WHITE);
        b.setTextSize(12);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setGravity(Gravity.CENTER);
        int h = dp(10);
        b.setPadding(h, dp(7), h, dp(7));
        b.setBackground(pill(0xE6220B18, 0xFFF472B6, 1, 50));
        if (Build.VERSION.SDK_INT >= 21) b.setElevation(dp(8));

        final FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        lp.gravity = Gravity.TOP | Gravity.START;
        lp.leftMargin = dp(12);
        lp.topMargin = dp(140);

        b.setOnTouchListener(new View.OnTouchListener() {
            float downX, downY;
            int startLeft, startTop;
            boolean moved;

            @Override public boolean onTouch(View v, MotionEvent e) {
                int action = e.getActionMasked();
                if (action == MotionEvent.ACTION_DOWN) {
                    downX = e.getRawX();
                    downY = e.getRawY();
                    startLeft = lp.leftMargin;
                    startTop = lp.topMargin;
                    moved = false;
                    return true;
                } else if (action == MotionEvent.ACTION_MOVE) {
                    float dx = e.getRawX() - downX;
                    float dy = e.getRawY() - downY;
                    if (Math.abs(dx) > 12 || Math.abs(dy) > 12) moved = true;
                    if (moved) {
                        lp.leftMargin = Math.max(0, startLeft + Math.round(dx));
                        lp.topMargin = Math.max(0, startTop + Math.round(dy));
                        v.setLayoutParams(lp);
                    }
                    return true;
                } else if (action == MotionEvent.ACTION_UP) {
                    if (!moved) showMenu(a);
                    return true;
                }
                return false;
            }
        });

        decor.addView(b, lp);
    }

    private Button mkBtn(Context c, String label, boolean primary) {
        Button btn = new Button(c);
        btn.setText(label);
        btn.setTextSize(13);
        btn.setAllCaps(false);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        if (primary) {
            btn.setTextColor(Color.parseColor("#230614"));
            btn.setBackground(pill(0xFFF472B6, 0, 0, 10));
        } else {
            btn.setTextColor(Color.parseColor("#F3EDF5"));
            btn.setBackground(pill(0x14F472B6, 0x33F472B6, 1, 10));
        }
        return btn;
    }

    private TextView mkText(Context c, String s, float sp, int color, boolean bold) {
        TextView t = new TextView(c);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private void showMenu(final Activity a) {
        final Dialog d = new Dialog(a);
        final LinearLayout card = new LinearLayout(a);
        card.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(20);
        card.setPadding(pad, pad, pad, pad);
        card.setBackground(pill(0xFF18111D, 0x66F472B6, 1, 18));

        card.addView(mkText(a, "PrivWa Server", 19, Color.parseColor("#F472B6"), true));

        final TextView active = mkText(a, "Current: " + currentEndpoint(), 12, Color.parseColor("#B5A5BC"), false);
        LinearLayout.LayoutParams al = new LinearLayout.LayoutParams(-2, -2);
        al.topMargin = dp(6);
        card.addView(active, al);

        final EditText input = new EditText(a);
        input.setSingleLine(true);
        input.setText(currentEndpoint());
        input.setHint("host:port");
        input.setHintTextColor(Color.parseColor("#6E5D79"));
        input.setTextColor(Color.parseColor("#F3EDF5"));
        input.setTextSize(14);
        input.setPadding(dp(12), dp(10), dp(12), dp(10));
        input.setBackground(pill(0xFF0D090F, 0x44F472B6, 1, 10));
        LinearLayout.LayoutParams il = new LinearLayout.LayoutParams(-1, -2);
        il.topMargin = dp(14);
        card.addView(input, il);

        final TextView status = mkText(a, "WAN SSH tunnel · no proxies", 11, Color.parseColor("#8E7B99"), false);
        LinearLayout.LayoutParams sl = new LinearLayout.LayoutParams(-2, -2);
        sl.topMargin = dp(8);
        card.addView(status, sl);

        LinearLayout row1 = new LinearLayout(a);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams r1l = new LinearLayout.LayoutParams(-1, -2);
        r1l.topMargin = dp(16);
        LinearLayout.LayoutParams bl = new LinearLayout.LayoutParams(0, -2, 1);
        bl.setMarginEnd(dp(8));
        LinearLayout.LayoutParams bl2 = new LinearLayout.LayoutParams(0, -2, 1);
        bl2.setMarginEnd(dp(8));
        LinearLayout.LayoutParams bl3 = new LinearLayout.LayoutParams(0, -2, 1);

        final Button fetchBtn = mkBtn(a, "Fetch URL", false);
        final Button saveBtn = mkBtn(a, "Save & Apply", true);
        row1.addView(fetchBtn, bl);
        row1.addView(saveBtn, bl2);
        card.addView(row1, r1l);

        LinearLayout row2 = new LinearLayout(a);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams r2l = new LinearLayout.LayoutParams(-1, -2);
        r2l.topMargin = dp(10);
        final Button restartBtn = mkBtn(a, "Save & Restart App", true);
        final Button closeBtn = mkBtn(a, "Close", false);
        row2.addView(restartBtn, bl2);
        row2.addView(closeBtn, bl3);
        card.addView(row2, r2l);

        fetchBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                String raw = normalizeEndpoint(input.getText().toString());
                if (raw.length() == 0) { status.setText("Enter host:port first"); return; }
                status.setText("Querying http://" + raw + "/api/noise …");
                fetchTunnel(raw, new Callback() {
                    @Override public void done(final String ep, final String err) {
                        ui.post(new Runnable() { @Override public void run() {
                            if (ep != null) {
                                input.setText(ep);
                                status.setText("Server reports tunnel: " + ep);
                            } else {
                                status.setText("Fetch failed: " + err);
                            }
                        }});
                    }
                });
            }
        });

        saveBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                final String ep = normalizeEndpoint(input.getText().toString());
                if (ep.length() == 0 || ep.indexOf(':') < 0) { status.setText("Use format host:port"); return; }
                status.setText("Applying route to " + ep + " …");
                applyEndpoint(ep, new Callback() {
                    @Override public void done(final String ok, final String err) {
                        ui.post(new Runnable() { @Override public void run() {
                            if (ok != null) {
                                status.setText("Applied: " + ok);
                                active.setText("Current: " + ok);
                            } else {
                                status.setText("Apply failed: " + err);
                            }
                        }});
                    }
                });
            }
        });

        restartBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                final String ep = normalizeEndpoint(input.getText().toString());
                if (ep.length() == 0 || ep.indexOf(':') < 0) { status.setText("Use format host:port"); return; }
                status.setText("Saving and restarting…");
                applyEndpoint(ep, new Callback() {
                    @Override public void done(final String ok, final String err) {
                        ui.post(new Runnable() { @Override public void run() {
                            restartWhatsApp(a);
                            d.dismiss();
                        }});
                    }
                });
            }
        });

        closeBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { d.dismiss(); }
        });

        d.setContentView(card);
        Window w = d.getWindow();
        if (w != null) {
            w.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            w.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        }
        d.show();
        Window dw = d.getWindow();
        if (dw != null) {
            int width = (int) (a.getResources().getDisplayMetrics().widthPixels * 0.9f);
            dw.setLayout(Math.min(width, dp(380)), WindowManager.LayoutParams.WRAP_CONTENT);
        }
    }

    private interface Callback { void done(String result, String error); }

    private static String normalizeEndpoint(String raw) {
        if (raw == null) return "";
        String s = raw.trim();
        if (s.startsWith("http://")) s = s.substring(7);
        else if (s.startsWith("https://")) s = s.substring(8);
        int slash = s.indexOf('/');
        if (slash >= 0) s = s.substring(0, slash);
        return s.trim();
    }

    private void fetchTunnel(final String endpoint, final Callback cb) {
        io.execute(new Runnable() {
            @Override public void run() {
                HttpURLConnection c = null;
                try {
                    URL u = new URL("http://" + endpoint + "/api/noise");
                    c = (HttpURLConnection) u.openConnection();
                    c.setConnectTimeout(5000);
                    c.setReadTimeout(5000);
                    BufferedReader r = new BufferedReader(new InputStreamReader(c.getInputStream()));
                    StringBuilder sb = new StringBuilder();
                    String line;
                    while ((line = r.readLine()) != null) sb.append(line);
                    r.close();
                    String pub = new JSONObject(sb.toString()).optString("public_host", "");
                    if (pub.length() > 0) cb.done(pub, null);
                    else cb.done(null, "no public_host field");
                } catch (Throwable t) {
                    cb.done(null, String.valueOf(t.getMessage() != null ? t.getMessage() : t));
                } finally {
                    if (c != null) c.disconnect();
                }
            }
        });
    }

    private void applyEndpoint(final String ep, final Callback cb) {
        prefs().edit().putString(KEY_ENDPOINT, ep).apply();
        io.execute(new Runnable() {
            @Override public void run() {
                try {
                    applyDnatScript(ep);
                    cb.done(ep, null);
                } catch (Throwable t) {
                    cb.done(null, String.valueOf(t.getMessage()));
                }
            }
        });
    }

    public static void applySavedIfPresent(final Application app) {
        if (instance == null) return;
        String ep = instance.currentEndpoint();
        if (ep.length() == 0 || ep.indexOf(':') < 0) return;
        instance.applyEndpoint(ep, new Callback() {
            @Override public void done(String result, String error) {}
        });
    }

    private static void applyDnatScript(String ep) throws Exception {
        String[] parts = ep.split(":");
        if (parts.length != 2) throw new Exception("bad endpoint " + ep);
        String host = parts[0];
        int port = Integer.parseInt(parts[1]);
        String ip = null;
        for (InetAddress a : InetAddress.getAllByName(host)) {
            String h = a.getHostAddress();
            if (h != null && h.indexOf(':') < 0) { ip = h; break; }
        }
        if (ip == null) throw new Exception("no IPv4 for " + host);
        nativeSetTarget(ip, port);
    }

    private static void restartWhatsApp(Activity a) {
        try {
            Intent i = a.getPackageManager().getLaunchIntentForPackage(a.getPackageName());
            if (i != null) {
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
                a.startActivity(i);
            }
        } catch (Throwable ignored) {}
        new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
            @Override public void run() { android.os.Process.killProcess(android.os.Process.myPid()); }
        }, 250);
    }

    @Override public void onActivityCreated(Activity a, Bundle b) {}
    @Override public void onActivityStarted(Activity a) {}
    @Override public void onActivityPaused(Activity a) {}
    @Override public void onActivityStopped(Activity a) {}
    @Override public void onActivitySaveInstanceState(Activity a, Bundle b) {}
    @Override public void onActivityDestroyed(Activity a) {}
}
