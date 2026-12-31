package org.isecurity.deluxeguard;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.view.View;
import android.view.Window;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends Activity {
    private static final int BG = 0xff0b1118;
    private static final int PANEL = 0xff141f2a;
    private static final int EDGE = 0xff2a3c4b;
    private static final int TEXT = 0xffeef5fa;
    private static final int MUTED = 0xffaabac9;
    private static final int MINT = 0xff54e5a5;
    private static final int ALERT = 0xffffc992;
    private static final int PICK = 12;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private LinearLayout content;
    private TextView scanStatus;
    private TextView networkStatus;
    private Button removeButton;
    private Button chooseButton;
    private Button pingButton;
    private FingerprintScanner scanner;
    private Uri selected;
    private String fingerprint;
    private String selectedName;
    private int scanGeneration;
    private Long previousPing;
    private String previousHost;

    @Override
    public void onCreate(Bundle saved) {
        super.onCreate(saved);
        Window window = getWindow();
        window.setStatusBarColor(BG);
        window.setNavigationBarColor(BG);
        if (android.os.Build.VERSION.SDK_INT >= 29) window.setNavigationBarContrastEnforced(false);
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(BG);
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20), dp(22), dp(20), dp(24));
        scroll.addView(content);
        setContentView(scroll);

        text(content, "DELUXE GUARD", 12, MINT, true);
        text(content, "Malware Scanner", 32, TEXT, true);
        gap(content, 6);
        text(content, "Check an APK or downloaded file on this device before opening it.", 15, MUTED, false);
        gap(content, 19);

        LinearLayout scan = panel();
        text(scan, "Scan a file", 20, TEXT, true);
        text(scan, "Checks known threat fingerprints. Up to 128 MiB per file.", 14, MUTED, false);
        gap(scan, 10);
        chooseButton = button(scan, "Choose a file", true, this::pickFile);
        scanStatus = text(scan, "No scan results yet.", 14, MUTED, false);
        removeButton = button(scan, "Delete detected file", false, this::confirmDelete);
        removeButton.setVisibility(View.GONE);

        LinearLayout network = panel();
        text(network, "Ping Booster", 20, TEXT, true);
        text(network, "Measure connection time to port 443.", 14, MUTED, false);
        EditText host = new EditText(this);
        host.setSingleLine(true);
        host.setTextColor(TEXT);
        host.setText("1.1.1.1");
        host.setContentDescription("Host for latency test");
        network.addView(host);
        pingButton = button(network, "Run latency test", false, () -> measure(host.getText().toString().trim()));
        networkStatus = text(network, "Run a baseline and compare it after a network change.", 14, MUTED, false);

        LinearLayout vpn = panel();
        text(vpn, "Secure VPN", 20, TEXT, true);
        text(vpn, "Manage a VPN profile from your provider in Android settings.", 14, MUTED, false);
        button(vpn, "Open VPN settings", false, this::vpnSettings);
        try {
            scanner = new FingerprintScanner(getAssets().open("fingerprints.tsv"));
            handleShare(getIntent());
        } catch (IOException error) {
            scanStatus.setText("Threat fingerprint database unavailable.");
            chooseButton.setEnabled(false);
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleShare(intent);
    }

    @Override
    protected void onDestroy() {
        scanGeneration++;
        worker.shutdownNow();
        super.onDestroy();
    }

    private void handleShare(Intent intent) {
        if (scanner == null || intent == null || !Intent.ACTION_SEND.equals(intent.getAction())) return;
        Uri supplied = intent.getParcelableExtra(Intent.EXTRA_STREAM);
        if (supplied != null && "content".equals(supplied.getScheme())) scan(supplied);
    }

    private void pickFile() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        try {
            startActivityForResult(intent, PICK);
        } catch (ActivityNotFoundException error) {
            scanStatus.setText("The Android file picker is unavailable.");
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent intent) {
        super.onActivityResult(request, result, intent);
        if (request == PICK && result == RESULT_OK && intent != null && intent.getData() != null) scan(intent.getData());
    }

    private void scan(Uri file) {
        int generation = ++scanGeneration;
        selected = null;
        fingerprint = null;
        removeButton.setVisibility(View.GONE);
        chooseButton.setEnabled(false);
        scanStatus.setTextColor(MUTED);
        scanStatus.setText("Scanning locally…");
        worker.submit(() -> {
            try {
                String name = displayName(file);
                FingerprintScanner.Result result = scanner.scan(getContentResolver().openInputStream(file));
                boolean canDelete = result.match != null && supportsDelete(file);
                runOnUiThread(() -> {
                    if (generation != scanGeneration || isDestroyed()) return;
                    chooseButton.setEnabled(true);
                    if (result.match == null) {
                        scanStatus.setText(name + "\nNo known fingerprint match.");
                    } else {
                        selected = file;
                        fingerprint = result.fingerprint;
                        selectedName = name;
                        scanStatus.setTextColor(ALERT);
                        scanStatus.setText(name + "\nDetected: " + result.match +
                            (canDelete ? "" : "\nSelect this file in the picker to check removal access."));
                        if (canDelete) removeButton.setVisibility(View.VISIBLE);
                    }
                });
            } catch (IOException | RuntimeException error) {
                runOnUiThread(() -> {
                    if (generation != scanGeneration || isDestroyed()) return;
                    chooseButton.setEnabled(true);
                    scanStatus.setText("Could not scan this file. " + error.getMessage());
                });
            }
        });
    }

    private String displayName(Uri file) {
        try (Cursor cursor = getContentResolver().query(file, new String[] {OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst() && !cursor.isNull(0)) return cursor.getString(0);
        } catch (RuntimeException ignored) {
            // The provider can omit optional file metadata.
        }
        return "Selected file";
    }

    private boolean supportsDelete(Uri file) {
        if (!DocumentsContract.isDocumentUri(this, file)) return false;
        try (Cursor cursor = getContentResolver().query(file, new String[] {DocumentsContract.Document.COLUMN_FLAGS}, null, null, null)) {
            return cursor != null && cursor.moveToFirst() &&
                (cursor.getInt(0) & DocumentsContract.Document.FLAG_SUPPORTS_DELETE) != 0;
        } catch (RuntimeException error) {
            return false;
        }
    }

    private void confirmDelete() {
        if (selected == null || fingerprint == null) return;
        Uri file = selected;
        String original = fingerprint;
        String name = selectedName;
        new AlertDialog.Builder(this).setTitle("Delete detected file?")
            .setMessage("Deluxe Guard will check the file again before deleting " + name + ".")
            .setNegativeButton("Cancel", null).setPositiveButton("Delete", (dialog, value) -> delete(file, original))
            .show();
    }

    private void delete(Uri file, String expected) {
        removeButton.setEnabled(false);
        chooseButton.setEnabled(false);
        worker.submit(() -> {
            String result;
            boolean deleted = false;
            try {
                FingerprintScanner.Result current = scanner.scan(getContentResolver().openInputStream(file));
                if (!expected.equals(current.fingerprint)) throw new IOException("The file changed after scanning.");
                deleted = DocumentsContract.deleteDocument(getContentResolver(), file);
                result = deleted ? "Detected file deleted." : "This file provider declined removal.";
            } catch (IOException | RuntimeException error) {
                result = "Could not delete the file. " + error.getMessage();
            }
            final String message = result;
            final boolean removed = deleted;
            runOnUiThread(() -> {
                if (isDestroyed()) return;
                chooseButton.setEnabled(true);
                removeButton.setEnabled(true);
                if (removed) {
                    removeButton.setVisibility(View.GONE);
                    selected = null;
                    fingerprint = null;
                }
                scanStatus.setTextColor(removed ? MINT : ALERT);
                scanStatus.setText(message);
            });
        });
    }

    private void measure(String host) {
        if (!host.matches("[A-Za-z0-9.:-]{1,253}")) {
            networkStatus.setText("Enter a host name or IP address.");
            return;
        }
        pingButton.setEnabled(false);
        networkStatus.setText("Measuring…");
        worker.submit(() -> {
            ArrayList<Long> samples = new ArrayList<>();
            for (int index = 0; index < 5 && !Thread.currentThread().isInterrupted(); index++) {
                try (Socket socket = new Socket()) {
                    InetSocketAddress address = new InetSocketAddress(host, 443);
                    long start = System.nanoTime();
                    socket.connect(address, 2200);
                    samples.add(Math.round((System.nanoTime() - start) / 1_000_000.0));
                } catch (IOException ignored) {
                    // Unanswered probes do not contribute to the median.
                }
            }
            Collections.sort(samples);
            runOnUiThread(() -> {
                if (isDestroyed()) return;
                pingButton.setEnabled(true);
                if (samples.isEmpty()) {
                    networkStatus.setText("No replies on port 443.");
                    return;
                }
                int midpoint = samples.size() / 2;
                long median = samples.size() % 2 == 1 ? samples.get(midpoint)
                    : (samples.get(midpoint - 1) + samples.get(midpoint)) / 2;
                String previous = host.equals(previousHost) && previousPing != null ? " · Previous " + previousPing + " ms" : "";
                networkStatus.setText(median + " ms median · " + samples.size() + "/5 replies" + previous);
                previousHost = host;
                previousPing = median;
            });
        });
    }

    private void vpnSettings() {
        try {
            startActivity(new Intent(Settings.ACTION_VPN_SETTINGS));
        } catch (ActivityNotFoundException error) {
            startActivity(new Intent(Settings.ACTION_SETTINGS));
        }
    }

    private LinearLayout panel() {
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(16), dp(14), dp(16), dp(14));
        panel.setBackground(shape(PANEL, EDGE));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.bottomMargin = dp(12);
        content.addView(panel, params);
        return panel;
    }

    private TextView text(LinearLayout parent, String label, int size, int color, boolean bold) {
        TextView view = new TextView(this);
        view.setText(label);
        view.setTextColor(color);
        view.setTextSize(size);
        if (bold) view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        parent.addView(view);
        return view;
    }

    private Button button(LinearLayout parent, String label, boolean primary, Runnable action) {
        Button view = new Button(this);
        view.setText(label);
        view.setAllCaps(false);
        view.setTextColor(primary ? 0xff082218 : TEXT);
        view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        view.setPadding(dp(13), 0, dp(13), 0);
        view.setBackground(new RippleDrawable(ColorStateList.valueOf(0x3375deb0),
            shape(primary ? MINT : EDGE, primary ? MINT : EDGE), null));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-2, dp(45));
        params.topMargin = dp(8);
        params.bottomMargin = dp(7);
        parent.addView(view, params);
        view.setOnClickListener(ignored -> action.run());
        return view;
    }

    private GradientDrawable shape(int fill, int border) {
        GradientDrawable background = new GradientDrawable();
        background.setColor(fill);
        background.setCornerRadius(dp(12));
        background.setStroke(dp(1), border);
        return background;
    }

    private void gap(LinearLayout parent, int height) {
        parent.addView(new View(this), new LinearLayout.LayoutParams(1, dp(height)));
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
