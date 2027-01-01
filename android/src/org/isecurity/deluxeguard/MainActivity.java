package org.isecurity.deluxeguard;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.database.Cursor;
import android.graphics.Color;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.text.TextUtils;
import android.view.Gravity;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.Toast;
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
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends Activity {
    private static final int BG = 0xfff7f7f2;
    private static final int PANEL = 0xfffffff9;
    private static final int EDGE = 0xffd6dcd3;
    private static final int TEXT = 0xff1d2924;
    private static final int MUTED = 0xff4e5e54;
    private static final int GREEN = 0xff244639;
    private static final int SELECTED = 0xffe3ece2;
    private static final int ALERT = 0xff8d3026;
    private static final int PICK = 12;
    private static final String HISTORY_KEY = "records";
    private static final String DOWNLOAD_PAGE = "https://ibisgit.github.io/isecurity/download.html#android";
    private final ExecutorService worker = Executors.newFixedThreadPool(2);
    private final ScrollView[] pages = new ScrollView[3];
    private final Button[] tabs = new Button[3];
    private TextView scanStatus;
    private TextView networkStatus;
    private LinearLayout historyRows;
    private Button removeButton;
    private Button chooseButton;
    private Button pingButton;
    private FingerprintScanner scanner;
    private Uri selected;
    private String fingerprint;
    private String selectedName;
    private int scanGeneration;
    private int activePage;
    private Long previousPing;
    private String previousHost;

    @Override
    public void onCreate(Bundle saved) {
        super.onCreate(saved);
        Window window = getWindow();
        window.setStatusBarColor(BG);
        window.setNavigationBarColor(BG);
        window.getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        if (android.os.Build.VERSION.SDK_INT >= 29) window.setNavigationBarContrastEnforced(false);

        LinearLayout screen = column();
        screen.setBackgroundColor(BG);
        LinearLayout header = new LinearLayout(this);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(20), 0, dp(20), 0);
        ImageView mark = new ImageView(this);
        mark.setImageResource(getApplicationInfo().icon);
        LinearLayout.LayoutParams markParams = new LinearLayout.LayoutParams(dp(30), dp(30));
        markParams.rightMargin = dp(10);
        header.addView(mark, markParams);
        text(header, "Deluxe Guard", 18, TEXT, true);
        screen.addView(header, new LinearLayout.LayoutParams(-1, dp(58)));
        line(screen);

        FrameLayout body = new FrameLayout(this);
        screen.addView(body, new LinearLayout.LayoutParams(-1, 0, 1f));
        buildScan(page(body, 0));
        buildNetwork(page(body, 1));
        buildSettings(page(body, 2));
        line(screen);

        LinearLayout navigation = new LinearLayout(this);
        navigation.setPadding(dp(12), dp(6), dp(12), dp(7));
        navigation.setGravity(Gravity.CENTER_VERTICAL);
        String[] names = {"Scan", "Connection", "Settings"};
        for (int index = 0; index < tabs.length; index++) {
            final int destination = index;
            Button tab = control(names[index], false, () -> showPage(destination));
            tab.setTextSize(13);
            LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(0, dp(48), 1f);
            params.setMargins(dp(3), 0, dp(3), 0);
            navigation.addView(tab, params);
            tabs[index] = tab;
        }
        screen.addView(navigation, new LinearLayout.LayoutParams(-1, -2));
        setContentView(screen);
        showPage(saved == null ? 0 : saved.getInt("page"));
        renderHistory();

        try {
            scanner = new FingerprintScanner(getAssets().open("fingerprints.tsv"));
            if (saved == null) handleShare(getIntent());
        } catch (IOException error) {
            scanStatus.setVisibility(View.VISIBLE);
            scanStatus.setText("Threat fingerprints are unavailable.");
            chooseButton.setEnabled(false);
        }
    }

    private void buildScan(LinearLayout page) {
        heading(page, "Scan a file");
        description(page, "Check an APK or another file for known threats. Your files stay on this device.");
        gap(page, 18);
        LinearLayout scan = section(page);
        text(scan, "File scanner", 17, TEXT, true);
        description(scan, "Choose one file up to 128 MiB, or share an APK to Deluxe Guard.");
        chooseButton = button(scan, "Choose a file", true, this::pickFile);
        scanStatus = text(scan, "", 14, MUTED, false);
        scanStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        scanStatus.setVisibility(View.GONE);
        removeButton = button(scan, "Delete detected file", false, this::confirmDelete);
        removeButton.setVisibility(View.GONE);
        gap(page, 24);
        text(page, "Recent scans", 18, TEXT, true);
        gap(page, 6);
        historyRows = column();
        page.addView(historyRows);
    }

    private void buildNetwork(LinearLayout page) {
        heading(page, "Connection");
        LinearLayout network = section(page);
        text(network, "Latency test", 18, TEXT, true);
        description(network, "Measure five TCP connection times to port 443.");
        gap(network, 10);
        TextView label = text(network, "Host or IP address", 13, MUTED, true);
        EditText host = new EditText(this);
        host.setId(View.generateViewId());
        label.setLabelFor(host.getId());
        host.setSingleLine(true);
        host.setTextColor(TEXT);
        host.setTextSize(16);
        host.setBackgroundTintList(ColorStateList.valueOf(GREEN));
        host.setText("1.1.1.1");
        network.addView(host);
        pingButton = button(network, "Run latency test", true, () -> measure(host.getText().toString().trim()));
        networkStatus = text(network, "", 14, MUTED, false);
        networkStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        gap(page, 14);
        LinearLayout vpn = section(page);
        text(vpn, "VPN", 18, TEXT, true);
        description(vpn, "Manage a profile from your VPN provider in Android settings.");
        button(vpn, "Open VPN settings", false, this::vpnSettings);
    }

    private void buildSettings(LinearLayout page) {
        heading(page, "Settings");
        LinearLayout updates = section(page);
        text(updates, "App updates", 18, TEXT, true);
        try {
            String version = getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
            description(updates, "Installed version " + version);
        } catch (PackageManager.NameNotFoundException ignored) {
            description(updates, "Deluxe Guard for Android");
        }
        button(updates, "Get the latest APK", true, this::openDownloadPage);
        gap(page, 14);
        LinearLayout local = section(page);
        text(local, "Scan history", 18, TEXT, true);
        description(local, "Recent filenames and scan results are stored on this device.");
        button(local, "Clear scan history", false, () -> new AlertDialog.Builder(this)
            .setTitle("Clear scan history?")
            .setMessage("This clears the list of recent scans. Your files stay on your device.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Clear", (dialog, value) -> {
                preferences().edit().remove(HISTORY_KEY).apply();
                renderHistory();
                Toast.makeText(this, "Scan history cleared", Toast.LENGTH_SHORT).show();
            }).show());
    }

    private void openDownloadPage() {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(DOWNLOAD_PAGE)));
        } catch (ActivityNotFoundException error) {
            Toast.makeText(this, "Open ibisgit.github.io/isecurity in a browser.", Toast.LENGTH_LONG).show();
        }
    }

    private SharedPreferences preferences() {
        return getSharedPreferences("scan_history", MODE_PRIVATE);
    }

    private JSONArray readHistory() {
        try {
            return new JSONArray(preferences().getString(HISTORY_KEY, "[]"));
        } catch (JSONException error) {
            return new JSONArray();
        }
    }

    private void saveScan(String name, String match) {
        JSONArray previous = readHistory();
        JSONArray entries = new JSONArray();
        try {
            JSONObject entry = new JSONObject();
            entry.put("name", name);
            entry.put("match", match == null ? "" : match);
            entries.put(entry);
        } catch (JSONException error) {
            return;
        }
        for (int index = 0; index < Math.min(previous.length(), 11); index++) {
            JSONObject item = previous.optJSONObject(index);
            if (item != null) entries.put(item);
        }
        preferences().edit().putString(HISTORY_KEY, entries.toString()).apply();
        renderHistory();
    }

    private void renderHistory() {
        historyRows.removeAllViews();
        JSONArray entries = readHistory();
        if (entries.length() == 0) {
            text(historyRows, "No files scanned yet.", 14, MUTED, false);
            return;
        }
        for (int index = 0; index < entries.length(); index++) {
            JSONObject entry = entries.optJSONObject(index);
            if (entry == null) continue;
            line(historyRows);
            LinearLayout row = column();
            row.setPadding(0, dp(10), 0, dp(10));
            TextView name = text(row, entry.optString("name", "Selected file"), 14, TEXT, true);
            name.setMaxLines(1);
            name.setEllipsize(TextUtils.TruncateAt.END);
            String match = entry.optString("match");
            text(row, match.isEmpty() ? "No known match" : "Detected: " + match, 13,
                match.isEmpty() ? MUTED : ALERT, false);
            historyRows.addView(row);
        }
    }

    private void showPage(int index) {
        activePage = Math.max(0, Math.min(index, pages.length - 1));
        for (int i = 0; i < pages.length; i++) {
            boolean active = i == activePage;
            pages[i].setVisibility(active ? View.VISIBLE : View.GONE);
            tabs[i].setSelected(active);
            tabs[i].setTextColor(active ? GREEN : MUTED);
            tabs[i].setBackground(ripple(active ? SELECTED : BG, active ? SELECTED : BG));
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        state.putInt("page", activePage);
        super.onSaveInstanceState(state);
    }

    @Override
    public void onBackPressed() {
        if (activePage == 0) super.onBackPressed();
        else showPage(0);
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
        Object shared = intent.getParcelableExtra(Intent.EXTRA_STREAM);
        if (!(shared instanceof Uri)) return;
        Uri supplied = (Uri) shared;
        if ("content".equals(supplied.getScheme())) {
            showPage(0);
            scan(supplied);
        }
    }

    private void pickFile() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        try {
            startActivityForResult(intent, PICK);
        } catch (ActivityNotFoundException error) {
            scanStatus.setVisibility(View.VISIBLE);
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
        scanStatus.setVisibility(View.VISIBLE);
        scanStatus.setTextColor(MUTED);
        scanStatus.setText("Scanning…");
        worker.submit(() -> {
            try {
                String name = displayName(file);
                FingerprintScanner.Result result = scanner.scan(getContentResolver().openInputStream(file));
                boolean canDelete = result.match != null && supportsDelete(file);
                runOnUiThread(() -> {
                    if (generation != scanGeneration || isDestroyed()) return;
                    chooseButton.setEnabled(true);
                    saveScan(name, result.match);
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
        if (!DocumentsContract.isDocumentUri(this, file)
            || checkUriPermission(file, android.os.Process.myPid(), android.os.Process.myUid(),
                Intent.FLAG_GRANT_WRITE_URI_PERMISSION) != PackageManager.PERMISSION_GRANTED) return false;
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
                scanStatus.setTextColor(removed ? GREEN : ALERT);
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

    private LinearLayout page(FrameLayout body, int index) {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        LinearLayout content = column();
        content.setPadding(dp(20), dp(20), dp(20), dp(24));
        scroll.addView(content);
        pages[index] = scroll;
        body.addView(scroll, new FrameLayout.LayoutParams(-1, -1));
        return content;
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    private LinearLayout section(LinearLayout parent) {
        LinearLayout section = column();
        section.setPadding(dp(15), dp(13), dp(15), dp(14));
        section.setBackground(shape(PANEL, EDGE));
        parent.addView(section, new LinearLayout.LayoutParams(-1, -2));
        return section;
    }

    private void heading(LinearLayout parent, String label) {
        TextView title = text(parent, label, 29, TEXT, true);
        if (android.os.Build.VERSION.SDK_INT >= 28) title.setAccessibilityHeading(true);
        gap(parent, 4);
    }

    private void description(LinearLayout parent, String label) {
        TextView view = text(parent, label, 14, MUTED, false);
        view.setLineSpacing(dp(3), 1f);
    }

    private TextView text(LinearLayout parent, String label, int size, int color, boolean bold) {
        TextView view = new TextView(this);
        view.setText(label);
        view.setTextColor(color);
        view.setTextSize(size);
        if (bold) view.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        parent.addView(view);
        return view;
    }

    private Button control(String label, boolean primary, Runnable action) {
        Button view = new Button(this);
        view.setText(label);
        view.setAllCaps(false);
        int enabled = primary ? Color.WHITE : GREEN;
        view.setTextColor(new ColorStateList(new int[][]{{-android.R.attr.state_enabled}, {}},
            new int[]{0xffa0aaa3, enabled}));
        view.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        view.setTextSize(14);
        view.setPadding(dp(10), 0, dp(10), 0);
        view.setBackground(ripple(primary ? GREEN : PANEL, primary ? GREEN : EDGE));
        view.setOnClickListener(ignored -> action.run());
        return view;
    }

    private Button button(LinearLayout parent, String label, boolean primary, Runnable action) {
        Button view = control(label, primary, action);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, dp(48));
        params.topMargin = dp(11);
        params.bottomMargin = dp(5);
        parent.addView(view, params);
        return view;
    }

    private RippleDrawable ripple(int fill, int border) {
        return new RippleDrawable(ColorStateList.valueOf(0x30244639), shape(fill, border), null);
    }

    private GradientDrawable shape(int fill, int border) {
        GradientDrawable background = new GradientDrawable();
        background.setColor(fill);
        background.setCornerRadius(dp(6));
        background.setStroke(dp(1), border);
        return background;
    }

    private void line(LinearLayout parent) {
        View line = new View(this);
        line.setBackgroundColor(EDGE);
        parent.addView(line, new LinearLayout.LayoutParams(-1, dp(1)));
    }

    private void gap(LinearLayout parent, int height) {
        parent.addView(new View(this), new LinearLayout.LayoutParams(1, dp(height)));
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
