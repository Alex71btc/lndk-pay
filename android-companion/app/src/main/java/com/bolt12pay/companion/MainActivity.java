package com.bolt12pay.companion;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.unifiedpush.android.connector.UnifiedPush;
import org.json.JSONObject;

import static org.unifiedpush.android.connector.ConstantsKt.INSTANCE_DEFAULT;

public final class MainActivity extends Activity {
    private static final int NOTIFICATION_PERMISSION_REQUEST = 71;
    private static final int PAIRING_SCAN_REQUEST = 72;
    private ServerSettings serverSettings;
    private PushSettings pushSettings;
    private boolean pairingUiRequested = false;
    private boolean appResumed = false;
    private boolean autoBrowserHandoff = false;
    private long browserHandoffDeadline = 0L;
    private AlertDialog endpointDialog;
    private boolean pairingScannerOpen;

    private final Handler browserHandoffHandler =
            new Handler(Looper.getMainLooper());

    private final Runnable browserHandoffPoll = new Runnable() {
        @Override
        public void run() {
            if (!appResumed || !autoBrowserHandoff) return;

            if (pushSettings.isBrowserPairing()
                    && pushSettings.hasPendingBrowserAction()) {
                autoBrowserHandoff = false;
                openBrowserAction();
                return;
            }

            if (SystemClock.uptimeMillis() >= browserHandoffDeadline) {
                autoBrowserHandoff = false;
                return;
            }

            browserHandoffHandler.postDelayed(this, 400L);
        }
    };

    private void scheduleAutoBrowserHandoff() {
        browserHandoffHandler.removeCallbacks(browserHandoffPoll);
        if (appResumed && autoBrowserHandoff) {
            browserHandoffHandler.postDelayed(browserHandoffPoll, 400L);
        }
    }
    private String pendingTarget;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        serverSettings = new ServerSettings(this);
        pushSettings = new PushSettings(this);
        pushSettings.connection(serverSettings.load());
        handleIntent(getIntent());
    }

    @Override
    protected void onResume() {
        super.onResume();
        appResumed = true;
        PushApi.reportClient(this);
        if (pairingUiRequested && serverSettings != null) {
            String url = serverSettings.load();
            showSettingsScreen(url == null ? "" : url);
        }
        scheduleAutoBrowserHandoff();
    }

    @Override
    protected void onPause() {
        appResumed = false;
        browserHandoffHandler.removeCallbacks(browserHandoffPoll);
        super.onPause();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIntent(intent);
    }

    @Override protected void onActivityResult(int requestCode,int resultCode,Intent data) {
        super.onActivityResult(requestCode,resultCode,data);
        if (requestCode!=PAIRING_SCAN_REQUEST) return;
        pairingScannerOpen=false;
        if (resultCode!=RESULT_OK || data==null) return;
        String content=data.getStringExtra(PairingScannerActivity.EXTRA_PAIRING);
        if (PairingLink.parse(content)==null) {
            Toast.makeText(this,R.string.scanner_invalid,Toast.LENGTH_LONG).show();
            return;
        }
        // Same entry point as external pairing links, including all endpoint decisions.
        handleIntent(new Intent(Intent.ACTION_VIEW,Uri.parse(content)));
    }

    private void handleIntent(Intent intent) {
        if (endpointDialog != null) { endpointDialog.dismiss(); endpointDialog = null; }
        Uri incoming = intent == null ? null : intent.getData();

        if (intent != null
                && Intent.ACTION_VIEW.equals(intent.getAction())
                && incoming != null
                && "bolt12pay".equalsIgnoreCase(incoming.getScheme())
                && "return".equalsIgnoreCase(incoming.getHost())
                && (incoming.getPath() == null || incoming.getPath().isEmpty())
                && incoming.getQuery() == null
                && incoming.getFragment() == null) {
            pairingUiRequested = false;
            pendingTarget = null;
            String url = serverSettings.load();
            showSettingsScreen(url == null ? "" : url);
            return;
        }

        PairingLink pairingLink =
                intent == null || intent.getData() == null
                        ? null
                        : PairingLink.parse(intent.getData().toString());
        if (pairingLink != null) {
            intent.setData(null);
            choosePairingEndpoint(pairingLink);
            return;
        }

        pendingTarget = extractLightningTarget(intent);
        boolean isPaymentIntent =
                Intent.ACTION_VIEW.equals(intent.getAction())
                        && intent.getData() != null
                        && isSupportedScheme(intent.getData().getScheme());

        if (isPaymentIntent && pendingTarget == null) {
            showMessageScreen(
                    getString(R.string.invalid_link_title),
                    getString(R.string.invalid_link_message));
            return;
        }

        String serverUrl = serverSettings.load();
        if (pendingTarget != null && serverUrl != null) {
            openPaymentForm(serverUrl, pendingTarget);
            return;
        }

        showSettingsScreen(serverUrl == null ? "" : serverUrl);
        refreshExistingPushRegistration();
    }

    private void choosePairingEndpoint(PairingLink link) {
        String saved = serverSettings.load();
        boolean changedKey = saved != null && !pushSettings.vapidPublicKey().isEmpty()
                && !pushSettings.vapidPublicKey().equals(link.vapidPublicKey);
        if (!PairingEndpointPolicy.needsConfirmation(saved, link.serverUrl) && !changedKey) {
            acceptPairing(link, saved == null ? link.serverUrl : saved);
            return;
        }
        autoBrowserHandoff = false;
        String message = getString(R.string.push_pairing_endpoint_message, saved, link.serverUrl);
        if (changedKey) message += "\n\n" + getString(R.string.push_pairing_key_changed);
        endpointDialog = new AlertDialog.Builder(this)
                .setTitle(R.string.push_endpoint_title)
                .setMessage(message)
                .setPositiveButton(R.string.push_keep_endpoint, (dialog, which) -> acceptPairing(link, saved))
                .setNegativeButton(R.string.push_use_qr_endpoint, (dialog, which) -> acceptPairing(link, link.serverUrl))
                .setNeutralButton(R.string.push_cancel, (dialog, which) -> showSavedSettings())
                .setOnCancelListener(dialog -> showSavedSettings())
                .show();
    }

    private void showSavedSettings() {
        String saved = serverSettings.load();
        showSettingsScreen(saved == null ? "" : saved);
    }

    private void acceptPairing(PairingLink link, String selectedServer) {
        String saved = serverSettings.load();
        boolean retain = PairingEndpointPolicy.canRetainRegistration(saved, selectedServer,
                pushSettings.vapidPublicKey(), link.vapidPublicKey,
                pushSettings.isBrowserPairing(), link.browserPairing);
        if (!serverSettings.save(selectedServer)) {
            showMessageScreen(getString(R.string.push_pairing_failed_title), getString(R.string.server_save_error));
            return;
        }
        if (!retain && (pushSettings.isPaired() || pushSettings.isPairing())) {
            UnifiedPush.unregister(this, INSTANCE_DEFAULT);
        }
        pushSettings.savePending(link.pairingToken, link.vapidPublicKey,
                Build.MANUFACTURER + " " + Build.MODEL, link.browserPairing, selectedServer, retain);
        pushSettings.setClientInfoSupported(link.clientInfoSupported);
        pairingUiRequested = true;
        autoBrowserHandoff = link.browserPairing;
        browserHandoffDeadline = SystemClock.uptimeMillis() + 30000L;
        beginPushRegistration();
        scheduleAutoBrowserHandoff();
    }

    private void chooseSavedEndpoint(String proposed, EditText input) {
        String saved = serverSettings.load();
        if (PairingEndpointPolicy.needsConfirmation(saved, proposed)
                && (pushSettings.isPaired() || pushSettings.isPairing())) {
            endpointDialog = new AlertDialog.Builder(this)
                    .setTitle(R.string.push_endpoint_title)
                    .setMessage(getString(R.string.push_change_endpoint_message, saved, proposed))
                    .setPositiveButton(R.string.push_same_instance, (dialog, which) -> saveEndpoint(proposed, input, false))
                    .setNegativeButton(R.string.push_other_instance, (dialog, which) -> saveEndpoint(proposed, input, true))
                    .setNeutralButton(R.string.push_cancel, null)
                    .show();
        } else saveEndpoint(proposed, input, false);
    }

    private void saveEndpoint(String proposed, EditText input, boolean otherInstance) {
        if (!serverSettings.save(proposed)) {
            input.setError(getString(R.string.server_save_error));
            return;
        }
        if (otherInstance) {
            UnifiedPush.unregister(this, INSTANCE_DEFAULT);
            pushSettings.clearRegistration();
        } else pushSettings.rebindServer(proposed); // Explicit same-instance decision above.
        if (pendingTarget != null) openPaymentForm(proposed, pendingTarget);
        else {
            Toast.makeText(this, R.string.server_saved, Toast.LENGTH_SHORT).show();
            showSettingsScreen(proposed);
        }
    }

    private void beginPushRegistration() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                        != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(
                    new String[] {Manifest.permission.POST_NOTIFICATIONS},
                    NOTIFICATION_PERMISSION_REQUEST);
            return;
        }
        registerWithUnifiedPush();
    }

    @Override
    public void onRequestPermissionsResult(
            int requestCode,
            String[] permissions,
            int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode != NOTIFICATION_PERMISSION_REQUEST) return;
        if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
            registerWithUnifiedPush();
        } else {
            pushSettings.setLastError(getString(R.string.push_permission_denied));
            showMessageScreen(
                    getString(R.string.push_pairing_failed_title),
                    getString(R.string.push_permission_denied));
        }
    }

    private void registerWithUnifiedPush() {
        String vapid = pushSettings.vapidPublicKey();
        if (vapid.isEmpty()) {
            showMessageScreen(
                    getString(R.string.push_pairing_failed_title),
                    getString(R.string.push_pairing_link_invalid));
            return;
        }
        UnifiedPush.tryUseCurrentOrDefaultDistributor(
                this,
                success -> {
                    if (Boolean.TRUE.equals(success)) {
                        UnifiedPush.register(
                                this,
                                INSTANCE_DEFAULT,
                                getString(R.string.push_distributor_registration),
                                vapid);
                        if (pushSettings.isBrowserPairing()) {
                            String serverUrl = serverSettings.load();
                            showSettingsScreen(
                                    serverUrl == null ? "" : serverUrl);
                        } else {
                            String serverUrl = serverSettings.load();
                            showSettingsScreen(
                                    serverUrl == null ? "" : serverUrl);
                        }
                    } else {
                        pushSettings.setLastError(getString(R.string.push_no_distributor));
                        showMessageScreen(
                                getString(R.string.push_pairing_failed_title),
                                getString(R.string.push_no_distributor));
                    }
                    return null;
                });
    }

    private void refreshExistingPushRegistration() {
        if (!pushSettings.isPaired() || pushSettings.vapidPublicKey().isEmpty()) return;
        try {
            UnifiedPush.register(
                    this,
                    INSTANCE_DEFAULT,
                    getString(R.string.push_distributor_registration),
                    pushSettings.vapidPublicKey());
        } catch (Exception error) {
            pushSettings.setLastError(getString(R.string.push_registration_failed));
        }
    }

    private String extractLightningTarget(Intent intent) {
        Uri data = intent == null ? null : intent.getData();
        return data == null ? null : LightningTarget.normalize(data.toString());
    }

    private boolean isSupportedScheme(String scheme) {
        return "lightning".equalsIgnoreCase(scheme) || "bitcoin".equalsIgnoreCase(scheme);
    }

    private void showSettingsScreen(String currentServerUrl) {
        showSettingsScreen(currentServerUrl, 0, 0);
    }

    private void showSettingsScreen(String currentServerUrl, int reportMessage, int scrollPosition) {
        ScrollView scroll = new ScrollView(this);
        int padding = dp(24);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(padding, padding, padding, padding);
        content.setBackgroundColor(Color.rgb(11, 18, 32));

        content.addView(logo(), centered(dp(112), dp(112), 0, dp(18)));

        TextView title = text(getString(R.string.setup_title), 28, Color.WHITE);
        title.setGravity(Gravity.CENTER);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        content.addView(title);

        TextView explanation =
                text(getString(R.string.setup_explanation), 16, Color.rgb(200, 208, 224));
        explanation.setGravity(Gravity.CENTER);
        explanation.setLineSpacing(0, 1.12f);
        explanation.setPadding(0, dp(12), 0, dp(18));
        content.addView(explanation);

        if (pendingTarget != null) {
            TextView pending =
                    text(getString(R.string.pending_payment), 15, Color.rgb(247, 147, 26));
            pending.setPadding(0, 0, 0, dp(16));
            content.addView(pending);
        }

        EditText serverInput = new EditText(this);
        serverInput.setHint(R.string.server_url_hint);
        serverInput.setText(currentServerUrl);
        serverInput.setSingleLine(true);
        serverInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        serverInput.setTextColor(Color.WHITE);
        serverInput.setHintTextColor(Color.rgb(150, 160, 180));
        serverInput.setBackgroundTintList(ColorStateList.valueOf(Color.rgb(247, 147, 26)));
        serverInput.setPadding(dp(12), 0, dp(12), 0);
        serverInput.setMinHeight(dp(52));
        content.addView(serverInput);

        TextView serverHelp =
                text(
                        getString(R.string.server_url_help),
                        13,
                        Color.rgb(170, 180, 198));
        serverHelp.setPadding(dp(12), dp(8), dp(12), 0);
        content.addView(serverHelp);

        Button saveButton = new Button(this);
        saveButton.setText(
                pendingTarget == null ? R.string.save_server : R.string.save_and_continue);
        saveButton.setTextColor(Color.rgb(11, 18, 32));
        saveButton.setTextSize(16);
        saveButton.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        saveButton.setMinHeight(dp(52));
        GradientDrawable buttonBackground = new GradientDrawable();
        buttonBackground.setColor(Color.rgb(247, 147, 26));
        buttonBackground.setCornerRadius(dp(14));
        saveButton.setBackground(buttonBackground);
        saveButton.setOnClickListener(
                ignored -> {
                    String normalized = ServerUrl.normalize(serverInput.getText().toString());
                    if (normalized == null) {
                        serverInput.setError(getString(R.string.server_url_error));
                        return;
                    }

                    chooseSavedEndpoint(normalized, serverInput);
                });
        LinearLayout.LayoutParams buttonParams =
                new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT);
        buttonParams.topMargin = dp(16);
        content.addView(saveButton, buttonParams);

        TextView pushTitle = text(getString(R.string.push_settings_title), 20, Color.WHITE);
        pushTitle.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        pushTitle.setPadding(0, dp(28), 0, dp(8));
        content.addView(pushTitle);

        String pushStatus;
        int pushStatusColor;
        if (!pushSettings.lastError().isEmpty()) {
            pushStatus = getString(R.string.push_status_error, pushSettings.lastError());
            pushStatusColor = Color.rgb(255, 170, 120);
        } else if (pushSettings.hasPendingBrowserAction()) {
            pushStatus = getString(R.string.push_status_browser_pending);
            pushStatusColor = Color.rgb(247, 147, 26);
        } else if (pushSettings.isPairing()) {
            pushStatus = getString(R.string.push_status_pairing);
            pushStatusColor = Color.rgb(247, 147, 26);
        } else if (pushSettings.isPaired()) {
            pushStatus = getString(R.string.push_status_enabled);
            pushStatusColor = Color.rgb(110, 220, 160);
        } else {
            pushStatus = getString(R.string.push_status_disabled);
            pushStatusColor = Color.rgb(170, 180, 198);
        }
        TextView pushStatusView = text(pushStatus, 14, pushStatusColor);
        pushStatusView.setLineSpacing(0, 1.1f);
        content.addView(pushStatusView);

        TextView pushPrivacy = text(getString(R.string.push_privacy_note), 13, Color.rgb(170, 180, 198));
        pushPrivacy.setPadding(0, dp(8), 0, dp(8));
        content.addView(pushPrivacy);

        Switch commentToggle = new Switch(this);
        commentToggle.setText(R.string.push_show_comments);
        commentToggle.setTextColor(Color.WHITE);
        commentToggle.setTextSize(15);
        commentToggle.setChecked(pushSettings.showPaymentComments());
        commentToggle.setPadding(0, dp(6), 0, 0);
        commentToggle.setOnCheckedChangeListener(
                (button, checked) -> pushSettings.setShowPaymentComments(checked));
        content.addView(commentToggle);

        Switch fiatToggle=new Switch(this);
        fiatToggle.setText(R.string.push_show_fiat);fiatToggle.setTextColor(Color.WHITE);
        fiatToggle.setTextSize(15);fiatToggle.setChecked(pushSettings.showFiat());
        content.addView(fiatToggle);
        android.widget.Spinner fiatCurrency=new android.widget.Spinner(this);
        String[] currencies=PaymentFiat.CURRENCIES;
        String[] labels=new String[currencies.length];int selected=0;
        for(int i=0;i<currencies.length;i++) {
            labels[i]=currencies[i].toUpperCase(java.util.Locale.ROOT);
            if(currencies[i].equals(pushSettings.fiatCurrency())) selected=i;
        }
        fiatCurrency.setAdapter(new android.widget.ArrayAdapter<String>(this,android.R.layout.simple_spinner_dropdown_item,labels));
        fiatCurrency.setContentDescription(getString(R.string.push_fiat_currency));
        fiatCurrency.setSelection(selected);fiatCurrency.setEnabled(pushSettings.showFiat());
        fiatCurrency.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(android.widget.AdapterView<?> parent,View view,int position,long id) {
                if(!pushSettings.fiatCurrency().equals(currencies[position])) {
                    pushSettings.setFiatCurrency(currencies[position]);
                    if(pushSettings.showFiat()) PushApi.reportClient(MainActivity.this);
                }
            }
            @Override public void onNothingSelected(android.widget.AdapterView<?> parent) {}
        });
        fiatToggle.setOnCheckedChangeListener((button,checked)->{pushSettings.setShowFiat(checked);fiatCurrency.setEnabled(checked);PushApi.reportClient(MainActivity.this);});
        content.addView(fiatCurrency);
        content.addView(text(getString(R.string.push_fiat_note),13,Color.rgb(170,180,198)));

        TextView commentPrivacy =
                text(
                        getString(R.string.push_show_comments_note),
                        13,
                        Color.rgb(170, 180, 198));
        commentPrivacy.setPadding(0, dp(4), 0, dp(12));
        content.addView(commentPrivacy);

        Button pushButton = new Button(this);
        pushButton.setText(
                pushSettings.hasPendingBrowserAction()
                        ? R.string.push_finish_browser_pairing
                        : pushSettings.isPaired() && !pushSettings.isPairing()
                        ? R.string.push_disable
                        : pushSettings.isPairing()
                                ? R.string.push_retry
                                : R.string.push_open_setup);
        pushButton.setTextColor(Color.WHITE);
        pushButton.setTextSize(15);
        GradientDrawable pushButtonBackground = new GradientDrawable();
        pushButtonBackground.setColor(Color.rgb(40, 55, 78));
        pushButtonBackground.setCornerRadius(dp(14));
        pushButton.setBackground(pushButtonBackground);
        pushButton.setOnClickListener(
                ignored -> {
                    if (pushSettings.hasPendingBrowserAction()) {
                        openBrowserAction();
                    } else if (pushSettings.isPaired() && !pushSettings.isPairing()) {
                        if (pushSettings.isBrowserPairing()) {
                            if (pushSettings.beginBrowserRevoke()) {
                                openBrowserAction();
                            }
                        } else {
                            UnifiedPush.unregister(this, INSTANCE_DEFAULT);
                            PushApi.unregister(
                                    this,
                                    () -> {
                                        Toast.makeText(
                                                        this,
                                                        R.string.push_disabled,
                                                        Toast.LENGTH_SHORT)
                                                .show();
                                        showSettingsScreen(
                                                serverSettings.load() == null
                                                        ? ""
                                                        : serverSettings.load());
                                    });
                        }
                    } else if (pushSettings.isPairing()) {
                        beginPushRegistration();
                    } else {
                        openNotificationSetup(currentServerUrl);
                    }
                });
        content.addView(pushButton);

        Button refreshStatusButton = new Button(this);
        refreshStatusButton.setText(R.string.push_refresh_status);
        TextView reportStatus = text("", 14, Color.rgb(200, 208, 224));
        reportStatus.setPadding(dp(8), dp(6), dp(8), dp(8));
        reportStatus.setVisibility(reportMessage == 0 ? View.GONE : View.VISIBLE);
        if (reportMessage != 0) {
            reportStatus.setText(reportMessage);
            reportStatus.setTextColor(reportMessage == R.string.push_report_success
                    ? Color.rgb(110, 220, 156) : Color.rgb(255, 180, 100));
        }
        refreshStatusButton.setOnClickListener(ignored -> {
            refreshStatusButton.setEnabled(false);
            reportStatus.setText(R.string.push_report_pending);
            reportStatus.setTextColor(Color.rgb(200, 208, 224));
            reportStatus.setVisibility(View.VISIBLE);
            PushApi.reportClient(this, message -> {
                if (isFinishing() || isDestroyed() || !reportStatus.isAttachedToWindow()) return;
                String url = serverSettings.load();
                showSettingsScreen(url == null ? "" : url, message, scroll.getScrollY());
            });
        });
        content.addView(refreshStatusButton);
        content.addView(reportStatus);

        Button managePairingButton = new Button(this);
        managePairingButton.setText(R.string.push_manage_pairing);
        managePairingButton.setOnClickListener(ignored -> {
            String url = serverSettings.load();
            openNotificationSetup(url == null ? "" : url);
        });
        content.addView(managePairingButton);

        Button scanPairingButton = new Button(this);
        scanPairingButton.setText(R.string.push_scan_pairing_qr);
        scanPairingButton.setTextSize(14);
        scanPairingButton.setTextColor(Color.WHITE);
        scanPairingButton.setMinHeight(dp(40));
        GradientDrawable scanBackground = new GradientDrawable();
        scanBackground.setColor(Color.rgb(40,55,78));
        scanBackground.setCornerRadius(dp(14));
        scanPairingButton.setBackground(scanBackground);
        scanPairingButton.setOnClickListener(ignored -> {
            if (pairingScannerOpen) return;
            pairingScannerOpen=true;
            startActivityForResult(new Intent(this,PairingScannerActivity.class),PAIRING_SCAN_REQUEST);
        });
        content.addView(scanPairingButton);

        if (pushSettings.isBrowserPairing()
                && pushSettings.isPairing()
                && !pushSettings.hasPendingBrowserAction()) {
            Button browserPairingButton = new Button(this);
            browserPairingButton.setText(R.string.push_finish_browser_pairing);
            browserPairingButton.setTextColor(Color.WHITE);
            browserPairingButton.setOnClickListener(
                    ignored -> openBrowserAction());
            content.addView(browserPairingButton);
        }

        TextView safety = text(getString(R.string.safety_note), 14, Color.rgb(170, 180, 198));
        safety.setPadding(0, dp(18), 0, 0);
        content.addView(safety);

        scroll.addView(content);
        setContentView(scroll);
        if (scrollPosition > 0) scroll.post(() -> scroll.scrollTo(0, scrollPosition));
    }

    private void showMessageScreen(String titleText, String messageText) {
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(24), dp(24), dp(24), dp(24));
        content.setBackgroundColor(Color.rgb(11, 18, 32));
        content.addView(logo(), centered(dp(112), dp(112), 0, dp(18)));
        TextView title = text(titleText, 28, Color.WHITE);
        title.setGravity(Gravity.CENTER);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        content.addView(title);

        TextView message = text(messageText, 16, Color.rgb(200, 208, 224));
        message.setPadding(0, dp(12), 0, 0);
        message.setGravity(Gravity.CENTER);
        message.setLineSpacing(0, 1.12f);
        content.addView(message);
        setContentView(content);
    }

    private void openBrowserAction() {
        String serverUrl = serverSettings.load();
        PushSettings.Connection connection = pushSettings.connection(serverUrl);

        if (connection == null
                || !pushSettings.isBrowserPairing()
                || !pushSettings.hasPendingBrowserAction()) {
            Toast.makeText(
                    this, R.string.push_registration_failed,
                    Toast.LENGTH_LONG).show();
            return;
        }

        try {
            JSONObject payload = new JSONObject();
            String operation = pushSettings.browserOperation();
            payload.put("operation", operation);
            payload.put("issued_at", System.currentTimeMillis() / 1000L);
            payload.put("action_nonce", pushSettings.browserActionNonce());

            if ("pair".equals(operation)) {
                payload.put("pairing_token", pushSettings.pairingToken());
                payload.put("device_name", pushSettings.deviceName());
                payload.put("endpoint", pushSettings.browserEndpoint());
                payload.put("p256dh", pushSettings.browserP256dh());
                payload.put("auth", pushSettings.browserAuth());
            } else if ("renew".equals(operation)) {
                payload.put("device_token", pushSettings.deviceToken());
                payload.put("endpoint", pushSettings.browserEndpoint());
                payload.put("p256dh", pushSettings.browserP256dh());
                payload.put("auth", pushSettings.browserAuth());
            } else if ("revoke".equals(operation)) {
                payload.put("device_token", pushSettings.deviceToken());
            } else {
                throw new IllegalStateException("Unknown browser action");
            }

            if (pushSettings.clientInfoSupported() && ("pair".equals(operation) || "renew".equals(operation))) {
                payload.put("client", PushApi.clientInfo(this));
            }
            String encrypted = BrowserPairingEnvelope.encrypt(
                    payload.toString(), pushSettings.vapidPublicKey());
            if (!pushSettings.isCurrent(connection)) return;

            Uri uri = Uri.parse(
                    serverUrl
                    + "/pay?view=notifications#companion-action="
                    + encrypted);

            Intent intent = new Intent(Intent.ACTION_VIEW, uri);
            intent.addCategory(Intent.CATEGORY_BROWSABLE);
            startActivity(intent);
        } catch (Exception error) {
            Toast.makeText(
                    this, R.string.push_registration_failed,
                    Toast.LENGTH_LONG).show();
        }
    }

    private void openNotificationSetup(String currentServerUrl) {
        String serverUrl = ServerUrl.normalize(currentServerUrl);
        if (serverUrl == null) {
            Toast.makeText(this, R.string.push_save_server_first, Toast.LENGTH_LONG).show();
            return;
        }
        Intent browserIntent =
                new Intent(Intent.ACTION_VIEW, Uri.parse(serverUrl + "/pay?view=notifications"));
        browserIntent.addCategory(Intent.CATEGORY_BROWSABLE);
        try {
            startActivity(browserIntent);
        } catch (ActivityNotFoundException error) {
            Toast.makeText(this, R.string.no_browser_message, Toast.LENGTH_LONG).show();
        }
    }

    private void openPaymentForm(String serverUrl, String target) {
        String handoffUrl = ServerUrl.paymentHandoff(serverUrl, target);
        if (handoffUrl == null) {
            showMessageScreen(
                    getString(R.string.invalid_link_title),
                    getString(R.string.invalid_link_message));
            return;
        }

        Intent browserIntent = new Intent(Intent.ACTION_VIEW, Uri.parse(handoffUrl));
        browserIntent.addCategory(Intent.CATEGORY_BROWSABLE);
        try {
            startActivity(browserIntent);
            finish();
        } catch (ActivityNotFoundException error) {
            showMessageScreen(
                    getString(R.string.no_browser_title),
                    getString(R.string.no_browser_message));
        }
    }

    private TextView text(String value, int sizeSp, int color) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(sizeSp);
        view.setTextColor(color);
        return view;
    }

    private ImageView logo() {
        ImageView image = new ImageView(this);
        image.setImageResource(R.drawable.bolt12_pay_logo);
        image.setContentDescription(getString(R.string.app_name));
        image.setScaleType(ImageView.ScaleType.FIT_CENTER);
        return image;
    }

    private LinearLayout.LayoutParams centered(int width, int height, int top, int bottom) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(width, height);
        params.gravity = Gravity.CENTER_HORIZONTAL;
        params.topMargin = top;
        params.bottomMargin = bottom;
        return params;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
