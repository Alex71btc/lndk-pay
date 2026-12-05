package com.bolt12pay.companion;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.ArrayList;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

final class PushSettings {
    private static final String PREFS_NAME = "bolt12_pay_push";
    private static final String KEY_PAIRING_TOKEN = "pairing_token";
    private static final String KEY_CLIENT_INFO_SUPPORTED = "client_info_supported";
    private static final String KEY_BROWSER_PAIRING = "browser_pairing";
    private static final String KEY_PUSH_ENDPOINT = "push_endpoint";
    private static final String KEY_PUSH_P256DH = "push_p256dh";
    private static final String KEY_PUSH_AUTH = "push_auth";
    private static final String KEY_ACTIVE_PUSH_ENDPOINT = "active_push_endpoint";
    private static final String KEY_ACTIVE_PUSH_P256DH = "active_push_p256dh";
    private static final String KEY_ACTIVE_PUSH_AUTH = "active_push_auth";
    private static final String KEY_BROWSER_OPERATION = "browser_operation";
    private static final String KEY_BROWSER_ACTION_NONCE = "browser_action_nonce";
    private static final String KEY_VAPID_PUBLIC_KEY = "vapid_public_key";
    private static final String KEY_DEVICE_TOKEN = "device_token";
    private static final String KEY_DEVICE_NAME = "device_name";
    private static final String KEY_LAST_ERROR = "last_error";
    private static final String KEY_SEEN_EVENTS = "seen_events";
    private static final String KEY_SHOW_PAYMENT_COMMENTS = "show_payment_comments";
    private static final String KEY_SERVER_ORIGIN = "server_origin";
    private static final String KEY_CONNECTION_VERSION = "connection_version";
    private static final int MAX_SEEN_EVENTS = 100;

    private final SharedPreferences preferences;

    PushSettings(Context context) {
        this(context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE));
    }

    PushSettings(SharedPreferences preferences) {
        this.preferences = preferences;
    }

    void savePending(String pairingToken, String vapidPublicKey, String deviceName, boolean browserPairing) {
        savePending(pairingToken, vapidPublicKey, deviceName, browserPairing, null, false);
    }

    void savePending(String pairingToken, String vapidPublicKey, String deviceName,
            boolean browserPairing, String serverUrl, boolean retainRegistration) {
        synchronized (PushSettings.class) {
            String normalized = ServerUrl.normalize(serverUrl);
            if (serverUrl != null && normalized == null) throw new IllegalArgumentException("HTTPS origin required");
            retainRegistration = retainRegistration && PairingEndpointPolicy.canRetainRegistration(
                    preferences.getString(KEY_SERVER_ORIGIN, ""), normalized,
                    vapidPublicKey(), vapidPublicKey, isBrowserPairing(), browserPairing);
            SharedPreferences.Editor editor = preferences.edit()
                    .putString(KEY_PAIRING_TOKEN, pairingToken)
                    .putString(KEY_VAPID_PUBLIC_KEY, vapidPublicKey)
                    .putString(KEY_DEVICE_NAME, deviceName)
                    .putBoolean(KEY_BROWSER_PAIRING, browserPairing)
                    .putBoolean(KEY_CLIENT_INFO_SUPPORTED, false)
                    .putString(
                            KEY_BROWSER_OPERATION,
                            browserPairing ? "pair" : "")
                    .putString(
                            KEY_BROWSER_ACTION_NONCE,
                            browserPairing ? newActionNonce() : "")
                    .remove(KEY_PUSH_ENDPOINT)
                    .remove(KEY_PUSH_P256DH)
                    .remove(KEY_PUSH_AUTH)
                    .putString(KEY_SERVER_ORIGIN, normalized == null ? "" : normalized)
                    .putString(KEY_CONNECTION_VERSION, UUID.randomUUID().toString())
                    .remove(KEY_LAST_ERROR);
            if (!retainRegistration) {
                editor.remove(KEY_ACTIVE_PUSH_ENDPOINT).remove(KEY_ACTIVE_PUSH_P256DH)
                        .remove(KEY_ACTIVE_PUSH_AUTH).remove(KEY_DEVICE_TOKEN).remove(KEY_SEEN_EVENTS);
            }
            editor.apply();
        }
    }

    static final class Connection {
        final String serverUrl, pairingToken, deviceToken, version;
        Connection(String serverUrl, String pairingToken, String deviceToken, String version) {
            this.serverUrl=serverUrl; this.pairingToken=pairingToken;
            this.deviceToken=deviceToken; this.version=version;
        }
    }

    Connection connection(String configuredServer) {
        synchronized (PushSettings.class) {
            String normalized = ServerUrl.normalize(configuredServer);
            if (normalized == null) return null;
            if (preferences.getString(KEY_SERVER_ORIGIN, "").isEmpty()) {
                // Legacy installations are bound before accepting any new pairing link.
                rebindServer(normalized);
            }
            if (!ServerUrl.sameOrigin(normalized, preferences.getString(KEY_SERVER_ORIGIN, ""))) return null;
            return new Connection(normalized, pairingToken(), deviceToken(),
                    preferences.getString(KEY_CONNECTION_VERSION, ""));
        }
    }

    void rebindServer(String serverUrl) {
        synchronized (PushSettings.class) {
            String normalized = ServerUrl.normalize(serverUrl);
            if (normalized == null) throw new IllegalArgumentException("HTTPS origin required");
            preferences.edit().putString(KEY_SERVER_ORIGIN, normalized)
                    .putString(KEY_CONNECTION_VERSION, UUID.randomUUID().toString()).apply();
        }
    }

    boolean isCurrent(Connection connection) {
        synchronized (PushSettings.class) {
            return connection != null && connection.version.equals(preferences.getString(KEY_CONNECTION_VERSION, ""))
                    && ServerUrl.sameOrigin(connection.serverUrl, preferences.getString(KEY_SERVER_ORIGIN, ""));
        }
    }

    void saveDeviceToken(Connection connection, String token) {
        synchronized (PushSettings.class) { if (isCurrent(connection)) saveDeviceToken(token); }
    }

    void confirmPairing(String expectedPairingToken, String token) {
        synchronized (PushSettings.class) {
            if (!expectedPairingToken.isEmpty() && expectedPairingToken.equals(pairingToken())) saveDeviceToken(token);
        }
    }

    void setClientInfoSupported(Connection connection, boolean value) {
        synchronized (PushSettings.class) { if (isCurrent(connection)) setClientInfoSupported(value); }
    }

    void setLastError(Connection connection, String message) {
        synchronized (PushSettings.class) { if (isCurrent(connection)) setLastError(message); }
    }

    boolean clearRegistration(Connection connection) {
        synchronized (PushSettings.class) {
            if (!isCurrent(connection)) return false;
            clearRegistration(); return true;
        }
    }

    boolean clientInfoSupported() { return preferences.getBoolean(KEY_CLIENT_INFO_SUPPORTED, false); }

    void setClientInfoSupported(boolean supported) {
        preferences.edit().putBoolean(KEY_CLIENT_INFO_SUPPORTED, supported).apply();
    }

    boolean isBrowserPairing() {
        return preferences.getBoolean(KEY_BROWSER_PAIRING, false);
    }

    void saveBrowserSubscription(String endpoint, String p256dh, String auth) {
        if (!isPairing() && isPaired()
                && endpoint.equals(activeBrowserEndpoint())
                && p256dh.equals(activeBrowserP256dh())
                && auth.equals(activeBrowserAuth())) {
            preferences.edit()
                    .remove(KEY_PUSH_ENDPOINT)
                    .remove(KEY_PUSH_P256DH)
                    .remove(KEY_PUSH_AUTH)
                    .remove(KEY_BROWSER_OPERATION)
                    .remove(KEY_BROWSER_ACTION_NONCE)
                    .remove(KEY_LAST_ERROR)
                    .apply();
            return;
        }

        String operation = isPairing() ? "pair" : "renew";
        boolean samePending =
                operation.equals(browserOperation())
                        && endpoint.equals(browserEndpoint())
                        && p256dh.equals(browserP256dh())
                        && auth.equals(browserAuth());
        SharedPreferences.Editor editor = preferences.edit()
                .putString(KEY_PUSH_ENDPOINT, endpoint)
                .putString(KEY_PUSH_P256DH, p256dh)
                .putString(KEY_PUSH_AUTH, auth)
                .putString(KEY_BROWSER_OPERATION, operation)
                .remove(KEY_LAST_ERROR)
                ;
        if (!samePending) {
            editor.putString(KEY_BROWSER_ACTION_NONCE, newActionNonce());
        }
        editor.apply();
    }

    String browserEndpoint() {
        return preferences.getString(KEY_PUSH_ENDPOINT, "");
    }

    String browserP256dh() {
        return preferences.getString(KEY_PUSH_P256DH, "");
    }

    String browserAuth() {
        return preferences.getString(KEY_PUSH_AUTH, "");
    }

    String browserOperation() {
        return preferences.getString(KEY_BROWSER_OPERATION, "");
    }

    String browserActionNonce() {
        return preferences.getString(KEY_BROWSER_ACTION_NONCE, "");
    }

    boolean hasPendingBrowserAction() {
        if (!isBrowserPairing() || browserActionNonce().isEmpty()) return false;
        String operation = browserOperation();
        if ("revoke".equals(operation)) return isPaired();
        if (!"pair".equals(operation) && !"renew".equals(operation)) return false;
        return !browserEndpoint().isEmpty()
                && !browserP256dh().isEmpty()
                && !browserAuth().isEmpty();
    }

    boolean beginBrowserRevoke() {
        if (!isBrowserPairing() || !isPaired()) return false;
        preferences.edit()
                .putString(KEY_BROWSER_OPERATION, "revoke")
                .putString(KEY_BROWSER_ACTION_NONCE, newActionNonce())
                .remove(KEY_LAST_ERROR)
                .apply();
        return true;
    }

    String pairingToken() {
        return preferences.getString(KEY_PAIRING_TOKEN, "");
    }

    String vapidPublicKey() {
        return preferences.getString(KEY_VAPID_PUBLIC_KEY, "");
    }

    String deviceToken() {
        return preferences.getString(KEY_DEVICE_TOKEN, "");
    }

    String deviceName() {
        return preferences.getString(KEY_DEVICE_NAME, "Android Companion");
    }

    String lastError() {
        return preferences.getString(KEY_LAST_ERROR, "");
    }

    boolean isPaired() {
        return !deviceToken().isEmpty();
    }

    boolean isPairing() {
        return !pairingToken().isEmpty();
    }

    boolean showFiat() { return preferences.getBoolean("show_payment_fiat",false); }
    void setShowFiat(boolean enabled) { preferences.edit().putBoolean("show_payment_fiat",enabled).apply(); }
    String fiatCurrency() {
        String code=preferences.getString("payment_fiat_currency","eur");
        return PaymentFiat.supported(code)?code:"eur";
    }
    void setFiatCurrency(String code) {
        if (PaymentFiat.supported(code)) preferences.edit().putString("payment_fiat_currency",code).apply();
    }

    boolean showPaymentComments() {
        return preferences.getBoolean(KEY_SHOW_PAYMENT_COMMENTS, false);
    }

    void setShowPaymentComments(boolean showPaymentComments) {
        preferences.edit()
                .putBoolean(KEY_SHOW_PAYMENT_COMMENTS, showPaymentComments)
                .apply();
    }

    void saveDeviceToken(String deviceToken) {
        SharedPreferences.Editor editor = preferences.edit()
                .putString(KEY_CONNECTION_VERSION, UUID.randomUUID().toString())
                .putString(KEY_DEVICE_TOKEN, deviceToken)
                .remove(KEY_PAIRING_TOKEN)
                .remove(KEY_BROWSER_OPERATION)
                .remove(KEY_BROWSER_ACTION_NONCE)
                .remove(KEY_LAST_ERROR)
                ;
        if (isBrowserPairing()) {
            editor.putString(KEY_ACTIVE_PUSH_ENDPOINT, browserEndpoint())
                    .putString(KEY_ACTIVE_PUSH_P256DH, browserP256dh())
                    .putString(KEY_ACTIVE_PUSH_AUTH, browserAuth())
                    .remove(KEY_PUSH_ENDPOINT)
                    .remove(KEY_PUSH_P256DH)
                    .remove(KEY_PUSH_AUTH);
        }
        editor.apply();
    }

    void completeBrowserRenewal() {
        if (!"renew".equals(browserOperation()) || !hasPendingBrowserAction()) return;
        preferences.edit()
                .putString(KEY_ACTIVE_PUSH_ENDPOINT, browserEndpoint())
                .putString(KEY_ACTIVE_PUSH_P256DH, browserP256dh())
                .putString(KEY_ACTIVE_PUSH_AUTH, browserAuth())
                .remove(KEY_PUSH_ENDPOINT)
                .remove(KEY_PUSH_P256DH)
                .remove(KEY_PUSH_AUTH)
                .remove(KEY_BROWSER_OPERATION)
                .remove(KEY_BROWSER_ACTION_NONCE)
                .remove(KEY_LAST_ERROR)
                .apply();
    }

    void setLastError(String message) {
        preferences.edit().putString(KEY_LAST_ERROR, message == null ? "" : message).apply();
    }

    void clearRegistration() {
        synchronized (PushSettings.class) {
            preferences.edit()
                    .putString(KEY_CONNECTION_VERSION, UUID.randomUUID().toString())
                    .remove(KEY_SERVER_ORIGIN)
                    .remove(KEY_PAIRING_TOKEN)
                    .remove(KEY_BROWSER_PAIRING)
                    .remove(KEY_CLIENT_INFO_SUPPORTED)
                    .remove(KEY_PUSH_ENDPOINT)
                    .remove(KEY_PUSH_P256DH)
                    .remove(KEY_PUSH_AUTH)
                    .remove(KEY_ACTIVE_PUSH_ENDPOINT)
                    .remove(KEY_ACTIVE_PUSH_P256DH)
                    .remove(KEY_ACTIVE_PUSH_AUTH)
                    .remove(KEY_BROWSER_OPERATION)
                    .remove(KEY_BROWSER_ACTION_NONCE)
                    .remove(KEY_VAPID_PUBLIC_KEY)
                    .remove(KEY_DEVICE_TOKEN)
                    .remove(KEY_DEVICE_NAME)
                    .remove(KEY_LAST_ERROR)
                    .remove(KEY_SEEN_EVENTS)
                    .apply();
        }
    }

    private String activeBrowserEndpoint() {
        return preferences.getString(KEY_ACTIVE_PUSH_ENDPOINT, "");
    }

    private String activeBrowserP256dh() {
        return preferences.getString(KEY_ACTIVE_PUSH_P256DH, "");
    }

    private String activeBrowserAuth() {
        return preferences.getString(KEY_ACTIVE_PUSH_AUTH, "");
    }

    private static String newActionNonce() {
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(nonce);
    }

    synchronized boolean rememberEvent(String eventId) {
        if (eventId == null || eventId.isEmpty()) return false;
        Set<String> stored = preferences.getStringSet(KEY_SEEN_EVENTS, Collections.emptySet());
        LinkedHashSet<String> events = new LinkedHashSet<>(stored);
        if (!events.add(eventId)) return false;
        if (events.size() > MAX_SEEN_EVENTS) {
            List<String> ordered = new ArrayList<>(events);
            events.clear();
            events.addAll(ordered.subList(ordered.size() - MAX_SEEN_EVENTS, ordered.size()));
        }
        preferences.edit().putStringSet(KEY_SEEN_EVENTS, events).apply();
        return true;
    }
}
