package com.bolt12pay.companion;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;

import org.json.JSONObject;
import org.json.JSONArray;
import org.unifiedpush.android.connector.data.PublicKeySet;
import org.unifiedpush.android.connector.data.PushEndpoint;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

final class PushApi {
    private PushApi() {}
    private static final Object CLIENT_REPORT_LOCK=new Object();

    static JSONObject clientInfo(Context context) throws Exception {
        android.content.pm.PackageInfo info = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
        PushSettings settings=new PushSettings(context);
        JSONArray capabilities=new JSONArray().put("onchain_v1");
        if(settings.showFiat()) capabilities.put("fiat_"+settings.fiatCurrency());
        return new JSONObject().put("version_name", info.versionName)
                .put("version_code", info.versionCode)
                .put("capabilities", capabilities);
    }

    interface ClientReportCallback {
        void finished(int messageResId);
    }

    static void reportClient(Context context) {
        reportClient(context, null);
    }

    static void reportClient(Context context, ClientReportCallback callback) {
        Context app = context.getApplicationContext();
        PushSettings settings = new PushSettings(app);
        PushSettings.Connection connection = settings.connection(new ServerSettings(app).load());
        new Thread(() -> {
            int message = R.string.push_report_failed;
            try {
                synchronized(CLIENT_REPORT_LOCK) {
                    if (connection != null && !settings.isCurrent(connection)) return;
                    if (connection == null) {
                        message = R.string.push_report_server_required;
                    } else if (connection.deviceToken.isEmpty()) {
                        message = R.string.push_report_not_paired;
                    } else {
                        JSONObject result = request(connection.serverUrl + "/api/companion/client", "PUT", connection.deviceToken,
                                new JSONObject().put("client", clientInfo(app)));
                        if (result.optBoolean("ok", false)) {
                            settings.setClientInfoSupported(connection, true);
                            message = R.string.push_report_success;
                        }
                    }
                }
            } catch (javax.net.ssl.SSLException error) {
                message = R.string.push_report_tls_failed;
            } catch (Exception ignored) {
                // Never expose tokens, server response bodies or other private data.
                // Version reporting must not disrupt an existing subscription.
            }
            if (callback != null) {
                final int resultMessage = message;
                new Handler(Looper.getMainLooper()).post(() -> {
                    if (connection == null || settings.isCurrent(connection)) callback.finished(resultMessage);
                });
            }
        }, "companion-version-report").start();
    }

    static void syncSubscription(Context context, PushEndpoint endpoint) {
        Context appContext = context.getApplicationContext();
        PushSettings.Connection connection = new PushSettings(appContext).connection(new ServerSettings(appContext).load());
        new Thread(() -> syncSubscriptionNow(appContext, endpoint, connection), "companion-push-pair").start();
    }

    static void unregister(Context context, Runnable finished) {
        Context appContext = context.getApplicationContext();
        PushSettings settings = new PushSettings(appContext);
        PushSettings.Connection connection = settings.connection(new ServerSettings(appContext).load());
        new Thread(
                        () -> {
                            if (connection != null && !connection.deviceToken.isEmpty()) {
                                try {
                                    request(
                                            connection.serverUrl + "/api/companion/subscription",
                                            "DELETE",
                                            connection.deviceToken,
                                            null);
                                } catch (Exception ignored) {
                                    // UnifiedPush invalidates the endpoint even if the server is offline.
                                }
                            }
                            if (!settings.clearRegistration(connection)) return;
                            if (finished != null) {
                                new Handler(Looper.getMainLooper()).post(finished);
                            }
                        },
                        "companion-push-unregister")
                .start();
    }

    private static void syncSubscriptionNow(Context context, PushEndpoint endpoint, PushSettings.Connection connection) {
        PushSettings settings = new PushSettings(context);
        try {
            PublicKeySet keys = endpoint.getPubKeySet();
            if (connection == null || !settings.isCurrent(connection)) return;
            if (keys == null) {
                throw new IOException(context.getString(R.string.push_encryption_unavailable));
            }
            JSONObject body = new JSONObject();
            body.put("client", clientInfo(context));
            body.put("endpoint", endpoint.getUrl());
            body.put("p256dh", keys.getPubKey());
            body.put("auth", keys.getAuth());

            String pairingToken = connection.pairingToken;
            String deviceToken = connection.deviceToken;
            if (!pairingToken.isEmpty()) {
                body.put("pairing_token", pairingToken);
                body.put("device_name", settings.deviceName());
                JSONObject response =
                        request(connection.serverUrl + "/api/companion/pair", "POST", null, body);
                String issuedToken = response.getJSONObject("device").getString("device_token");
                settings.saveDeviceToken(connection, issuedToken);
            } else if (!deviceToken.isEmpty()) {
                request(
                        connection.serverUrl + "/api/companion/subscription",
                        "PUT",
                        deviceToken,
                        body);
                settings.setLastError(connection, "");
            }
        } catch (Exception error) {
            // Response bodies and exception details can contain private values.
            settings.setLastError(connection, context.getString(error instanceof javax.net.ssl.SSLException
                    ? R.string.push_report_tls_failed : R.string.push_registration_failed));
        }
    }

    private static JSONObject request(
            String url,
            String method,
            String bearerToken,
            JSONObject body)
            throws IOException {
        URL target = new URL(url);
        if (!"https".equalsIgnoreCase(target.getProtocol())) throw new IOException("HTTPS required");
        HttpURLConnection connection = (HttpURLConnection) target.openConnection();
        try {
            connection.setRequestMethod(method);
            connection.setConnectTimeout(15_000);
            connection.setReadTimeout(15_000);
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setRequestProperty("Accept", "application/json");
            if (bearerToken != null && !bearerToken.isEmpty()) {
                connection.setRequestProperty("Authorization", "Bearer " + bearerToken);
            }
            if (body != null) {
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                byte[] encoded = body.toString().getBytes(StandardCharsets.UTF_8);
                connection.getOutputStream().write(encoded);
            }

            int status = connection.getResponseCode();
            InputStream stream =
                    status >= 200 && status < 300
                            ? connection.getInputStream()
                            : connection.getErrorStream();
            String responseText = readFully(stream);
            JSONObject response;
            try {
                response = responseText.isBlank() ? new JSONObject() : new JSONObject(responseText);
            } catch (Exception error) {
                throw new IOException("Unreadable server response", error);
            }
            if (status < 200 || status >= 300) {
                throw new IOException(response.optString("detail", "Server rejected the request"));
            }
            return response;
        } finally {
            connection.disconnect();
        }
    }

    private static String readFully(InputStream stream) throws IOException {
        if (stream == null) return "";
        try (BufferedReader reader =
                new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            StringBuilder result = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) result.append(line);
            return result.toString();
        }
    }
}
