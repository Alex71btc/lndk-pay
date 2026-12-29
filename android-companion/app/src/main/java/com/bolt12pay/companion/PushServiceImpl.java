package com.bolt12pay.companion;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;

import org.json.JSONObject;
import org.unifiedpush.android.connector.UnifiedPush;
import org.unifiedpush.android.connector.FailedReason;
import org.unifiedpush.android.connector.data.PublicKeySet;
import org.unifiedpush.android.connector.PushService;
import org.unifiedpush.android.connector.data.PushEndpoint;
import org.unifiedpush.android.connector.data.PushMessage;

import java.nio.charset.StandardCharsets;
import java.text.NumberFormat;

import static org.unifiedpush.android.connector.ConstantsKt.INSTANCE_DEFAULT;

public final class PushServiceImpl extends PushService {
    private static final String CHANNEL_ID = "incoming_payments";

    @Override
    public void onNewEndpoint(PushEndpoint endpoint, String instance) {
        PushSettings settings = new PushSettings(this);

        if (settings.isBrowserPairing()) {
            PublicKeySet keys = endpoint.getPubKeySet();
            if (keys == null) {
                settings.setLastError(
                        getString(R.string.push_encryption_unavailable));
                return;
            }
            settings.saveBrowserSubscription(
                    endpoint.getUrl(),
                    keys.getPubKey(),
                    keys.getAuth());
            return;
        }

        PushApi.syncSubscription(this, endpoint);
    }

    @Override
    public void onMessage(PushMessage message, String instance) {
        if (!message.getDecrypted()) {
            new PushSettings(this).setLastError(getString(R.string.push_encryption_failed));
            return;
        }
        try {
            JSONObject payload =
                    new JSONObject(new String(message.getContent(), StandardCharsets.UTF_8));
            if (payload.optInt("version") != 1) return;

            PushSettings settings = new PushSettings(this);
            String type = payload.optString("type");

            if ("pairing_confirmed".equals(type)) {
                String deviceToken = PairingConfirmation.verifiedDeviceToken(
                        settings.pairingToken(),
                        payload.optString("pairing_token"),
                        payload.optString("device_token"));

                if (deviceToken != null) {
                    settings.confirmPairing(payload.optString("pairing_token"), deviceToken);
                    PushApi.reportClient(this);
                }
                return;
            }

            if ("subscription_updated".equals(type)) {
                if (PairingConfirmation.verifiedActionNonce(
                        "renew",
                        settings.browserOperation(),
                        settings.browserActionNonce(),
                        payload.optString("action_nonce"))) {
                    settings.completeBrowserRenewal();
                }
                return;
            }

            if ("device_revoked".equals(type)) {
                if (PairingConfirmation.verifiedActionNonce(
                        "revoke",
                        settings.browserOperation(),
                        settings.browserActionNonce(),
                        payload.optString("action_nonce"))) {
                    UnifiedPush.unregister(this, INSTANCE_DEFAULT);
                    settings.clearRegistration();
                }
                return;
            }

            if ("onchain_event".equals(type)) {
                if (!settings.isPaired()) return;
                String eventId = payload.optString("event_id");
                String stage = payload.optString("stage");
                String backend = payload.optString("backend");
                String network = payload.optString("network");
                long amount = payload.optLong("amount_sat");
                if (!OnchainEvent.valid(eventId, stage, backend, network, payload.optString("txid"), amount)) return;
                if (!settings.rememberEvent(eventId)) return;
                showOnchainNotification(eventId, stage, backend, network, payload.optString("txid"), amount, notificationFiat(payload, settings, amount));
                return;
            }

            if (!"payment_received".equals(type) || !settings.isPaired()) return;

            String eventId = payload.optString("event_id");
            if (!settings.rememberEvent(eventId)) return;
            String comment =
                    settings.showPaymentComments()
                            ? PaymentComment.sanitize(payload.optString("comment", ""))
                            : "";
            showPaymentNotification(
                    eventId,
                    Math.max(0, payload.optLong("amount_sat")),
                    payload.optString("method", "lightning"),
                    payload.optString("payment_type", "payment"),
                    payload.optString("backend", ""),
                    payload.optString("payment_hash", ""),
                    comment, notificationFiat(payload, settings, Math.max(0,payload.optLong("amount_sat"))));
        } catch (Exception error) {
            new PushSettings(this).setLastError(getString(R.string.push_message_invalid));
        }
    }

    @Override
    public void onUnregistered(String instance) {
        PushSettings settings = new PushSettings(this);
        if (!settings.isPairing()) settings.setLastError(getString(R.string.push_unregistered));
    }

    @Override
    public void onRegistrationFailed(FailedReason reason, String instance) {
        new PushSettings(this).setLastError(
                getString(R.string.push_registration_failed_detail, reason.toString()));
    }

    private String notificationFiat(JSONObject payload,PushSettings settings,long sats) {
        if (!settings.showFiat()) return "";
        JSONObject fiat=payload.optJSONObject("fiat");
        JSONObject rates=fiat==null?null:fiat.optJSONObject("rates");
        if (rates==null) return "";
        JSONObject fetched=fiat.optJSONObject("fetched_at");
        long asOf=fetched==null?fiat.optLong("as_of"):fetched.optLong(settings.fiatCurrency());
        String value=PaymentFiat.format(sats,settings.fiatCurrency(),rates.optString(settings.fiatCurrency(),""),
                asOf,System.currentTimeMillis()/1000,java.util.Locale.getDefault());
        return value.isEmpty()?"":getString(R.string.push_fiat_current,value);
    }

    private void showPaymentNotification(
            String eventId,
            long amountSat,
            String method,
            String paymentType,
            String backend,
            String paymentHash,
            String comment, String fiat) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        NotificationChannel channel = manager.getNotificationChannel(CHANNEL_ID);
        if (channel == null) {
            channel =
                    new NotificationChannel(
                            CHANNEL_ID,
                            getString(R.string.push_channel_name),
                            NotificationManager.IMPORTANCE_HIGH);
            channel.setDescription(getString(R.string.push_channel_description));
            channel.enableVibration(true);
            channel.setLightColor(Color.rgb(247, 147, 26));
            channel.enableLights(true);
            channel.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
            manager.createNotificationChannel(channel);
            channel = manager.getNotificationChannel(CHANNEL_ID);
        }

        // Android does not let an app overwrite an existing channel's privacy
        // behavior. If the user or OEM made this channel public, omit the
        // sensitive text entirely instead of relying on lockscreen redaction.
        String privateComment =
                channel != null
                                && channel.getLockscreenVisibility()
                                        == Notification.VISIBILITY_PUBLIC
                        ? ""
                        : comment;

        String amount = NumberFormat.getIntegerInstance().format(amountSat);
        String title = getString(R.string.push_payment_received_title, amount);
        String paymentDescription = getString(describePayment(method, paymentType));
        if ("lnd".equals(backend) || "phoenixd".equals(backend)) {
            paymentDescription += " · " + ("lnd".equals(backend) ? "LND" : "Phoenixd");
        }
        String body =
                privateComment.isEmpty()
                        ? paymentDescription
                        : getString(
                                R.string.push_payment_with_comment,
                                paymentDescription,
                                privateComment);
        if (channel != null && channel.getLockscreenVisibility()!=Notification.VISIBILITY_PUBLIC && !fiat.isEmpty()) body += " · " + fiat;
        String serverUrl = new ServerSettings(this).load();
        Uri.Builder destination = Uri.parse(
                (serverUrl == null ? "https://localhost" : serverUrl) + "/pay")
                .buildUpon().clearQuery().appendQueryParameter("view", "activity");
        // Older servers may omit the hash; keep the normal Activity fallback.
        if (paymentHash != null && paymentHash.matches("(?i)[0-9a-f]{64}")) {
            destination.appendQueryParameter("payment", paymentHash.toLowerCase(java.util.Locale.ROOT));
            if ("lnd".equals(backend) || "phoenixd".equals(backend)) {
                destination.appendQueryParameter("backend", backend);
            }
        }
        Intent open = new Intent(Intent.ACTION_VIEW, destination.build());
        PendingIntent pendingIntent =
                PendingIntent.getActivity(
                        this,
                        eventId.hashCode(),
                        open,
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification publicVersion =
                new Notification.Builder(this, CHANNEL_ID)
                        .setSmallIcon(R.drawable.ic_notification_bolt)
                        .setContentTitle(getString(R.string.push_private_title))
                        .setContentText(getString(R.string.push_private_body))
                        .setVisibility(Notification.VISIBILITY_PUBLIC)
                        .build();
        Notification.Builder notificationBuilder =
                new Notification.Builder(this, CHANNEL_ID)
                        .setSmallIcon(R.drawable.ic_notification_bolt)
                        .setContentTitle(title)
                        .setContentText(body)
                        .setAutoCancel(true)
                        .setCategory(Notification.CATEGORY_STATUS)
                        .setVisibility(Notification.VISIBILITY_PRIVATE)
                        .setPublicVersion(publicVersion)
                        .setContentIntent(pendingIntent);
        if (!privateComment.isEmpty()) {
            notificationBuilder.setStyle(new Notification.BigTextStyle().bigText(body));
        }
        manager.notify(eventId.hashCode(), notificationBuilder.build());
    }

    static int describePayment(String method, String paymentType) {
        if ("zap".equals(method) || "zap".equals(paymentType)) {
            return R.string.push_method_zap;
        }
        if ("amp".equals(method)) {
            return R.string.push_method_amp;
        }
        if ("bolt12".equals(method) || "offer".equals(paymentType)) {
            return R.string.push_method_bolt12;
        }
        if ("lightning_address".equals(method) || "lnurl".equals(method)) {
            return R.string.push_method_lightning_address;
        }
        if ("keysend".equals(method)) {
            return R.string.push_method_keysend;
        }
        return R.string.push_method_lightning;
    }

    private void showOnchainNotification(String eventId, String stage, String backend, String network, String txid, long amountSat, String fiat) {
        final String channelId = "onchain_activity";
        NotificationManager manager = getSystemService(NotificationManager.class);
        NotificationChannel channel = manager.getNotificationChannel(channelId);
        if (channel == null) {
            channel = new NotificationChannel(channelId, getString(R.string.push_onchain_channel_name), NotificationManager.IMPORTANCE_HIGH);
            channel.setDescription(getString(R.string.push_onchain_channel_description));
            channel.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
            channel.enableVibration(true);
            manager.createNotificationChannel(channel);
            channel = manager.getNotificationChannel(channelId);
        }
        int titleId;
        switch (stage) {
            case "confirmed": titleId = R.string.push_onchain_confirmed_title; break;
            case "lightning_available": titleId = R.string.push_onchain_available_title; break;
            case "sent": titleId = R.string.push_onchain_sent_title; break;
            case "sent_confirmed": titleId = R.string.push_onchain_sent_confirmed_title; break;
            default: titleId = R.string.push_onchain_received_title;
        }
        String amount = NumberFormat.getIntegerInstance().format(amountSat);
        String title = channel != null && channel.getLockscreenVisibility() == Notification.VISIBILITY_PUBLIC
                ? getString(R.string.push_onchain_private_title) : getString(titleId, amount);
        String body = getString(R.string.push_method_onchain) + " · " + ("lnd".equals(backend) ? "LND" : "Phoenixd") + " · " + network;
        if (channel != null && channel.getLockscreenVisibility()!=Notification.VISIBILITY_PUBLIC && !fiat.isEmpty()) body += " · " + fiat;
        String destination = ServerUrl.onchainNotification(new ServerSettings(this).load(), eventId);
        if (destination == null) return;
        Intent open = new Intent(Intent.ACTION_VIEW, Uri.parse(destination));
        PendingIntent pending = PendingIntent.getActivity(this, eventId.hashCode(), open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification publicVersion = new Notification.Builder(this, channelId)
                .setSmallIcon(R.drawable.ic_notification_bolt)
                .setContentTitle(getString(R.string.push_onchain_private_title))
                .setContentText(getString(R.string.push_onchain_private_body))
                .setVisibility(Notification.VISIBILITY_PUBLIC).build();
        Notification notification = new Notification.Builder(this, channelId)
                .setSmallIcon(R.drawable.ic_notification_bolt).setContentTitle(title).setContentText(body)
                .setVisibility(Notification.VISIBILITY_PRIVATE).setPublicVersion(publicVersion)
                .setAutoCancel(true).setCategory(Notification.CATEGORY_STATUS).setContentIntent(pending).build();
        manager.notify(backend + ":" + network + ":" + txid, 0, notification);
    }
}
