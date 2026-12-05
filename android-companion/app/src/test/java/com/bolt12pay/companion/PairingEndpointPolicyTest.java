package com.bolt12pay.companion;

import static org.junit.Assert.*;
import android.content.SharedPreferences;
import org.junit.Test;

public final class PairingEndpointPolicyTest {
    private static final String PUBLIC = "https://pay.example.test";
    private static final String LOCAL = "https://192.168.1.20:8092";
    private static final String KEY = "synthetic-key-one";

    private PushSettings paired(SharedPreferences preferences) {
        PushSettings settings = new PushSettings(preferences);
        settings.savePending("synthetic-old-pair", KEY, "Synthetic phone", true, PUBLIC, false);
        settings.saveBrowserSubscription("https://push.example.test/old", "synthetic-p256dh", "synthetic-auth");
        settings.saveDeviceToken("synthetic-device-token");
        return settings;
    }

    @Test public void initialPairingKeepsTheQrOriginAndRequiresNoExtraChoice() {
        assertFalse(PairingEndpointPolicy.needsConfirmation(null, PUBLIC));
        assertFalse(PairingEndpointPolicy.needsConfirmation(null, LOCAL));
        PushSettings settings = new PushSettings(PushSettingsTest.inMemoryPreferences());
        settings.savePending("synthetic-first-pair", KEY, "Synthetic phone", true, LOCAL, false);
        assertEquals(LOCAL, settings.connection(LOCAL).serverUrl);
        assertEquals("synthetic-first-pair", settings.connection(LOCAL).pairingToken);
        assertFalse(settings.isPaired());
    }

    @Test public void sameHttpsOriginDoesNotReplaceTheSavedAddress() {
        assertFalse(PairingEndpointPolicy.needsConfirmation(PUBLIC, PUBLIC));
        assertFalse(PairingEndpointPolicy.needsConfirmation(PUBLIC, "https://PAY.EXAMPLE.TEST:443/"));
        assertTrue(PairingEndpointPolicy.needsConfirmation(PUBLIC, "https://pay.example.test:8443"));
    }

    @Test public void differentOriginsAlwaysNeedAnExplicitInstanceDecision() {
        for (String saved : new String[]{PUBLIC, LOCAL, "https://umbrel.local"}) {
            for (String proposed : new String[]{PUBLIC, LOCAL, "https://other.example.test"}) {
                assertEquals(!ServerUrl.sameOrigin(saved, proposed), PairingEndpointPolicy.needsConfirmation(saved, proposed));
            }
        }
        // A public VAPID key can be copied into a link; it never waives the host decision.
        assertTrue(PairingEndpointPolicy.needsConfirmation(PUBLIC, LOCAL));
        assertFalse(PairingEndpointPolicy.canRetainRegistration(PUBLIC, LOCAL, KEY, KEY, true, true));
    }

    @Test public void repeatPairingPreservesActiveNotificationsAndPrivacyPreferences() {
        SharedPreferences preferences = PushSettingsTest.inMemoryPreferences();
        PushSettings settings = paired(preferences);
        settings.setShowPaymentComments(true);
        assertTrue(settings.rememberEvent("synthetic-seen-event"));
        settings.savePending("synthetic-repeat-pair", KEY, "Synthetic phone", true, PUBLIC, true);
        PushSettings reopened = new PushSettings(preferences);
        assertTrue(reopened.isPaired());
        assertTrue(reopened.isPairing());
        assertTrue(reopened.showPaymentComments());
        assertFalse(reopened.rememberEvent("synthetic-seen-event"));
        assertEquals("synthetic-device-token", reopened.connection(PUBLIC).deviceToken);
        reopened.saveBrowserSubscription("https://push.example.test/old", "synthetic-p256dh", "synthetic-auth");
        assertTrue(reopened.hasPendingBrowserAction());
        assertEquals("pair", reopened.browserOperation());
    }

    @Test public void certificateAndConnectionFailuresDoNotSwitchOrClearTheActiveRegistration() {
        PushSettings settings = paired(PushSettingsTest.inMemoryPreferences());
        settings.savePending("synthetic-repeat-pair", KEY, "Synthetic phone", true, PUBLIC, true);
        for (String failure : new String[]{"synthetic TLS verification failure", "synthetic connection unavailable"}) {
            PushSettings.Connection connection = settings.connection(PUBLIC);
            settings.setLastError(connection, failure);
            assertEquals(PUBLIC, settings.connection(PUBLIC).serverUrl);
            assertEquals("synthetic-device-token", settings.deviceToken());
            assertEquals("synthetic-repeat-pair", settings.pairingToken());
            assertNull(settings.connection(LOCAL));
        }
    }

    @Test public void explicitSameInstanceAddressChangeRebindsOnlyAfterTheChoice() {
        PushSettings settings = paired(PushSettingsTest.inMemoryPreferences());
        PushSettings.Connection old = settings.connection(PUBLIC);
        assertNull(settings.connection(LOCAL));
        settings.rebindServer(LOCAL);
        assertEquals("synthetic-device-token", settings.connection(LOCAL).deviceToken);
        assertEquals(LOCAL, settings.connection(LOCAL).serverUrl);
        assertNull(settings.connection(PUBLIC));
        assertFalse(settings.isCurrent(old));
    }

    @Test public void pairingAnotherInstanceDoesNotReusePreviousTokensOrSeenEvents() {
        PushSettings settings = paired(PushSettingsTest.inMemoryPreferences());
        settings.setShowPaymentComments(true);
        settings.rememberEvent("synthetic-old-event");
        settings.savePending("synthetic-other-pair", "synthetic-other-key", "Synthetic phone", true, LOCAL, true);
        assertNull(settings.connection(PUBLIC));
        assertEquals("", settings.connection(LOCAL).deviceToken);
        assertEquals("synthetic-other-pair", settings.connection(LOCAL).pairingToken);
        assertTrue(settings.showPaymentComments());
        assertTrue(settings.rememberEvent("synthetic-old-event"));
        assertFalse(settings.isPaired());
    }

    @Test public void staleResponsesAndConfirmationsCannotOverwriteNewPairing() {
        PushSettings settings = paired(PushSettingsTest.inMemoryPreferences());
        PushSettings.Connection old = settings.connection(PUBLIC);
        settings.savePending("synthetic-new-pair", KEY, "Synthetic phone", true, PUBLIC, true);
        settings.saveDeviceToken(old, "synthetic-stale-token");
        settings.setLastError(old, "synthetic-stale-error");
        settings.setClientInfoSupported(old, true);
        assertFalse(settings.clearRegistration(old));
        settings.confirmPairing("synthetic-old-pair", "synthetic-stale-confirmation");
        assertEquals("synthetic-device-token", settings.deviceToken());
        assertEquals("synthetic-new-pair", settings.pairingToken());
        assertEquals("", settings.lastError());
        assertFalse(settings.clientInfoSupported());
        PushSettings.Connection pending = settings.connection(PUBLIC);
        settings.confirmPairing("synthetic-new-pair", "synthetic-new-device");
        settings.saveDeviceToken(pending, "synthetic-delayed-token");
        assertEquals("synthetic-new-device", settings.deviceToken());
        assertFalse(settings.isPairing());
    }

    @Test public void legacyCredentialsBindToTheExistingOriginBeforeNewPairing() {
        PushSettings settings = new PushSettings(PushSettingsTest.inMemoryPreferences());
        settings.savePending("synthetic-legacy-pair", KEY, "Synthetic phone", false);
        settings.saveDeviceToken("synthetic-legacy-device");
        assertEquals("synthetic-legacy-device", settings.connection(PUBLIC).deviceToken);
        assertNull(settings.connection(LOCAL));
        assertNull(settings.connection("http://pay.example.test"));
        assertNull(settings.connection("https://user:password@other.example.test"));
    }

    @Test public void changingKeyOrPairingModeDoesNotKeepOldNotificationCredentials() {
        for (boolean changeKey : new boolean[]{true,false}) {
            PushSettings settings = paired(PushSettingsTest.inMemoryPreferences());
            settings.savePending("synthetic-new-pair", changeKey ? "synthetic-other-key" : KEY,
                    "Synthetic phone", changeKey, PUBLIC, true);
            assertEquals("",settings.deviceToken());
        }
    }
}
