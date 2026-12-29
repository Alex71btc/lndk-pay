package com.bolt12pay.companion;

import static com.bolt12pay.companion.PushServiceImpl.describePayment;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.SharedPreferences;

import org.junit.Test;

public final class PaymentNotificationTest {
    @Test
    public void onlyExactAmpMethodSelectsAmp() {
        assertEquals(R.string.push_method_amp, describePayment("amp", "invoice"));
        assertEquals(R.string.push_method_amp, describePayment("amp", null));
        assertEquals(R.string.push_method_lightning, describePayment("AMP", "invoice"));
        assertEquals(R.string.push_method_lightning, describePayment("bolt11", "amp"));
    }

    @Test
    public void zapKeepsPriority() {
        assertEquals(R.string.push_method_zap, describePayment("zap", "invoice"));
        assertEquals(R.string.push_method_zap, describePayment("amp", "zap"));
    }

    @Test
    public void existingMethodsAndFallbackRemainDistinct() {
        assertEquals(R.string.push_method_bolt12, describePayment("bolt12", "invoice"));
        assertEquals(R.string.push_method_bolt12, describePayment("lightning", "offer"));
        assertEquals(R.string.push_method_lightning_address, describePayment("lnurl", "invoice"));
        assertEquals(R.string.push_method_lightning_address, describePayment("lightning_address", "invoice"));
        assertEquals(R.string.push_method_keysend, describePayment("keysend", "payment"));
        for (String method : new String[] {"bolt11", "mpp", "lightning", "unknown", "", null}) {
            assertEquals(R.string.push_method_lightning, describePayment(method, "invoice"));
        }
    }

    @Test
    public void separateAmpEventsSurviveSettingsRecreationAndRejectRedelivery() {
        SharedPreferences store = PushSettingsTest.inMemoryPreferences();
        PushSettings settings = new PushSettings(store);
        assertTrue(settings.rememberEvent("amp-set-a"));
        assertFalse(settings.rememberEvent("amp-set-a"));
        assertTrue(settings.rememberEvent("amp-set-b"));
        PushSettings reopened = new PushSettings(store);
        assertFalse(reopened.rememberEvent("amp-set-a"));
        assertFalse(reopened.rememberEvent("amp-set-b"));
    }
}
