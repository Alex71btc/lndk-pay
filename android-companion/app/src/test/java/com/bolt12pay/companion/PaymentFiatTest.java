package com.bolt12pay.companion;
import static org.junit.Assert.*;
import org.junit.Test;
import java.util.Locale;

public final class PaymentFiatTest {
    @Test public void currenciesAndAmountsUseCurrentServerRate() {
        assertEquals("€50.00",PaymentFiat.format(100000,"eur","50000",1000,1001,Locale.US));
        assertEquals("$50.00",PaymentFiat.format(100000,"usd","50000",1000,1001,Locale.US));
        assertEquals("<€0.01",PaymentFiat.format(1,"eur","50000",1000,1001,Locale.US));
        assertEquals("€0.01",PaymentFiat.format(10,"eur","50000",1000,1001,Locale.US));
        assertEquals("€0.00",PaymentFiat.format(0,"eur","50000",1000,1001,Locale.US));
        assertTrue(PaymentFiat.format(100000,"eur","50000",1000,1001,Locale.GERMANY).contains("50,00"));
    }
    @Test public void staleMissingMalformedAndUnsupportedQuotesAreOmitted() {
        for(String rate:new String[]{null,"","NaN","Infinity","-5","0","<script>","99999999999999999"})
            assertEquals("",PaymentFiat.format(100000,"eur",rate,1000,1001,Locale.US));
        assertEquals("",PaymentFiat.format(100000,"eur","50000",1000,1300,Locale.US));
        assertEquals("",PaymentFiat.format(100000,"eur","50000",1400,1300,Locale.US));
        assertEquals("",PaymentFiat.format(100000,"btc","50000",1000,1001,Locale.US));
        assertEquals("",PaymentFiat.format(-1,"eur","50000",1000,1001,Locale.US));
    }
    @Test public void decimalDkkQuoteWorksForReceiptAndWithdrawalAmounts() {
        String value=PaymentFiat.format(100000,"dkk","375000.12345678",1000,1001,Locale.US);
        assertTrue(value.contains("375.00"));assertTrue(value.contains("DKK"));
        assertEquals("",PaymentFiat.format(100000,"eur","50000",702,1003,Locale.US));
        assertFalse(PaymentFiat.format(100000,"dkk","375000.12345678",1000,1003,Locale.US).isEmpty());
    }

    @Test public void fiatSettingsPersistIndependentlyOfCommentsAndPairing() {
        android.content.SharedPreferences prefs=PushSettingsTest.inMemoryPreferences();
        PushSettings settings=new PushSettings(prefs);
        assertFalse(settings.showFiat());assertEquals("eur",settings.fiatCurrency());
        settings.setShowFiat(true);settings.setFiatCurrency("usd");
        settings.setShowPaymentComments(true);settings.setShowPaymentComments(false);settings.clearRegistration();
        PushSettings reopened=new PushSettings(prefs);
        assertTrue(reopened.showFiat());assertEquals("usd",reopened.fiatCurrency());
        reopened.setFiatCurrency("xxx");assertEquals("usd",reopened.fiatCurrency());
        reopened.setShowFiat(false);assertFalse(new PushSettings(prefs).showFiat());
    }
}
