package com.bolt12pay.companion;

import java.math.BigDecimal;
import java.text.NumberFormat;
import java.util.Currency;
import java.util.Locale;

/** Formats an optional current server estimate; never resolves a rate. */
final class PaymentFiat {
    static final String[] CURRENCIES="aed ars aud bdt bhd bmd brl cad chf clp cny czk dkk eur gbp gel hkd huf idr ils inr jpy krw kwd lkr mmk mxn myr ngn nok nzd php pkr pln rub sar sek sgd thb try twd uah usd vef ves vnd zar".split(" ");
    static boolean supported(String code) {
        for (String value:CURRENCIES) if (value.equals(code)) return true;
        return false;
    }
    static String format(long sats,String code,String rate,long asOf,long now,Locale locale) {
        if (!supported(code) || sats<0 || asOf<=0 || asOf>now+60 || now-asOf>=300
                || rate==null || !rate.matches("[0-9]{1,16}(?:\\.[0-9]{1,16})?")) return "";
        try {
            BigDecimal price=new BigDecimal(rate);
            if (price.signum()<=0 || price.compareTo(new BigDecimal("1e15"))>0) return "";
            NumberFormat format=NumberFormat.getCurrencyInstance(locale);
            format.setCurrency(Currency.getInstance(code.toUpperCase(Locale.ROOT)));
            format.setRoundingMode(java.math.RoundingMode.HALF_UP);
            format.setMinimumFractionDigits(format.getCurrency().getDefaultFractionDigits());
            format.setMaximumFractionDigits(format.getCurrency().getDefaultFractionDigits());
            BigDecimal value=BigDecimal.valueOf(sats).multiply(price).movePointLeft(8);
            BigDecimal cent=BigDecimal.ONE.movePointLeft(format.getMaximumFractionDigits());
            return value.signum()>0 && value.compareTo(cent.divide(BigDecimal.valueOf(2)))<0
                    ? "<"+format.format(cent) : format.format(value);
        } catch (IllegalArgumentException error) { return ""; }
    }
}
