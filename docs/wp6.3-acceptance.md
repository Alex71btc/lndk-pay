# WP6.3 – DNSSEC and receiving/payment improvements

## Completed

- Strict DNSSEC validation for outgoing BIP353 payments.
- Strong cryptographic chain validation and root trust anchors.
- Signed CNAME, DNAME and positive wildcard support.
- Optional unsigned delegation compatibility, disabled by default.
- Explicit, single-use, payment-bound confirmation.
- DNSSEC setup guide and receiving address status.
- Independent public receiving protocol visibility.
- Fiat amount preview using the existing exchange rate cache.

## Automated acceptance

- Application: 952 tests, 949 passed, 3 skipped.
- Root/PWA: 11 passed.
- Native DNSSEC: 17 passed at WP6.3e.5.
- Companion: 62 passed at the previous checkpoint.

## Manual acceptance

Strict BIP353 and direct BOLT12 payments successfully tested
with Phoenixd and LND/LNDK, including repeated wallet switching.

## Outstanding release acceptance

1. Real end-to-end unsigned BIP353 payment and confirmation
   using an isolated, provably unsigned test delegation.

2. Investigate intermittent payment failure immediately after
   switching from Phoenixd to LND/LNDK.
   Readiness is a possible but unconfirmed cause.
   Track under WP6.2a.
   Never automatically retry uncertain payments.

No production DNSSEC downgrade is required for testing.
