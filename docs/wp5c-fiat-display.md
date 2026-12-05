# WP5c: fiat display verification

Existing functionality retained:

- One wallet unit selector (sats by default, BTC, fiat), browser-local currency,
  rate provider and balance-visibility settings, shared by Lightning and on-chain.
- Separate confirmed/unconfirmed amounts, Phoenixd deposit stages and fee credit.
- Lightning History retains sats and separately labels current fiat and historical
  daily references. On-chain History uses the wallet unit and has an explicit
  current/historical comparison. Historical daily opens or snapshots are reference
  values, not an exact intraday settlement quote.
- Existing provider cache, historical reference tables, wallet filters, CSV fields,
  export formats and transaction amounts are unchanged.
- Payment/receive amount inputs remain explicitly denominated in sats. Display
  preferences do not change signed payment amounts, invoice payloads or QR contents.
- Channel Liquidity remains in sats.

Corrections:

- Signed BTC amounts now format the absolute fractional component with a single
  leading sign, including withdrawals below one BTC.
- Switching currency/provider immediately repaints on-chain values while the new
  quote is pending; failed requests also repaint them.
- Invalid, nonpositive, wrong-currency, future or expired current quotes cannot be
  shown as a current fiat amount. Missing quotes fall back to sats, not zero.
  Existing refreshes perform this validation; no timers were added.

Companion adds an independent, default-off fiat toggle and local currency selector.
The private notification body labels a cached spot conversion as a current
approximation. Sats, payment comments and deep links keep their existing behavior.
No estimate is included in public lockscreen versions/channels. The optional push
metadata uses existing server cache entries only and never performs provider I/O.
Missing data on old servers is harmless. Notification generation and display never
write historical payment values. See the Companion README for cache availability
and local APK build instructions.

Manual acceptance: switch sats/BTC/fiat and EUR/USD on LND and Phoenixd, including
negative on-chain history amounts and confirmed/unconfirmed balances. Repeat with
hidden balances, a backend switch and unavailable rate service. Compare historical
labels and CSV values before/after a currency change. On the separate test app,
toggle fiat independently of comments, choose the same currency as the web wallet,
and verify incoming Lightning/on-chain notifications, delayed delivery and history
links. An old v0.4.2 server must continue to produce ordinary sats notifications.
Use the existing test environment; automated tests require no real payments.

## WP5c.1 follow-up

The first implementation did not report the Companion currency. EUR in the wallet
therefore populated EUR while an independently selected DKK could remain absent.
The existing authenticated capabilities report now carries `fiat_dkk` (or the
selected supported currency) only while enabled. Preference changes are reported
without re-pairing. Reports are serialized to prevent delayed requests from
restoring an obsolete selection. Old servers accept/ignore the optional capability.

The existing push worker starts at most one asynchronous refill using the existing
RateCache, aggregated across enabled devices. No provider request runs in payment
dispatch, no per-payment rate lookup is made and no additional timer is introduced.
Cache/provider TTL and cooldown remain authoritative. Disabled/revoked devices no
longer request currencies. Current quotes, history and CSV schemas are unchanged.

A second issue was the shared oldest timestamp across all push currencies. It
could age out a fresh DKK quote because EUR was older. New clients use per-currency
timestamps; the common timestamp remains for compatibility. Incoming and outgoing
on-chain stages use the same enrichment and formatting path. Tests cover decimal
DKK quotes and received/confirmed/sent/sent-confirmed stages. The exact cause of the
previous manually observed outgoing omission cannot be established without the
then-used quote age/currency/channel state; no direction-specific omission was
found. Public notification channels intentionally omit fiat as before.

Manual check: keep EUR in the web wallet, choose DKK in the updated test Companion,
allow background cache warm-up, then compare incoming and outgoing notifications.
Switch to another Companion currency, disable fiat, and reopen without re-pairing.
Test delayed/offline delivery still produces sats, and comments remain independent.
