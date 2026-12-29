# Android payment notifications

BOLT12 Pay can notify its Android Companion about newly settled incoming
Lightning payments and On-chain History. The feature is off until an authenticated administrator pairs a device.
It uses UnifiedPush and does not embed Firebase Cloud Messaging or another
mandatory third-party push SDK.

## Pairing

1. Save the public HTTPS BOLT12 Pay URL in the Companion.
2. Open **Android payment notifications** in the authenticated Pay UI.
3. Create a pairing QR or open the pairing link on the Android device.
4. Grant Android's notification permission and select or install a UnifiedPush
   distributor when prompted.
5. Return to the Pay UI to verify the paired device. A device can be revoked
   from either the server or the Companion.

The Companion's **Show payment comments** switch is off by default and is kept
in private Android app preferences. When enabled, it displays eligible comments
in the private notification body.

The one-time pairing token expires after ten minutes and is stored only as a
hash on the server. After pairing, the device receives a separate random token;
the server stores only its hash. Android backup and device-transfer export are
disabled for the Companion's local credentials.

## Data flow and privacy

For a newly settled incoming payment, the server queues this versioned payload:

```json
{
  "version": 1,
  "event_id": "random-id",
  "type": "payment_received",
  "amount_sat": 2100,
  "method": "bolt12",
  "payment_type": "offer",
  "comment": "Thanks for the coffee",
  "comment_source": "payer_note"
}
```

`comment` and `comment_source` are optional. Eligible sources are a real BOLT12
payer note (`payer_note`), an incoming Keysend TLV message (`keysend_message`),
a Lightning Address/LNURL comment (`lnurl_comment`), or the merchant-generated
description of a BOLT11 alias-fallback invoice created by this app
(`invoice_description`). The alias-fallback's technical prefix is removed, but
the alias and description remain visible. Arbitrary BOLT11 memos, offer
descriptions and other technical labels are not treated as payer comments. The
server normalizes whitespace, removes control characters and limits displayed
text to 160 Unicode characters.

The encrypted payload may carry a payment identifier and backend for the
authenticated History link. For native AMP, each new settled set has its own
event ID and opaque history identifier. Version 1.2.3 (code 22) displays
**AMP Payment Received** for method `amp`. Older versions can show the same
receipt as a Lightning payment. Push amounts use whole sats, truncated toward
zero. See the receiving history for exact amounts. An initial historical
import does not generate a backlog of alerts.

The payload omits the invoice, raw memo or payer-note field, counterparty,
Nostr event, raw AMP Set-ID and NWC connection. Web Push encrypts it for the
paired app before it leaves BOLT12 Pay. The selected distributor can still
observe delivery metadata such as timing, the opaque endpoint, source IP and
ciphertext size; it cannot read the encrypted payload. The Android switch
controls local display. Regardless of that switch, the public lockscreen version
remains the generic **Incoming Lightning payment** notice. If the existing Android
notification channel is configured as public, the Companion omits the comment
from the notification entirely.

Android uses the private notification while the device is trusted or unlocked
and the generic public version on a secure lockscreen. The app cannot override an
existing channel's settings after creation, and the user or device vendor retains
ultimate control over lockscreen display. An open-lock icon can therefore mean
that biometric or trusted-device authentication has already unlocked private
content even though the lockscreen UI is still visible.

The VAPID private key is stored in the existing LND-bound encrypted secret
store. Push endpoints must use HTTPS. Literal and DNS-resolved private,
loopback, link-local and other non-public destinations are rejected, and push
delivery does not follow HTTP redirects.

## Reliability

- Payment hashes deduplicate the server queue, but are never sent to Android.
- A newly settled, still-unclassified BOLT11/BOLT12 event waits up to 15 seconds
  for payer-note reconciliation. The same persisted event and event ID are
  updated only before its first delivery attempt; it is never sent a second time
  merely because metadata arrived late.
- Failed deliveries use bounded exponential retries with at most 12 attempts;
  accepted Web Push messages have a 24-hour distributor TTL.
- Invalid or expired endpoints are disabled automatically.
- Android keeps the most recent event IDs and suppresses duplicate notices.
- A notification opens the existing Pay UI; it never initiates a payment.

Delivery is best-effort. The Lightning History in BOLT12 Pay remains the source
of truth if the phone, distributor or public server is unavailable.

## On-chain events

The wallet observer records these stages for LND and Phoenixd in a persistent
SQLite ledger. Observation continues with the browser closed. Incoming Phoenixd
receipts require a saved native receiving address; manually imported watches
and channel-close returns are not announced as payments received.

| Stage | Meaning |
| --- | --- |
| `received` | A new incoming transaction was observed |
| `confirmed` | A previously observed deposit has its first block confirmation |
| `lightning_available` | Exact deposit input and confirmed Phoenixd channel funding prove the splice completed |
| `sent` | A withdrawal was accepted and has a TXID |
| `sent_confirmed` | The withdrawal has its first block confirmation |

Confirmation is a separate event from Lightning availability. An availability
notice does not assert that the original gross deposit amount is the net
Lightning credit. Outgoing notices use the recipient amount, excluding the
network fee; the transaction view shows the full wallet debit separately.

The initial history is a silent baseline. Later imports of old confirmed
transactions remain silent, while transactions initially pending may still
announce their first confirmation. Stable event IDs bind wallet/node, network,
TXID and stage; browser views and encrypted push use the same ID. Changing an
explorer, restarting the app, repeated polling or re-observing the same stage
does not create a second event. New device pairings receive no earlier backlog.
Paused or removed Phoenixd wallets are excluded again at delivery time.

On-chain encrypted payloads have type `onchain_event` and contain only event ID,
stage, amount, direction, backend type, network and TXID. No receiving address,
node identity, credentials, preimage or raw daemon response is included. Delivery
uses the existing encrypted UnifiedPush/WebPush channel; an ntfy distributor
receives ciphertext rather than a second plaintext notification. No new public
ntfy topic is required.

The Companion uses a separate **On-chain History** Android channel. A new stage
updates the existing notification for that wallet type/network/TXID. The public
lockscreen version is generic. Opening a notice navigates to authenticated,
read-only transaction details via `/pay?view=onchain&event=…`; it never changes
the selected payment backend or initiates a payment. If current node details
are unavailable, the last-known event is explicitly labelled stale.

For historical context, the initial on-chain development Companion is version 1.2.0 (code 18). The parallel
debug build uses `com.bolt12pay.companion.test` and label **BOLT12 Pay (Test)**;
it requires its own pairing and does not replace the published Companion.
Old Companion builds ignore the new event type. A production update must use
the existing release signing key. Android unit tests and lint pass. On 24 November 2026 the user confirmed phone
receipt through ntfy and a subsequent transaction-confirmation notification.
Tapping the notice to inspect the exact transaction remains a separate live check.


## Companion version guidance

The server records optional, bounded version name/code and capability metadata
for each paired device. `onchain_v1` plus version code 18 or later identifies
support for the on-chain event type (Companion 1.2.0). Existing device rows
migrate with unknown metadata, preserving tokens and Lightning deliveries.
Unknown versions are labelled **version not reported**, not falsely declared
outdated. Disabled devices do not trigger an update warning.

Pairing and renewal can report metadata through direct registration or the
authenticated encrypted browser handoff. A `client_info=1` pairing parameter
negotiates the browser extension; new Companions still produce legacy envelopes
for old servers. Already paired Companions can report their version on launch
or **Refresh status** using their device bearer token. Metadata reporting does
not replace the endpoint, re-enable a disabled device or change any wallet.
Offline/old servers do not break the established subscription. If direct
reporting cannot reach a browser-only server, a fresh pairing on the updated
server carries metadata through its authenticated browser handoff.

Pay shows an inline notice near the wallet and individual compatibility details
in Android notifications. It refreshes while the notice or device section is
visible. Successful reporting clears it without forcing a new pairing. The
current development build is 1.2.0, code 19, using the same parallel test package.
The matching production APK must be signed and shipped with the next release;
the published download remains unchanged during development. A version notice
does not claim that the old bundled APK can install the new feature.


Live acceptance on 24 November 2026 also covered the version guidance: after
installing the new Companion before restarting the server app, the device first
showed an unknown version. Using **Refresh status** in the Companion reported
1.2.0 and changed the device to **On-chain notifications supported**. This is the
expected transition from absent metadata to reported capabilities. It does not
verify the APK signature or independently attest the device software.
