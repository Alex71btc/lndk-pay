# WP4a.4 — Nostr sessions and Zap notification signing

Base 3700bd55bc3a30e27f6b7fe74b517ea8a0f3b948, feat/v0.4.6-wp1a.
Development review only. Maintainer acceptance is outstanding.

## Evidence and scope

The maintainer confirmed WP4a.3 browser signing with Alby and mobile bunker
connection with Amethyst. Neither result proves unattended notification
signing. The existing publication animation, Pay login, NWC, AMP, LNDK
and Android Companion implementation stay separate.

The old menu selected the first element with aria-controls, including the
new profile button. header-nav.js now binds only to a button controlling
the actual local panel. The five users are landing, wallet, setup,
address manager and relay manager. The header uses the existing Nostr SVG
as a cyan mask, 36 px desktop and 44 px on small or coarse-pointer devices.

The WP4a.3 trace from the existing instance reached connecting at +19 ms,
reconnecting at +5057 ms and connecting again at +6057 ms. Browser polling
continued. The first attempt failed before subscribed. That marker follows
the REQ send, so the trace cannot implicate EOSE, an AUTH response, or
scanning. The old retry loop repeatedly used the same endpoint. DNS and
WebSocket opening each had a five-second limit. The trace alone cannot
distinguish them.

The maintainer then ran the read-only Docker probe on both installations.
Each name resolved to one public IPv4 address. For relay.nsec.app the
WebSocket attempt timed out at +5.09 s (existing) and +5.05 s (fresh).
Independent TCP connections to that validated endpoint also timed out
after five seconds. The failure is reproducible before TLS, REQ, AUTH
or EOSE. Its network-side origin is unknown. For relay.nip46.com TLS,
hostname, WebSocket upgrade and REQ succeeded on both. Matching EOSE
arrived at +0.91 s and +0.94 s. This proves readiness for the tested
subscription, not delivery of a signer response or write access.

Both pairing forms expose a fixed relay or automatic selection. Automatic
mode initially tries relay.nip46.com and can switch once to relay.nsec.app
before the first ready state. A fresh client and secret replace the
unreleased offer. No link contains an unconfirmed subscription. Once an
offer became available the target stays fixed even during reconnects.
The five-minute deadline covers the entire attempt. TLS validation,
IP pinning, public-only DNS policy and redirect rejection remain mandatory.
Only matching EOSE opens the QR gate. AUTH/NOTICE frames are diagnostic,
CLOSED is a rejection. The browser requests the offer until an actual
image source attribute exists. No silent retries of signature requests.

## Two separate permissions

The application session can supply the public key for an empty identity
or address field on explicit request. An existing value is preserved.
NIP-05 setup does not require the user to sign a Nostr event. Public
address claims retain their existing address and HTTPS proof checks.
Expert proof changes can now use a matching interactive session too.
The preview binds the Pay session, selected signer, intended change,
revision and unsigned event. Completion consumes it once and rechecks
the exact signature, relay state and current assignment. Expiry or
disconnect does not select a local key in its place.

Zap Notifications has a separate selector. Existing installations with
no saved selection keep the original personal-first, app-second behavior.
An explicit local selection pins the corresponding public identity.
Changing mode does not delete the user's saved nsec. With a remote signer
the interactive npub is a suggestion only. The operator pairs a separate
client via QR, same-device link or bunker URL under scope=notification.
Session expiry clears temporary credentials, never the active background
client. Pairing alone does not save anything.

The two POST endpoints under /api/admin/notification-signer/ are status
and select. Pay auth and CSRF are mandatory, changes require confirmation,
secure transport, revision and identity checks. Activation and explicit
retest use a fixed sample encrypted for a disposable public key and
signed as kind 4. The sample is discarded without publication. No caller
can choose its text, target or kind. A successfully authorized client key,
remote service pubkey, user pubkey, selected relay and revision are sealed
in the existing secret store under nostr_notification_signer_encrypted.
The one-use link and pairing secret are discarded. No external personal
private key is requested. Disconnect replaces the encrypted selection
with an off state and invalidates pending pairings. Revoke the grant on
the signer as well. A locked store cannot sign. The encrypted store must
unlock normally after restart.

## Delivery and limits

The existing Zap queue carries the selection revision. The normal worker
checks settlement and delivery policy. Up to three independent remote
preparations use the existing pinned WSS transport and bounded encrypted
kind-24133 RPC. Each rechecks get_public_key, then asks for nip04_encrypt
and sign_event limited to kind 4. The signer sees plaintext. The app
checks ciphertext/IV shape and size, exact content, timestamp, recipient,
kind, signer, event ID and signature. Only the recipient or signer can
independently verify that ciphertext decrypts to the requested plaintext.
Trust in the external signer is required.

The queue uses compare-and-swap before disclosure, before requesting a
signature and when saving the result. A durable pending marker prevents
re-signing after an uncertain request. Before that boundary the client
can retry with backoff up to five preparation attempts. Exhaustion or
uncertain signing can leave a DM undelivered. Delivery retries use the
same signed event. No exactly-once claim is made for external delivery.
Already transmitted requests cannot be recalled. Receipt creation and
first delivery run before DM preparation. Local staging still requires
the authorized sender, recipient and verified payment. A changed signer
revision or revoked delivery policy cannot redirect pending DMs.

## Upstream review

- [NIP-46](https://github.com/nostr-protocol/nips/blob/master/46.md) distinguishes service and user keys and defines the encryption RPC.
- [Amber request mapping](https://github.com/greenart7c3/Amber/blob/d831b37cd54953243c9c0ea8dc89283b7c6bc474/common/src/main/kotlin/com/greenart7c3/nostrsigner/common/Nip46Requests.kt) and [request handling](https://github.com/greenart7c3/Amber/blob/d831b37cd54953243c9c0ea8dc89283b7c6bc474/app/src/main/java/com/greenart7c3/nostrsigner/service/BunkerRequestUtils.kt) include NIP-04, signing and public key operations.
- [Primal Android response builder](https://github.com/PrimalHQ/primal-android-app/blob/3d55fd8034b86179c3f8c2adfc48b226e41fe629/data/account/repository/src/commonMain/kotlin/net/primal/data/account/repository/builder/RemoteSignerMethodResponseBuilder.kt) handles all three operations.
- [Amethyst permission mapping](https://github.com/vitorpamplona/amethyst/blob/73a894d0442e64172395878aa2c6465ad5832464/commons/src/commonMain/kotlin/com/vitorpamplona/amethyst/commons/connectedApps/nip46/Nip46PermissionAuthorizer.kt) recognizes per-kind signing and maps NIP-04 encryption to its encryption grant. Signers can group permissions more broadly. Inspect the displayed grants before approving.

Source support alone cannot establish background availability, automatic
approval or compatibility with a specific installed version. Some signers
require prompts or additional web authorization. Arbitrary auth URLs
are never followed. The service must stay online and allow these operations.

## Verification and handoff

The last local run (wp4a4-local.UYWbgu.log) passed 102 targeted Python
tests, five additional host tests, seven JS scenario suites, inline and
standalone syntax checks, PWA checks and 1,567 Pay translations in five
languages. The test scripts use synthetic keys and isolated temporary
storage. Tests include simulated first-relay timeout, a fresh second
offer gated on exact EOSE, AUTH before EOSE, denial, no switching after
QR release, interactive expert signing, queue isolation, real signed
and encrypted RPC responses from a simulated peer, tampering, failed
permission checks, repeated delivery of the identical event, revocation
and fresh-process reopening of the encrypted client with the test key.
The subprocess check does not exercise a live container or real LND unlock.

Firefox screenshots of isolated German components at 1280×860 and 390×844
were inspected for disconnected/connected headers, selection, waiting QR,
extension error and notification settings. The header measured 36/44 px.
Navigation and profile toggles were exercised in the browser, with stub
logout and language handlers. The mobile identity wrap, dark selectors,
and duplicate form IDs in the combined manager were corrected. Screenshots
used synthetic HTTP replies before the final automatic relay option was
added. No live admin logout or real signer authorization was performed.

Files include app/backend/app.py and nip46_signer.py, header-nav.js,
nostr-connection.js, notification-signer.js and shared-tools.js, the
admin, relay and public templates, the five Pay catalogs and generated
asset, focused Python/JS tests and PWA URL checks. Helpers beside this
worktree are verify-wp4a4.sh, restart-wp4a4-test-instances.sh (--check
for inspection), diagnose-wp4a4.sh and diagnose-wp4a4.js. The Docker
socket is unavailable to the development session. The maintainer's
read-only probe confirmed existing mounts, containers and stopped backup.
Release-image execution and restart on this revision remain outstanding.

1. Run the release verification, then check and restart both existing
   instances. Check the menu, profile, language and logout separately.
2. With the phone app closed choose automatic QR. The code should appear
   before scanning. Check cancellation, then pair with a synthetic
   identity, verify the displayed method and re-open the manager.
3. Check identity selection on an empty field and with an existing
   assignment. Stop before publishing or removing any real claim.
4. Confirm the previous notification signer is unchanged. With a
   dedicated synthetic signer, review the separate notification permission.
   Capability testing signs a non-delivered sample only with explicit
   approval. Check rejection, disconnect, admin logout and restart after
   unlock. A real notification, payment or publication needs further
   explicit permission. No real-device or release acceptance is claimed.
