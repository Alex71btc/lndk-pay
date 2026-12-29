# WP4a.5 — Notification signing and shared Nostr session

## Practical baseline and findings

The maintainer confirmed the WP4a.4 navigation, extension login, Primal QR
and direct link, Amethyst bunker on the second attempt, switching, disconnect,
identity preselection, mobile publication, confetti and persistent signer setup.
This does not establish a successful unattended encrypted message.

The reported Amethyst observation cannot be attributed to one path from
a device notification alone. A later notification with a stored key is also
insufficient evidence that the key was used. No live Zap was generated.
The review found redundant settings and misleading readiness text based on
the presence of two keys. It found no missing remote crypto operation.

In app/backend/app.py a verified Zap request records its recipient, plan
and notification revision. Settlement processing signs the normal kind 9735
receipt with the app identity and records relay acknowledgements before
_deliver_zap_notification. Native client presentation depends on receipt
delivery and client behavior. Companion uses its independent push path.
An optional kind 4 DM is a separate operation. The delivery policy can
disable it or restrict it to integrated, external or both destinations.
Changing the signer does not change this policy.

_notification_identity selects exactly one configured identity. Legacy
installations retain the existing personal-then-app selection. Explicit
personal selection checks the saved public key. Remote selection does not
read a personal nsec for delivery. _prepare_remote_dm and
nip46_signer.notification_event verify get_public_key, use nip04_encrypt
and request only sign_event:4. The remote signer necessarily sees plaintext.
The signed event must match the intended sender, recipient and content.
A separate encrypted client credential survives restart after store unlock.
Interactive login grants no such permission. No fallback from remote to
local on failure. Queue revision, recipient, privacy and permission checks
fence changes. Preparation has bounded retries, an uncertain signature is
not requested again and delivery retries reuse the signed event. External
client display and exactly-once delivery cannot be guaranteed.

## Changes

- Both HTML managers use the same session API, connection controller and
  nostr-connection.css. The two shared sections offer a small cyan login
  action. No admin login, interactive signer or durable authorization is
  created by switching managers. Tabs sharing one Pay session share a slot.
  Different logins have separate slots. Notification pairing has its own
  scope. Each BunkerSession has a client key and subscription, RPC requests
  have random IDs and cancellation checks connection identity. Concurrent
  replacements within a shared session can supersede an earlier attempt.
  The reported Amethyst retry has no established cause across sessions.
- notification-signer.js and shared-tools.js separate stored-key status
  from configured signing. The optional panel exposes personal key entry
  or remote setup, replacement, permission check and disconnect. The app
  signer remains selectable with separate key-store controls. The dedicated
  removal action remains visible for removable keys even in remote mode.
  Environment, locked and legacy restrictions remain. Saving a key and
  selecting it for an explicit profile are separate decisions. Permission
  checks sign a disposable sample after consent and do not deliver it.
- app.py projects the last confirmed signed head for the assigned public
  key and exact NIP-05 name/domain. Pending, conflicting, malformed and
  missing evidence stays neutral. No per-card relay traffic. The dot shows
  last confirmation, not global visibility or continuous verification.
  An explicit read can discover external changes. nostr-publication.js and
  zap-activation.js update the dot on read, positive ACK, removal and
  uncertainty. A failed read does not delete durable historical evidence.
- Five language catalogs and generated assets updated. Console 45, Pay
  109, shared tools 27, connection JS 4 and CSS 1, notification signer 2,
  publication 8 and Zap activation 15. Both managers and the relay page
  reference the applicable revisions. Publication animation unchanged.

## Verification and handoff

Local log wp4a5-local.P4ZjKZ.log passed 106 targeted Python tests, seven
host tests and seven JS suites, syntax checks, PWA checks and catalog
validation (733 Console and 1,574 Pay keys per language). New coverage
includes pairing from an empty personal key slot, removal with an active
remote profile, synthetic signed and decrypted DM, exact address evidence,
partial ACK, pending and removal, contextual login and language changes.
The existing subprocess test reopens encrypted credentials with a test
unlock key. It is not a full container restart. Test peers were synthetic.

Firefox headless screenshots of isolated German components at 390×844
and 1280×920 were inspected for Wallet navigation, session controls,
signer settings and address dots. Synthetic responses and fixture controls
were used. These are not live authenticated device checks.

Docker access denied locally. Both external scripts pass shell syntax
checks and the restart script's source validation passed. Run verify-wp4a5.sh
then restart-wp4a5-test-instances.sh --check and only then the restart.
No release runtime or practical acceptance claimed.

1. Check one interactive identity across both managers and a separate
   browser session without inheritance. Check both contextual entry points.
2. Check configured signer and actual delivery settings separately. With
   explicit consent test permissions, then optionally remove only the
   personal key after ensuring independent recovery. Verify the app signer,
   remote identity and settings after restart and unlock.
3. Compare a known published address with an unpublished one and reload.
   Do not send messages or publish/remove real claims without approval.
4. For a separately approved live Zap distinguish receipt, native alert,
   encrypted chat message and Companion push. Record only non-sensitive
   outcomes. Keep real signer availability and background approval open.
