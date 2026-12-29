# WP4a.3 — Nostr connection reliability and wallet UX

Base `3700bd55bc3a30e27f6b7fe74b517ea8a0f3b948` on `feat/v0.4.6-wp1a`.
The previous WP4a.2 implementation failed practical acceptance. This revision
is locally tested. Release runtime and maintainer acceptance remain open.

## Confirmed defects and changes

- The start reply used to include a QR before the asynchronous socket task had
  opened. An ephemeral connect response could be missed. Start now returns
  only the attempt state. The server requires EOSE for the exact kind-24133
  subscription before releasing the QR in an authenticated, CSRF-protected,
  no-store status response. Matching events arriving before EOSE are buffered
  within the existing frame limit. A relay without EOSE will not yield a QR.
- A single failed status request used to end the attempt. The UI now tolerates
  five consecutive transient poll failures with bounded backoff. Each fetch
  has a ten-second timeout in browsers supporting AbortSignal.timeout. The
  current generation and exact connection ID prevent late replies from
  overwriting a newer selection. Reload can resume a pending offer in the
  same Pay session and restores a connected identity. No offer is stored on disk.
- QR pairing has a 300-second overall budget including relay setup, capped by
  the remaining Pay session. The visible mm:ss timer uses the server deadline.
  There are at most two reconnects for temporary QR transport failures. Once
  a peer has been authenticated only the public-key query may be retried.
  Signing and publication are never automatically repeated. The 30-minute
  maximum signer record lifetime starts at selection and does not roll forward
  on activity. The existing bunker handshake has its own 75-second bound.
- The previous message incorrectly used an expired publication plan to describe
  an expired pairing. Pairing now distinguishes expiry, relay rejection,
  transport interruption, identity confirmation and missing browser extension.
  The former close key manager.close was absent in the pay catalog. A visible
  cross uses btn.close. Native Escape, an outside click and the cross cancel
  the exact pending attempt. A checkmark and automatic close follow success.
- The wallet header now integrates a cyan bird symbol, an identicon derived
  locally from the selected public key, shortened npub, connection method,
  and a menu with full npub, change and disconnect. The publication dialog
  shows the selected method and identity. A mismatching active connection
  requires explicit selection before using a stored key. No changes were made
  to the approved publication confetti or to Pay authentication.
- Bunker parsing previously rejected a trailing slash and lists longer than
  three relays. The central flow allows an optional secret, a single trailing
  slash, and up to eight distinct public WSS relay hosts within the original
  URI size and overall time limit. Credentials, fragments, mixed/private DNS,
  unsupported query fields, redirects and unverified TLS remain disallowed.
  nostrconnect and primalconnect links have their own explanation. No one-time
  connect RPC is retried after transmission. A syntactically valid bunker link
  may still require an unsupported auth_url or signer-specific authorization.

## Interoperability evidence and remaining unknowns

Reviewed the [NIP-46 specification](https://github.com/nostr-protocol/nips/blob/master/46.md),
[nostr-tools nip46.ts](https://github.com/nbd-wtf/nostr-tools/blob/master/nip46.ts)
and the pinned Amber NostrConnectUri, Primal SignerConnectionInitializer and
Amethyst NostrConnectLoginUseCase sources linked in
[WP4a.2](wp4a2-central-nostr-connection.md). Client initiation requires the
secret echoed by the signer. Primal distinguishes its optional wallet flow.
This app requests sign_event:10011 only. The older secret-bearing connect
request with ACK is also supported. Bunker initiation sends connect to the
specified transport key. Both flows query get_public_key separately.
The remote signer key alone cannot establish the user's identity. All
publication signatures are checked against the exact authorized event.

The reported Amethyst success while the manager waited and the actual
rejected bunker links lack an authenticated phase trace. No specific signer
defect or fix for those individual incidents is claimed. A connection in the
UI indicates a selected or confirmed signer session, not a continuous online
test. A browser extension still needs to approve the exact signature.
Disconnect cannot retract a request already delivered to a remote app.

## Focused verification

Local run `../wp4a3-local.SsWoBQ.log` passed 81 Python tests, 31 publication
UI groups, five connection groups, five key-removal groups, eight expert
editor groups, the Zap dialog test, three language/cache tests, four JS
assets and nine inline scripts. 1,545 pay keys matched across five languages.
Asset revisions are connection 2, publication 7 and pay 107.
Tests include cancellation during opening, subscription, scan and identity
query, EOSE gating and reload, a failed HTTP poll, interrupted transport,
wrong IDs, invalid signatures, late and duplicate messages and session changes.
A separate synthetic peer encodes the encrypted handshake with an independent
ECDH/HKDF/ChaCha20 implementation and signed wire envelope. Delays of 30, 120
and 240 seconds use simulated timestamps. The subsequent synthetic signing
RPC produces a real verified Schnorr signature. No live publication, real
user key, full third-party app or physical delayed device scan was involved.

Firefox headless screenshots were inspected at 1280×860 and 390×844 for
disconnected header, method selection, QR waiting, connected header and error.
The rendering harness used the worktree header, modal, styles and controller
with synthetic API replies, inline catalog text, a synthetic QR and simulated
HTTPS on a local file. It did not load wallet data. The mobile header wrap
and low contrast during selected-state transition were corrected and reviewed
again. English, Spanish, French and Polish method selection were also inspected
at 340×620 in addition to German. Live authenticated pages and platform
deep-link handling still require device verification.

## Release and live diagnosis

From the worktree run `bash ../verify-wp4a3.sh`, then
`bash ../restart-wp4a3-test-instances.sh --check` and only on success
`bash ../restart-wp4a3-test-instances.sh`. Shell syntax, embedded Python and
source checks passed. Docker socket access was denied here. Neither existing
container was restarted.

For one live test use the read-only browser snippet `../diagnose-wp4a3.js`
in the authenticated manager's developer tools before opening the dialog.
It listens for allowlisted phase names and timing numbers for six minutes.
It never reads cookies, QR data, URLs, payloads, npubs or session identifiers.
Only share lines prefixed [WP4a.3]. Do not send network exports or screenshots
containing credentials. Record client version and QR/deep link/bunker method.
Look for subscribed, ready, response/request, confirming and connected, or
the last failure phase. Explicitly try rejection, closing, switching, reload
and disconnect. Check the displayed account and signer before authorizing
a real add or removal. Real publications require the maintainer's action.
