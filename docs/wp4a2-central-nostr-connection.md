# WP4a.2 – Central Nostr Connection & QR Pairing

Date: 2026-12-28. Branch `feat/v0.4.6-wp1a`, signed base
`3700bd55bc3a30e27f6b7fe74b517ea8a0f3b948`.
WP3 and WP4a.1 remain uncommitted and are preserved.

## Motivation and scope

Maintainer acceptance of the preceding implementation confirmed real Alby
signing, but Amber and Primal pairing failed. The selected method was not
visually evident and the workflow was too cumbersome. The latest falling
multicolour confetti was accepted: its code, style and ACK trigger are unchanged.
The earlier failures are not proof that those clients cannot implement NIP-46;
previously only a signer-initiated bunker link was supported.

## Implemented user flow

The Lightning Address Manager now has a central Sign in with Nostr action.
Choose browser extension (e.g. Alby), QR pairing, or bunker link. A selected
button has a bright cyan/white border, check indicator and aria-pressed state.
The QR flow immediately starts pairing, shows a self-contained high-contrast QR,
provides the usual nostrconnect deep link, a Primal-specific deep link, and copy.
The second relay can be selected and a fresh QR requested after cancellation or
failure. The UI shows the connected npub, Change Nostr identity and Disconnect.
A lost disconnect reply is not represented as a confirmed disconnection.

The connected identity is offered directly in the publication dialog whenever
it matches the selected address, or when an unused address needs onboarding.
An incompatible identity is not silently assigned. The existing local signer,
temporary nsec method, explicitly approved identity/NIP-05 setup, NIP-39 expert
editor and personal notification-key management remain available. No automatic
identity changes or publication take place at sign-in. Approval of the specific
publication and any required signer confirmation remain deliberate actions.
Reserved alias names now get a specific explanation in all languages; the
existing reserved-route list is unchanged (e.g. `pay`, `app`, `admin`).

## Protocol verification and scope

Official [NIP-46](https://github.com/nostr-protocol/nips/blob/master/46.md)
client-initiated pairing uses `nostrconnect://<client-pubkey>?relay=...&secret=...`
and a signer response with the secret. NIP-07 remains the browser extension
interface. The following upstream implementation positions were examined;
they establish protocol support, not successful interoperability with an
installed release or particular account configuration:

- Amber, [NostrConnectUri.kt](https://github.com/greenart7c3/Amber/blob/f36d7f0ef8c6f9ef862f648e58404e14d2463b10/common/src/main/kotlin/com/greenart7c3/nostrsigner/common/NostrConnectUri.kt), [NostrConnectUtils.kt](https://github.com/greenart7c3/Amber/blob/f36d7f0ef8c6f9ef862f648e58404e14d2463b10/app/src/main/java/com/greenart7c3/nostrsigner/service/NostrConnectUtils.kt): parses relay, secret and permissions, supports client-initiated connections; manifest registers nostrconnect.
- Primal Android, [SignerConnectionInitializer.kt](https://github.com/PrimalHQ/primal-android-app/blob/3d55fd8034b86179c3f8c2adfc48b226e41fe629/data/account/repository/src/commonMain/kotlin/net/primal/data/account/repository/repository/SignerConnectionInitializer.kt) and [AndroidManifest.xml](https://github.com/PrimalHQ/primal-android-app/blob/3d55fd8034b86179c3f8c2adfc48b226e41fe629/app/src/main/AndroidManifest.xml): handles nostrconnect/primalconnect schemes and returns the pairing secret for the signing flow without requesting NWC.
- Amethyst, [NostrConnectLoginUseCase.kt](https://github.com/vitorpamplona/amethyst/blob/b98d5cbf53df01a4883ec0b870cf9016c9508ace/commons/src/commonMain/kotlin/com/vitorpamplona/amethyst/commons/domain/nip46/NostrConnectLoginUseCase.kt): supports client-initiated NIP-46 including the older connect-request/ACK shape. Both handshake shapes are tested here. This does not imply that every Amethyst installation acts as a remote signer.

A fresh ephemeral transport key and 192-bit pairing secret are generated for
each QR; permission requested is only `sign_event:10011`, not NWC. The
pairing relay is selected from `wss://relay.nsec.app` and
`wss://relay.nip46.com`. This deliberate restriction avoids arbitrary QR-provided
server destinations; the existing bunker-link alternative still uses the
existing public relay transport validation. TLS, DNS checks, IP pinning,
NIP-44 integrity, event signatures, author, recipient, time and frame limits
are enforced. The remote transport key is not assumed to be the user key:
`get_public_key` establishes the user identity and is checked again for each
remote signing operation. A matching pairing secret is required before
binding an unknown peer. No real relay traffic was sent during development.

## Session and security model

Central connection state is volatile and scoped to the existing authenticated
Pay session, not a new administrative login. It expires after at most 30
minutes, or earlier on expiry/revocation of that Pay session. Reload in the
same session can recover the connection; restart and logout require a new one.
Pairing is limited to 180 seconds, at most 4 parallel pending remote handshakes
and 24 session records. No persistent background subscription or polling
outside the open pairing dialog. No personal nsec is transmitted by the
central browser or remote signing methods. The existing separate explicitly
selected temporary nsec method remains as in WP4a.1.

The authenticated CSRF-protected `POST /api/admin/nip39/connection/{start,status,end}`
API uses no-store responses. QR/bunker credentials remain in transient request
or task memory; never URL fetch parameters, logs, localStorage or general
configuration. Status does not return the pairing credential. Closing, changing,
expiry and logout cancel the applicable task and invalidate the capability.
Disconnect during remote signing cancels the local pending request; a request
already delivered to a signer cannot be recalled remotely. The exact current
session capability must still match before publication; an in-flight publication
already sent to a relay cannot be undone by disconnect. Disconnect is local
revocation, not a promise of removal of the connected-app entry in the remote
signer. Use the signer's own controls if remote revocation is desired.

For browser selection the pubkey is not in itself proof of possession and
confers no administrative access or authority to publish. The subsequent exact
signed event must pass the existing signature, author, full content and
revision/preflight checks. The NIP-05 public check, confirmed Event version,
known tags, explicit consent, durable signed evidence and positive ACK rules
are unchanged. Unknown publication results remain fail-closed. No silent
identity reassignment or automatic re-signing. No new persistent secrets,
dependencies, payment, relay runtime, notification or Android changes.

## Files and validation

New central controller `app/assets/nostr-connection.js`, central UI tests
`app/tests/nostr_connection_ui.cjs`; extensions to `app/backend/app.py`,
`app/backend/nip39.py`, `app/backend/nip46_signer.py`, `app/assets/nostr-publication.js`,
public manager HTML/CSS and API tests `test_nip39.py`, `test_nip46_signer.py`.
All five pay catalogs regenerated and references consistent: publication rev 6,
central controller rev 1, pay catalog rev 106 in public/admin/relay pages.
PWA asset checks updated. Prior WP3/WP4a.1 changes and their tests retained.

Local focused verification `../wp4a2-local.nsH7iX.log`: 76/76 Python tests,
30 publication UI scenario groups, 5 central UI groups, 5 notification-key
removal groups, 8 expert-editor groups, focused Zap dialog regression, 3/3
host language/PWA tests. Four JS files and nine inline scripts parsed. Includes
synthetic encrypted QR handshakes with valid/invalid secret and signature,
legacy request, reusable signing, timeout/cancellation, wrong user, session
scope, CSRF, expiration, switch, multiple addresses, and disconnect during
remote signing before publication. After the run a targeted UI regression for
lost disconnect reply passed; all 1,530 pay translation keys across five
languages passed generation checks. No full repository regression.

`../verify-wp4a2.sh` and `../restart-wp4a2-test-instances.sh` retain the original
release image digest, signed base and existing isolation/mount/volume checks.
Shell syntax and static source validation passed. Docker socket unavailable in
the development environment; release execution and container restart are
pending, not claimed. No builds, actual publication, commits, pushes or changes
to the two test instances.

## Maintainer acceptance

1. Run `bash ../verify-wp4a2.sh` from the worktree, then
   `bash ../restart-wp4a2-test-instances.sh --check` and, on success,
   `bash ../restart-wp4a2-test-instances.sh`.
2. On the existing Fresh and Bestands test installs select Sign in with Nostr.
   Connect Alby using the browser signer, verify the displayed npub and that
   no address changes. Publish an authorized address; reuse the connection
   for another approved action. Check cancellation/reload and expiry.
3. Switch to QR, scan with Amber from its connected-app UI, approve, compare
   npub. Test on-device opening via nostrconnect; if the OS does not dispatch
   it try cross-device QR. Repeat with Primal (including Open Primal link)
   and test bunker link if appropriate. Verify with a controlled authorized
   publication/removal. Do not promise success until real client testing.
4. Check new address onboarding, existing mismatching identity, switch and
   disconnect, cancel before approval, reserved alias explanation, no
   administrative login changes, desktop/mobile layout and five languages.
   Confirm confetti only after positive publication ACK; its implementation
   was left untouched. If a signer fails, record client version, method,
   relay and redacted error only, never raw QR, bunker URI or key.

Status: implemented and locally verified; release-runtime and actual
Alby/Amber/Primal acceptance pending. WP3/WP4 remains uncommitted.
