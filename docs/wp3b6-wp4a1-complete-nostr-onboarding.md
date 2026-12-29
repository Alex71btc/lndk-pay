# WP3b.6 / WP4a.1 – Complete Nostr Onboarding

Date: 2026-12-28

Base: signed `3700bd55bc3a30e27f6b7fe74b517ea8a0f3b948`,
branch `feat/v0.4.6-wp1a`. Existing WP3/WP4a work retained.
No staging, commits, pushes, builds, real payments, real identity
publication, instance resets or data-volume changes.

## Practical failures addressed

The maintainer's preceding acceptance failed because an address with
no Nostr identity terminated at an instruction to save/select an
identity elsewhere; a matching local signer hid the alternatives;
and the personal notification nsec had no dedicated removal action.
The two WP3b.5 release logs nevertheless showed passing targeted
checks. A successful component test is not a substitute for the
complete new-user flow.

## Address onboarding in the existing publication dialog

For an address that lacks an identity or enabled NIP-05, the same
dialog now offers the appropriate choices:

- Connect a browser signer (NIP-07, e.g. Alby), using the browser's
  reported public key.
- Connect an online remote signer (NIP-46, e.g. Amber with a supported
  one-time bunker link).
- Select an existing saved public identity.
- Use an nsec temporarily over authenticated HTTPS. No persistent
  key import is performed.

A matching local signer remains the convenient default for a
publishable or removable address; the visible Other signing method
action exposes the alternatives even when that key is still stored.
The same existing signed-event verification applies to either choice.

The workflow consists of a preview, explicit local identity/NIP-05
confirmation, actual public NIP-05 verification, and explicit Nostr
publication. The preview displays the NIP-05 address and npub that
will actually be used. The existing NIP-05 domain is respected even
when it differs from the Lightning address domain. An entirely unused
identity domain may be initialized from the selected public address
with explicit consent; a shared or ambiguous configuration is blocked,
not silently replaced. Existing identity choices are resolved by key
and conflicting/multiple matches require explicit selection.
Only the selected alias association is saved; Zaps are not automatically
enabled, no new app signer is generated, and other profiles,
notification policies and relay configurations are retained.

**Cancellation boundary:** cancelling the preview/confirmation makes
no configuration change and publishes nothing. Confirming the setup
saves the local association so that the real public HTTPS endpoint
can be verified. If the user subsequently stops before publication,
that expressly approved association remains saved; this is explained
in the confirmation. It is not a Nostr publication or a promise to
publish. Failed public verification blocks publication. If the save
response is lost, the UI requires a read of the actual saved state,
not automatic resubmission. If a confirmed save is followed by a
failed read, the message identifies the saved setup and need to retry
verification. No positive animation before an actual relay ACK.

## Authorization and remote signing

The new authenticated, CSRF-protected no-store endpoints under
`/api/admin/nip39/address/` are `onboard-preview`, `onboard-confirm`
and `onboard-cancel`. Preview is non-persistent; confirmation rechecks
the complete setup revision, current alias/identity and intended change
under the existing operation lock and strict configuration save.
Privacy-cleanup pending state blocks the new configuration operations.
Confirmation consumes the short-lived token; tokens are scoped to
the Pay session, address and phase. A stale, expired, wrong-address,
wrong-session, or unconfirmed request cannot save the assignment.

For remote onboarding, the bounded NIP-46 client first connects and
obtains the signer's public key. It uses the same transient application
key for the subsequent sign operation (rather than attempting to
reuse the one-time bunker secret). No extra persistent session,
long-lived connection, personally owned nsec, or bunker link is stored.
The server retains only a bounded in-memory operation record with the
ephemeral client key, public identity and validated relay; expiry is
240 seconds, with a limit of 24 records and explicit cancellation.
Remote connection/signing remains limited by the existing TLS,
DNS-pinning, frame and time bounds. The user must re-establish an
expired or lost connection. NIP-07 signing requires the browser
extension and its own actual permission/approval.

The normal address prepare/complete path validates the exact intended
event digest and signature, current authorized pubkey, revision,
fresh relay evidence and public proof before publishing. The existing
durable unknown-publication evidence and fail-closed conflict/removal
rules remain in effect. There is no automatic new signature on
uncertain publication. No NIP-05 proof bypass and no weaker SSRF/TLS
path. Temporary nsec values are cleared from input fields and operation
references when finished/cancelled; Python and JavaScript strings
cannot be guaranteed securely zeroized. The application does not
persist them or log them. Personal nsec is only sent to this server
when the user deliberately chooses temporary nsec over HTTPS;
browser/remote signing does not transmit that key to BOLT12 Pay.

Scope: this supports compatible online `bunker://` links with a
one-time connection secret and actual public signer identity; it is
not a general-purpose Nostr Connect pairing server, native NIP-55,
or direct Amber Android intent integration. No live Alby/Amber account
was used in these tests. Actual signer compatibility and whether the
installed Amber version offers the supported online link are explicit
manual acceptance items, not assumed successful.

## Remove personal notification key

A dedicated action in the existing Zap Notifications settings
removes only the saved personal notification key. The app-owned
confirmation explains the implications for notification functions,
including the existing app-signer fallback. The server requires
current Pay authorization, CSRF, explicit confirmation and the exact
expected current notification pubkey. The operation uses the
existing encrypted-store lock and strict decryption, performs an
atomic raw-store write removing only the notification ciphertext,
and leaves other ciphertext and key material unchanged. No reset,
key rotation, or identity reassignment; NWC/app signer and other
encrypted data stay intact.

Environment-managed keys cannot be removed through this UI; the
operator must remove the environment configuration separately.
A locked/damaged store or unmigrated legacy plaintext configuration
is not reconstructed or force-reset. The response distinguishes
successful removal from a still-pending access-policy refresh.
On a failed/uncertain response the UI re-reads current status.

## Verification

Targeted synthetic tests cover:

- Fresh browser onboarding through auth, explicit setup, public proof,
  cryptographic signature, publication and removal.
- Fresh remote onboarding with an encrypted synthetic NIP-46 peer;
  connect/get_public_key then reuse of the same ephemeral client for a
  real signed synthetic kind-10011 event, without one-time secret replay.
- Existing/shared identity selection, matching local key with external
  signing, wrong keys and manipulated events, temporary nsec, decline,
  cancel, concurrency, CSRF, session/address binding and expiry.
- Existing NIP-05 domain, unused domain initialization, shared-domain
  protection, pending proof failures and no automatic publication.
- Notification-key removal with real isolated encrypted storage,
  unchanged other ciphertext, stale key, environment/legacy/locked
  and damaged stores, canceled confirmation and pending policy refresh.
- Actual JS controller scenario groups (mocked DOM/HTTP), including
  lost confirmation/read response, no second write, direct choices,
  cancel and no celebration for unconfirmed operations.
- Existing targeted identity/evidence cleanup, relay security,
  translations, relevant PWA references and syntax.

All tests are synthetic and use temporary test data. Controller tests
do not establish real-browser rendering or compatibility with an
installed signer. Practical Fresh and existing-instance acceptance
remains mandatory.

## Changed files in this increment

- `app/backend/app.py`, `app/backend/nip39.py`,
  `app/backend/nip46_signer.py`: onboarding, signing and targeted removal.
- `app/assets/nostr-publication.js`, `app/assets/shared-tools.js`,
  `app/frontend/admin/index.html`, `app/frontend/admin/relay.html`,
  `app/frontend/public/index.html`: same-dialog workflow and key removal.
- `app/i18n/pay/{en,de,es,fr,pl}.json`, generated
  `app/assets/i18n/pay.js`: five languages.
- `app/tests/test_nip39.py`, `app/tests/test_nip46_signer.py`,
  `app/tests/test_notification_key_removal.py`,
  `app/tests/nostr_publication_ui.cjs`,
  `app/tests/notification_key_removal_ui.cjs`,
  `tests/test_pwa_handoff_assets.py`: targeted coverage.
- This report and the WP3b.5 acceptance follow-up.
- Parent directory scripts `verify-wp3b6.sh` and
  `restart-wp3b6-test-instances.sh` (not repository files).

All other existing WP3 files are retained. The final asset references
are pay catalog rev 105, shared tools rev 25, Nostr publication rev 5,
consistently reflected in the relevant admin/public pages and test.

## Release verification and preparation

From the existing worktree:

```bash
bash ../verify-wp3b6.sh
bash ../restart-wp3b6-test-instances.sh --check
bash ../restart-wp3b6-test-instances.sh
```

The verify script uses the pinned original v0.4.5.1 image, read-only
source mounts, no network and isolated temporary container data; Node
and translation tests run on the host. The restart script performs
the existing signed-head/source/container/mount/port/volume/network
checks and reuses both containers without recreation or data reset.
The `--check` option only validates. Docker access on the development
executor is denied, so release-runtime and Docker-dependent restart
checks must be run on the operator's host. No container was restarted.

## Manual acceptance

1. Fresh: create a new Lightning address without identity, open
   Publish on Nostr, choose the browser signer, approve the actual
   account, review the identity/address and confirm setup, then
   publish; check ACK/visibility. No Zap Notifications or Setup detour.
2. Repeat with another unused alias and the supported Amber online
   one-time bunker link. Approve both the connection and signing
   request. Check the actual signer identity; do not treat an
   unsupported connection mode as a successful test.
3. On an already assigned address with matching stored key, choose
   Other signing method and use the extension or remote signer.
   The previously stored key must remain intact.
4. For an assigned identity without local key select temporary nsec.
   An incorrect key or denied signature cannot publish. Do not copy
   private keys or connection links into logs or terminal commands.
5. Remove the explicitly selected published claim. Other identities,
   claims and unknown tags must remain intact; no global historical
   deletion is promised.
6. In Zap Notifications, cancel the personal-key removal first,
   then confirm it. Verify only the personal notification key is
   removed and app signer, identity associations and NWC persist.
   Check the actual notification behavior and any fallback.
7. For an unused address cancel setup before confirming; it must
   remain unconfigured, with no publication. Separately test stopping
   after confirmed local setup, before publishing: the approved local
   link remains. Review both viewport sizes and five languages,
   and ensure the previously tested publication/removal UX remains
   usable. Real relay writes require the maintainer's explicit action.

Status: implementation prepared for targeted release and manual
acceptance, not yet practically accepted or signed into a new checkpoint.

### Final local verification (executed)

Log: `../wp3b6-local.jS5a9p.log`.

- 68/68 targeted Python tests passed.
- 27 publication UI groups, 5 notification-key removal UI groups,
  8 external-identity editor UI groups and the focused Zap dialog
  regression passed.
- 3/3 targeted host language/PWA-cache tests passed.
- 3 JavaScript assets and 9 inline scripts parsed successfully.
- 1,505 pay translation keys checked in all five languages.
- Both preparation scripts passed shell syntax validation.
- Original HEAD and GPG signature verified; staging area empty.
- No release-runtime execution or real signer/relay acceptance claimed.

### Maintainer feedback preceding WP4a.2 (2026-12-28)

Alby signing worked in practice; Amber and Primal pairing did not. The signer
selection lacked a visible indicator and the user workflow remained too
cumbersome. Falling multicolour confetti was accepted and is unchanged.
Central session-scoped Nostr connection and client-initiated QR pairing are
addressed in `docs/wp4a2-central-nostr-connection.md`. This does not imply
practical acceptance of the new connections before the dedicated client tests.
