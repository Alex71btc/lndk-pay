# WP3a — External Identities (NIP-39)

Status (2026-12-28): implemented; focused host checks passed.
Release-image and practical client acceptance pending.

Branch: `feat/v0.4.6-wp1a`
Signed base: `3700bd55bc3a30e27f6b7fe74b517ea8a0f3b948` (verified; clean at entry).
WP1/WP2 and all earlier data and worktrees are unchanged.

## Specification and client compatibility

The [current official NIP-39](https://github.com/nostr-protocol/nips/blob/master/39.md)
is optional and draft. A replaceable kind 10011 event contains `i` tags
with platform plus identity, and a proof reference. The current platform
formats are:

| Platform | Identity | Proof reference |
| --- | --- | --- |
| GitHub | username | Gist ID |
| X/Twitter | username (`twitter` tag prefix) | post ID |
| Mastodon | instance/@username | post ID |
| Telegram | numeric user ID, not a username | public channel/message ID |
| Bluesky | handle | record key |
| Discord | username | server/channel/message IDs |

For each platform the UI supplies its own format hint. An ID or a matching
HTTPS URL in the specification's form is accepted and normalized to the proof
reference; X and Twitter URL hosts are both accepted. The standard verification
message includes the selected identity's NIP-19 npub. Proofs published under
older wording may still be meaningful. The application does not assert that a
message exists or that the named external account controls the key.

Historical versions of the NIP placed `i` tags in kind 0, as shown by
[this older specification rendering](https://nostr-nips.com/nip-39).
Current Amethyst implements kind 10011: its
[v1.06.00 changelog](https://github.com/vitorpamplona/amethyst/blob/b98d5cbf53df01a4883ec0b870cf9016c9508ace/docs/changelog/v1.06.00.md)
announces it; the upstream
[ProfileActions.kt](https://github.com/vitorpamplona/amethyst/blob/b98d5cbf53df01a4883ec0b870cf9016c9508ace/commons/src/commonMain/kotlin/com/vitorpamplona/amethyst/commons/actions/ProfileActions.kt)
and [UserIdentitiesTest.kt](https://github.com/vitorpamplona/amethyst/blob/b98d5cbf53df01a4883ec0b870cf9016c9508ace/commons/src/jvmTest/kotlin/com/vitorpamplona/amethyst/commons/model/nip01UserMetadata/UserIdentitiesTest.kt)
also use ExternalIdentitiesEvent. The current [Amethyst CLI documentation](https://github.com/vitorpamplona/amethyst/blob/b98d5cbf53df01a4883ec0b870cf9016c9508ace/cli/README.md)
separates kind 0 profile data from kind 10011 identity proofs.

For Primal, a targeted upstream code search of the public
[web](https://github.com/PrimalHQ/primal-web-app),
[Android](https://github.com/PrimalHQ/primal-android-app) and
[iOS](https://github.com/PrimalHQ/primal-ios-app) repositories for
`NIP39`, `10011` and external identity terms did not establish
kind 10011 support. This is not proof of absence. Native display and
verification in specific installed Primal releases remain unverified.
There is no client-specific workaround or dual-write into profile metadata.

## Implementation and UX

The existing authenticated Nostr / Identity tool (shared by Setup / Lightning
Address Manager and Wallet Manager) gains a collapsed **External Identities
(NIP-39)** subsection. It reads the saved alias on explicit request and displays
the resolved profile, npub, relay scope, current claims and separately the
older kind 0 claims. The current/legacy claims are rendered as text, never HTML
or automatically navigated URLs. The UI provides copyable proof text, platform
selector, identity, ID or URL, add/edit/remove and an explicit publication
confirmation that names the identity, change and actual relay scope. Unknown
claim types or object-valued proof references remain read-only and are retained.
Other aliases associated with the same Nostr public key share the published
claims; there is no alias-specific duplicate NIP-39 store.

The proof editor has its own action. Saving or loading ordinary identity settings
does not publish an event or fetch external proofs. Editing the normal alias,
key or relay inputs invalidates a loaded proof view; an in-flight response does
not restore the previous profile. After a successful publication acknowledgement,
the UI reloads the relay state once. Unconfirmed publication or a failed request
requires an explicit fresh read; there is no automatic publication retry.

Existing encrypted-secret lookup, public key derivation, Schnorr event signing
and the relay ACK procedure are reused. Only a key that derives the selected
saved profile's exact public key may sign: the existing app signer or an already
configured notification key. Merely having a working Zap receipt signer does not
grant authority to sign a different identity. A public-key-only profile, locked
key store or nonmatching signer remains read-only. There is no new nsec input,
secret store, key rotation, external signer integration, OAuth or token request.
Ambiguous legacy environment mappings are not reinterpreted in this new path.

## Relay state, security and failure handling

Two Pay-authenticated, CSRF-protected POST actions:
- `/api/admin/nip39/read`: explicitly read and project relay state; no write.
- `/api/admin/nip39/publish`: explicit confirmed add, edit or remove, with
  the revision from the current view. Unknown request fields are rejected.

The saved source-profile relay lists for the selected public key determine the
scope, including other saved aliases for the same key. No new relay is
automatically discovered, configured or enabled. The scope is shown before
publication. This feature requires 1–8 configured public WSS relays (no silent
truncation); private mode and unsupported/ambiguous scope fail closed.
Private identity relay configuration itself is untouched. No NWC/client or
Khatru policy is consulted or modified.

Each configured relay receives a read-only REQ for the latest kind 10011 and
kind 0 events of the exact selected public key. EVENT IDs are recomputed
from the canonical event fields and Schnorr signatures checked. EOSE is
required; CLOSED, malformed events, bad signatures, timeouts, excessive data or
inconsistent same-timestamp versions cannot be mistaken for an empty list.
Different kind 10011 versions across responding relays block editing; an absent
event is treated as absence on that relay, not as a global deletion.
For first publication with older kind 0 claims only, inconsistent legacy claim
lists also block editing. The first kind 10011 publication may copy existing
legacy i tags as part of the explicitly confirmed operation (including unknown
types); kind 0 is never rewritten. Once a kind 10011 event exists, legacy data
is not merged back in, including after removal of all current claims.

Revision covers the alias, resolved source, public key, relay scope, and returned
event IDs/absence per relay. The publish action re-reads before signing, checks
revision, confirms the current saved identity and signing key again, and
applies exactly one selected claim edit. Unrelated tags, content, future tag
extensions and unknown claim types are retained; removing the last claim
publishes an empty replacement rather than reviving old claims. A replacement
must be newer than the existing event; equal/future timestamps are not bypassed.
One process-wide non-queuing interactive lock prevents simultaneous operations
in this process. No wallet/payment or config locks are held during network IO;
no application configuration, database or secret material is written.

Both the read and publish paths use the existing public Zap relay connector:
all DNS answers validated, IP pinned, WSS certificate and hostname checked,
redirects refused. No arbitrary proof URL is fetched, no DNS/HTTP calls to an
external proof platform, no external platform credentials, no AUTH signing in
response to relay challenges. Incoming frames are bounded by the existing
64 KiB / queue 4 transport plus a 32-frame read limit, a 48 KiB event limit,
256 tags, at most eight parallel relay attempts and an eight-second per-relay
operation deadline. No background loops. Only the exact event ID's positive
ACK counts as relay acceptance. All ACKs are required for an overall published
result; partial/absent acknowledgements are unconfirmed, with no rollback/retry.
Responses are no-store; relay notices/errors and invalid raw input are not
returned to the UI. No proof link is embedded as executable markup or fetched
by the server.

**Decentralized-state limits:** No Nostr-wide compare-and-swap exists. A complete
EOSE does not prove a relay has every event; a relay can omit an event or report
an old version. Proofs only stored on unconfigured relays (including a different
NIP-65 outbox) cannot be discovered by this scoped operation. The UI explicitly
states the scope and warns against concurrent editing elsewhere. The re-read
and revision check protect observed state, not an external writer racing after
that check. A relay ACK does not guarantee permanent retention, global visibility
or external verification. With differing/incomplete results, use the normal
Nostr client to reconcile before editing; do not remove a relay merely to bypass
the warning. A disconnected/partially successful publication cannot safely be
assumed to have failed. No auth-required/private relay fallback or permissive
TLS mode has been introduced. These constraints intentionally prioritize
preservation over always-available editing; live relay/client compatibility
has not been claimed.

## Changed files

- `app/backend/nip39.py`: canonical platform formats, event validation,
  bounded reads, snapshots and narrow edits.
- `app/backend/app.py`: private API, source/profile/signing-key resolution,
  existing public-safe ACK path for kind 10011.
- `app/frontend/admin/index.html`: shared identity tool markup.
- `app/assets/shared-tools.js`: explicit, revision-bound editor and safe rendering.
- `app/i18n/pay/{en,de,es,fr,pl}.json` and generated `app/assets/i18n/pay.js`.
- `app/frontend/{admin/index,admin/relay,public/index}.html`:
  shared-tools revision 20 and/or pay translations revision 100, as applicable.
  The service worker remains network-only; no cache architecture change.
- `app/tests/test_nip39.py`, `app/tests/nip39_ui.cjs`,
  `tests/test_pwa_handoff_assets.py` (updated test URL revision).
- This report.

The local operator-only helper `../verify-wp3a.sh` follows the earlier pinned
release-image and host-UI test workflow; logs remain outside the repository.

## Verification

Successful focused host check: `../wp3a-local.y67mVC.log`.

- 26/26 Python tests: 20 synthetic NIP-39 tests (real API, Schnorr signing and
  wire messages with fake relays) plus six directly related public relay security
  and ACK regressions.
- Six platform ID/URL formats, invalid URLs/identities, signing key isolation,
  reference profiles, unknown proof objects and extra tag preservation,
  add/edit/remove including empty replacement, legacy carry-over,
  Pay/CSRF/confirmation, ordinary save without NIP-39 traffic, stale revision,
  alias rebinding, in-flight operation/lock, incomplete/malformed/timeout
  reads, partial ACK, future timestamps, private DNS rejection for both paths.
- Seven new UI scenario groups: explicit load, proof copy, cancellation,
  add, edit, removal, read-only/conflicting state, duplicate click and stale
  response protection (grouped in the test runner).
- Existing Zap dialog interaction/identity shortcut smoke test passed.
- Both asset JavaScript syntax checks, 3/3 host language/PWA tests, all six
  translation catalogs (1,390 Pay keys × five languages) and asset revision
  consistency passed.
- Git whitespace check and signed starting HEAD recheck passed.

Docker Desktop socket access is denied in this session; the actual release
image was not executed. The prepared runner verifies the original v0.4.5.1
image ID and signed starting commit, uses read-only code binds, temporary
data and no network, then runs the host-side UI checks.

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp3a.sh"
```

If Docker Desktop needs the alternate bind path, set
`BOLT12_PAY_BIND_ROOT=/host_mnt$HOME/Documents/Codex/2026-12-20/new-chat-3/work/v046-wp1a`
for that invocation. Do not mount existing data volumes.

## Practical acceptance (pending)

After successful release checks, update only an existing isolated acceptance
instance using the usual verified bind/restart process. Use a disposable test
identity under the tester's control, not an existing Nostr identity.

1. Open Nostr / Identity, select the saved test alias, expand External
   Identities and load. Confirm source, npub and explicitly displayed relay
   set. Check the no-signer, missing-key and conflicting/incomplete states.
2. Copy the standard proof text. Test the six form formats without sending
   real events; use a synthetic relay fixture for publication until expressly
   authorized to publish as a disposable test identity.
3. After such authorization, add a test proof, observe relay acknowledgement
   (not external verification), refresh, edit and remove. Confirm in
   Amethyst and, if supported by the installed version, Primal. Confirm
   old kind 0 profile metadata is untouched and unknown claims survive.
4. Verify shared aliases resolve the same public key, ordinary identity save
   never publishes NIP-39, cancelling confirmation sends no event and failures
   do not report success. Check narrow screen and five languages.

No real Nostr publications, external proof fetches, payments, test-instance
changes, new dependencies, builds, commits, pushes, tags or releases were
performed. NIP-05, Zaps, NWC/Khatru, Lightning addresses, AMP, Android Companion
and LNDK functionality are unchanged apart from reuse of the existing secure
relay transport for this new explicitly invoked event kind.
