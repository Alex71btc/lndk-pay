# WP3b.1 – One-click Nostr address publication

Date: 2026-12-28. Status: implemented; targeted local verification passed;
release-runtime verification and practical acceptance pending.

Branch: `feat/v0.4.6-wp1a`. Signed base:
`3700bd55bc3a30e27f6b7fe74b517ea8a0f3b948`. Branch, HEAD, signature,
working-tree status and Git diff checked. The pre-existing uncommitted WP3a
implementation and WP3b.0 research report are retained; they are part of the
same eventual checkpoint.

## 1. User experience

A visible Publish on Nostr action on the standard and individual Lightning
address cards with usable LNURL opens a dedicated, responsive native dialog.
It displays the selected Lightning address, the actual configured NIP-05
address, the selected identity's npub and profile source, and the result of
the public proof check. Where the domains differ, both addresses are visible.
The user confirms explicitly, or chooses Not now. There is no automatic
pop-up, network proof read or publication on opening the address manager
or saving ordinary address/identity settings.

The dialog uses the existing BOLT12 Pay design, cyan accents and an accessible
live status. Technical event tags and detailed relay results are optional
under Details. A combined signing/publication waiting state prevents duplicate
writes. The success check and 16 small CSS-only cyan confetti particles
appear only after all configured relays acknowledge the signed event; reduced
motion disables animations/confetti. No new library. Closing restores focus;
a late response to a dismissed preview cannot overwrite a subsequent preview.
The dialog uses viewport-limited height, internal scrolling, wrapping and
keyboard controls. Actual desktop and smartphone layout still needs manual
acceptance; the local UI harness uses synthetic DOM elements.

A confirmed existing claim is shown as already published and the card action
becomes Manage publication. A claim seen on only some relays is presented
separately, without claiming complete publication. Card labels are transient
and a reload starts with the neutral action: the current state is fetched
when the user opens the dialog, not by polling Nostr in the background. An
explicit removal confirmation removes only the selected claim. A stale
address/domain, disabled NIP-05 mapping or ambiguous duplicate can require
the existing advanced identity editor for removal of a historical claim.

The advanced external-identity editor from WP3a remains in place. Valid
nip05 claims render as name@domain rather than raw tag arrays. External
proofs retain their existing editing actions; unknown types remain visible
and preserved. Raw tag/relay information is optional. NIP-05 claims are
remove-only in this generic editor: adding them requires the dedicated
address-bound verification flow, not arbitrary text submitted to the generic
proof editor. No new manager or general social-media functionality.

## 2. Event and identity model

The implemented extension is:

```json
{"kind":10011,"tags":[["i","nip05:example.com","alice"]]}
```

This excerpt illustrates the tag only, not a complete signed event. The
actual event also contains the author, timestamp, content, id and signature,
and all existing unrelated tags. As in WP3a, existing content, unknown
claims and extension tag fields are preserved. For first publication when
only legacy kind-0 identity tags exist, explicitly disclosed carry-over
copies the legacy identity tags into the new kind-10011 event. Kind 0
itself and lud16 are not modified; no kind-1 announcement is sent.
Distinct names on the same domain and distinct domains are independent.
Duplicate comparison uses the canonical (domain, name) pair; it does not
rewrite pre-existing tag spelling or extensions. The same claim is a no-op
rather than another signed event. Ambiguous duplicate removals are blocked
in the address shortcut.

This is the LA Wallet-compatible **proposed** NIP-39 extension, not an
officially adopted NIP-39 platform format per the WP3b.0 research.
See the preserved `docs/wp3b0-lawallet-publication-research.md`,
[proposal #2577](https://github.com/nostr-protocol/nips/pull/2577),
and [NIP-39](https://github.com/nostr-protocol/nips/blob/master/39.md).
Relay acknowledgement, public NIP-05 proof and display by a particular
Nostr client remain distinct. Amethyst/Primal display compatibility has
not been demonstrated by this implementation's synthetic tests.

New authenticated, CSRF-protected, no-store POST routes:

- `/api/admin/nip39/address/read`: saved address and public proof preview,
  revision, signer availability, claim presence and relay read diagnostics.
- `/api/admin/nip39/address/publish`: selected saved address, revision,
  explicit add/remove and confirmation; no arbitrary claim/domain/key input.

The selected standard/alias address is checked by the existing
`_zap_activation_target` resolver. The Nostr profile/public key is resolved
from the actual address's existing identity mapping (including shared
profiles), never a global default signing key. The current model uses that
alias as its NIP-05 local part, with the global effective NIP-05 domain.
There is no new per-alias name override or guess about a different name;
the actual name-specific `_nostr_well_known_data` mapping must match the
resolved key. A separate configured NIP-05 domain is supported. Missing,
disabled, inconsistent or ambiguous mapping fails closed. Existing local
signers are eligible only if deriving exactly the selected public key.
There is no generation, import, rotation or disclosure of keys.

For an add, the server verifies the public HTTPS response at precisely
`https://<configured-nip05-domain>/.well-known/nostr.json?name=<alias>`.
It checks HTTP 200, valid unambiguous JSON and the exact names entry against
the selected pubkey, not just local configuration. The existing LNURL
egress transport provides public DNS validation (including mixed/private
addresses), IP pinning, original-name TLS verification, no environment proxy,
bounded body (1 MiB) and deadline. This narrow use does not follow redirects
and accepts no user-supplied arbitrary URL. The proof check is repeated for
an explicit add before the final fresh relay snapshot; the saved mapping,
revision, auth and matching key are checked again before signing.
Removal of an exactly identified claim does not require the external proof
still to be live. No configuration is written by these endpoints.

## 3. Relay diagnosis and conservative failure behaviour

The previously observed generic incomplete-relay warning can result from
several different failures. The old WP3a implementation hid the specific
cause and only populated relay scope after a successful context resolution.
No original live protocol trace exists in the research material to establish
which precise relay/response caused the observed screenshot. No live probes
were performed here to speculate about it.

Now a missing configured relay set has a distinct error. For a resolved scope
the reader records each relay's sanitized outcome: complete authenticated
response/EOSE, unreachable, timeout or absent EOSE, closed subscription,
invalid event/response, or conflicting event versions. The existing
advanced editor displays the scope and outcomes and opens details for an
incomplete read. The new address dialog displays the same results. Missing
signer, unsafe relay scope, inconsistent mapping and public proof failures
are also distinct. Raw notices, untrusted HTML, credentials, exception
details or arbitrary links are not rendered.

WP3a's strict complete-read and revision requirements, signature checks,
operation lock, WSS-only public egress policy, bounded relay count (8),
8-second per-relay read/ACK bounds, and preservation of existing proofs
remain. The union of configured scopes for profiles sharing a key is used.
Conflicting replaceable events and incomplete reads cannot authorize
mutation. Fresh read followed by fresh revision validation catches stale
dialogs, with no promise of atomic distributed compare-and-swap against
other independent external signers. A successful response means all
configured relays acknowledged this event; it is not a guarantee of
permanent relay retention or future availability. Partial/no ACK or a lost
response is unconfirmed, never celebrated and not automatically retried.
A user can re-read the actual relay state; configuration/relay scope is
never silently broadened. No DNS/Cloudflare, NIP-05, Zap, NWC, payment, AMP
or Companion behaviour is changed.

## 4. Files and verification

WP3b.1 extends the existing WP3a files, rather than reverting or separately
committing them:

- `app/backend/app.py`, `app/backend/nip39.py`
- `app/assets/nostr-publication.js` (new), `app/assets/shared-tools.js`,
  generated `app/assets/i18n/pay.js`
- `app/frontend/public/index.html`, `app/frontend/admin/index.html`,
  `app/frontend/admin/relay.html`
- `app/i18n/pay/{en,de,es,fr,pl}.json`
- `app/tests/test_nip39.py`, `app/tests/nip39_ui.cjs`,
  `app/tests/nostr_publication_ui.cjs` (new),
  `tests/test_pwa_handoff_assets.py`
- This report. WP3a and WP3b.0 reports preserved unchanged.

All references to the changed existing assets now use shared-tools rev 21,
pay rev 101; the new address-publication asset has rev 1. The existing PWA
cache strategy remains. All five language catalogs and the generated asset
agree (1,428 pay keys per language).

Local run: `../wp3b1-local.YTh23j.log` (outside the repository).
45/45 focused Python tests passed: 32 NIP-39 tests (20 prior component tests
and 12 additional cases), 4 relay-security, 2 relay-ACK, 4 safe HTTPS/egress
and 3 existing NIP-05/Zap mapping regressions. Tests use synthetic keys,
signed events, isolated configuration and simulated relay/HTTP transport,
not actual publication. Coverage includes same-domain multiple names,
shared identity, different domains, prior claims and unknown tags,
legacy carry-over, proof failure/mismatch/redirect, insufficient signer,
auth/CSRF, stale revision, concurrent mapping change, invalid and incomplete
responses, partial ACK, private/mixed DNS and pinned TLS. UI: 8 new
address-publication scenario groups and 7 advanced NIP-39 UI groups passed,
plus the existing identity-dialog dismissal/draft regression. Three JS
syntax checks (plus nine inline script syntax checks on the two affected
HTML pages), generated catalog verification, one language-switch test
and two PWA/cache tests passed. Git diff whitespace check passed.

Prepared outside the worktree: `../verify-wp3b1.sh`,
`../restart-wp3b1-test-instances.sh`. Both shell syntax checks and the
restart script's embedded Python compilation/source checks passed. The
release script uses the existing unchanged v0.4.5.1 image (pinned ID),
network none and temporary data, with Node.js checks on the host. Docker
API access in this session was denied; no new release-runtime results are
claimed. WP3a's prior 26/26 release-runtime acceptance is not a substitute
for the current release checks. No containers restarted by this work.
Existing scripts, backups and data volumes remain untouched.

## 5. Practical acceptance (pending maintainer action)

From the host, run the focused verification, then check/restart the two
existing test containers only after it succeeds:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp3b1.sh"
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/restart-wp3b1-test-instances.sh" --check
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/restart-wp3b1-test-instances.sh"
```

At the standard / individual address cards in the existing fresh and
bestands environments (18051 / 18049), open Publish on Nostr without writing,
ensure the actual address, NIP-05 and npub match the intended identity,
inspect relay outcomes, and cancel. Check desktop, narrow/mobile width,
keyboard and reduced-motion behaviour, and language switching. Test a
missing signer or invalid proof without writing; the action must be blocked.

Only with explicitly authorized test identities and relay scope, confirm
publication and check the success animation follows all ACKs. Reopen after
reload and confirm the existing claim is recognized; test two names sharing
a key, a different NIP-05 domain where configured, and exact claim removal
while preserving the others. Check the advanced external-proof editor and
client display separately. For any incomplete snapshot or partial publication,
inspect/re-read the actual outcome; do not broaden relay scope or blindly
retry. If the public NIP-05 endpoint cannot be verified or some configured
relay never returns valid EOSE, publication must remain blocked. These are
intentional safety constraints, not evidence that a different relay should
be chosen automatically.

No real Nostr publication, build, commit, push, tag or release was performed.
WP3a, WP3b.0 and WP3b.1 await a joint practical acceptance checkpoint.
Android Companion and other work packages are untouched.
