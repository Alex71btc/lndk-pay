# WP1d.1a — Domain management implementation (v0.4.6)

**Status:** WP1d.1a/1b implemented; WP1d.1c removes the rejected alias-domain feature. WP1d.1b automatic zone selection, ID retention and subdomain handling manually confirmed; WP1d.1c focused acceptance pending.
**Baseline:** signed WP1c checkpoint `cc10c624a0810d7fba9b3dd059f7e492a717860f`, branch `feat/v0.4.6-wp1a`.
**Date:** 2026-12-20.

The approved global-domain architecture remains implemented, including WP1d.1b Cloudflare refinement and WP1d.1c simplification. The original alias-local customization is superseded; historical test evidence below does not imply it remains a feature. WP1d.2 (StartOS Primary Domain), WP1d.3 (historic DNS cleanup), relay changes and all other work packages are untouched.

## Implementation and compatibility

- All aliases use the single global Setup NIP-05 domain (inherited or global Custom). Explicit empty custom/legacy values remain empty. No alias-specific field, resolver, editing control or write contract remains after WP1d.1c.
- The authenticated address-bound identity API returns the selected alias's intended address on the global domain; explicitly enabling NIP-05 needs a usable global domain. Configuration remains distinct from public HTTPS verification.
- WP1c removal semantics, exact field allowlist, key/relay association, pending safeguards and atomic storage remain as accepted. No domain-only edit of an identity exists.
- Disabled or unsaved NIP-05 activation does not show a copyable active address. Existing Save, shortcut/draft guards and compact Remove/Cancel behavior remain.
- Setup's authenticated snapshot adds only alias, global domain and activation state for impact preview. Changed names show saved/draft addresses; if global Custom stays unchanged, no NIP-05 names move. Affected enabled names trigger explicit confirmation when a previously empty default changes.
- **Superseded by WP1d.1b:** the initial WP1d.1a decision prohibited automatic Cloudflare zone derivation. WP1d.1b restores automatic suggestions with compatible saved-zone preservation and protection of intentional individual/legacy zones. Zone IDs are invalidated on actual zone changes; no DNS write or deletion is triggered. See the WP1d.1b addendum below.
- `/.well-known/nostr.json` remains domain-independent, retaining named/aggregate lookup, legacy flags and response behavior (including rewritten Host). No new host-header rule, outbound verification probe, access rule or public routing configuration.
- No changes to BIP353 DNSSEC, LNURL payment integrity, backend/offer binding, NWC, notification policy, private keys or platform packaging. A base-domain edit continues to alter inherited payment addresses/URLs through the established Setup path; it does not migrate offers or publish DNS. Public verification and actual routing must still be configured externally. Do not remove historical routing/DNS as part of this acceptance.

## Changed files

- `app/backend/app.py`: global domain resolver and authenticated preview/conditional save, Cloudflare source handling (refined by WP1d.1b).
- `app/assets/zap-activation.js`, `app/assets/setup-draft.js`, `app/assets/setup-ui.js`, `app/frontend/public/index.html`: global Setup domain selection, active NIP-05 address status, confirmed Save and preview, zone controls, cache revisions.
- `app/i18n/console/{de,en,es,fr,pl}.json` and generated `app/assets/i18n/console.js`: five languages; old automatic-zone wording removed.
- `app/tests/test_zap_activation.py`, `app/tests/test_unified_setup.py`, `app/tests/setup_draft.cjs`, `app/tests/zap_dialog_dismiss.cjs`, `app/tests/console_language_switch.cjs`: focused tests; existing Cloudflare expectations corrected to the initial WP1d.1a zone behavior, superseded by WP1d.1b.
- `README.md`, `docs/wp1d1-domain-management-design.md`, this report: relevant documentation and decision.

## Targeted test evidence (WP1d.1a historical results)

Local synthetic tests ran with the existing operator-side Python test environment and already present local argon2 dependency, isolated temporary config paths, no real credentials or test volume. Final run `/tmp/wp1d-final.Jig4jG/run.log`:

| Test | Result |
|---|---|
| Domain override atomic transaction, auth/CSRF, stale revision, reset, pending job and NWC/history sentinels, shared-source protection/removal | PASS |
| Enable NIP-05 with individual domain and absent global default; refuse reset until default exists or disabled | PASS |
| Domain inheritance, independent Cloudflare parent zone/ID/token incl. historical inherited marker and fresh setup, no persistence/DNS side effect on preview | PASS |
| Real simulated dialog controller, custom/reset drafts, cancel, busy/shortcut protection and retained WP1c removal UX | PASS |
| Compact existing confirmation structure and viewport bound | PASS |
| Setup draft, independent Cloudflare zone, domain change/retention preview | PASS |
| Live simulated five-language switch | PASS |

Total: **7/7 local targeted tests passed**. Catalog consistency, JavaScript/Python syntax and Git whitespace checks separately. A local ASGI HTTP run could not complete its test setup: the initial test interpreter lacked argon2; after reusing the existing local dependency, HTTP setup stalled and was stopped. Direct transactions did run with actual synthetic config, revision, authentication and CSRF checks. This is not a pass claim for the HTTP integration tests or a failure observed in the release image.

Prepared **13 targeted release-runtime tests** with the existing immutable release image, read-only source mounts, isolated tmpfs data, `--network none`, no pull/build and no operator credentials. Docker socket access was denied during this session, so the release checks and actual browser/manual verification have not been performed. The accepted 57-test WP1c suite was not repeated.

Operator helper scripts outside repository (not intended for public commit): `work/verify-wp1d1a.sh` and `work/restart-wp1d-test.sh`. The latter retains existing clone, volume, network, image and port checks from WP1c, updated only to the new signed checkpoint. No container or test data was changed in this session.

## Historical WP1d.1a manual acceptance instructions

The original alias-override acceptance cases and verifier are superseded by
WP1d.1c, because the operator rejected this feature during manual acceptance.
Do not rerun the previous whole targeted set. See the latest focused manual
acceptance instructions below.

## WP1d.1b — Cloudflare Zone Domain Refinement

**Status:** implementation complete; targeted local regression checks passed.
The operator manually confirmed automatic Cloudflare zone selection,
unchanged zone-ID retention and subdomain handling. The former alias-local
NIP-05 feature is superseded by WP1d.1c. The published v0.4.5.1 source was inspected
at `f4ad53002bee04090acc509954fedf5d60207a90` (see design report).

### Implementation

- `app/backend/cloudflare_zone.py` and `app/assets/cloudflare-zone-rules.js`:
  shared offline PSL data, matching registrable-domain suggestions in backend
  and browser, including multi-part and private suffix rules, wildcards and
  exceptions. Data is from the installed Debian publicsuffix 20231001.0357-0.1
  package; `app/assets/cloudflare-zone-rules.LICENSE.txt` retains upstream
  attribution and license. No new runtime dependency or network access.
- `app/backend/app.py`: restore existing inherited/custom/legacy policy;
  compute automatic zone using effective BIP353 receiving hostname after
  standard address resolution when activating Cloudflare or editing the
  receiving host/source. Do not repair inconsistent historical zone values
  on unrelated saves. Preserve a matching saved zone and unchanged credentials. Invalid or incompatible custom zones fail existing containment
  checks. When the effective zone changes, an old (also case-insensitively
  resubmitted) zone ID is cleared; a different explicitly supplied ID is
  accepted subject to existing syntax validation. The edit still uses the
  existing authenticated revision/atomic save transaction. The token and
  historical publication evidence remain intact. Missing ID blocks publishing.
- `app/assets/setup-draft.js`, `app/assets/setup-ui.js`,
  `app/frontend/public/index.html`: automatic/custom selection in both
  views, plausible zone choices, zone-change warning, zone-scoped draft ID,
  partial-save protection and impact preview. No change to NIP-05 behavior.
- All five console catalogs and generated console catalog refreshed;
  `README.md` corrected. Tests in `app/tests/test_cloudflare_zone_defaults.py`,
  `app/tests/test_unified_setup.py`, `app/tests/test_zap_activation.py`,
  `app/tests/setup_draft.cjs`, `app/tests/test_console_i18n.py` and
  `app/tests/console_language_switch.cjs` cover the affected paths.

### Regression evidence

Local tests use synthetic data, temporary configuration paths and the
existing local Python test environment:

| Targeted check | Result |
|---|---|
| PSL + fresh automatic selection + unsupported suffix/custom fallback | PASS |
| Compatible parent/delegated zone, custom/legacy zone preservation, BIP353 override | PASS |
| Actual zone change, stale ID rejection/clearing, distinct ID, unchanged token/publication evidence | PASS |
| Existing domain inheritance/NIP-05 and Cloudflare transaction | PASS |
| Setup draft with suggestions, custom selection, ID binding and reverting changes | PASS |
| Console five-language and relevant existing layout checks | PASS |
| Legacy Setup save and BIP353/LNURL separation (direct API handlers) | PASS |

**15/15 local targeted unittest tests passed** (including the JS draft
and language-switch harnesses). Final run: `/tmp/wp1d1b-final.HKlw4u/run.log`. Catalog generation/consistency, shell/JS
syntax and Git whitespace checks separately. Docker socket access denied;
the 12 targeted release tests (five new direct zone tests, one existing
NIP-05/zone transaction and six Setup API tests) are prepared in the
operator-only `work/verify-wp1d1b.sh`, but not executed here. The isolated
application container and existing volume were not modified.

### Historical additional manual acceptance (WP1d.1b; confirmed aspects need not be repeated)

Historical instructions only. On the current worktree use the WP1d.1c
command below, which includes the narrowly scoped test-only cleanup.
Use existing isolated instance and data; no real DNS changes:

```bash
cd ~/Documents/Codex/2026-12-20/new-chat-3/work
./verify-wp1d1b.sh && ./restart-wp1d-test.sh
```

Open `http://127.0.0.1:18049/app` and Setup.

1. With test BIP353 hostname `zap.alex71btc.com` and no saved zone, check
   the automatic suggestion `alex71btc.com` (an existing matching configured
   zone remains protected). Check a multi-part suffix such as
   `pay.example.co.uk` → `example.co.uk` in a draft. Do not publish DNS.
2. Select Custom and inspect the possible parent and subdomain choices.
   Select the actual test zone; save only intended configuration changes.
   A stored custom subdomain must not be changed by adopting/changing the base.
   A mismatched zone must be rejected rather than overwritten.
3. In automatic mode, move the base to another test host within the same
   saved zone. Confirm the preview and verify zone/ID/token remain unchanged.
4. Preview a move outside the saved zone, check the new suggestion and blank
   ID, then cancel/restore (or save only in the isolated data with a disposable
   test configuration). A stale old ID must not be reused; the old token
   remains set until explicitly replaced. Confirm no publication/deletion.
5. Verify the synchronized source choices in both Setup views, narrow display,
   DE/EN, retained global NIP-05 setting, and unchanged other settings.
   Restore the test configuration as needed; use no publish/delete actions.

The bundled PSL is a dated suggestion source, not a Cloudflare zone
discovery service. Unknown suffixes require explicit input; actual delegated
boundaries and token scope remain operator decisions. WP1d.2 and WP1d.3 are
untouched. No build, migration, commit or push.

## WP1d.1c — Domain Management Simplification

**Binding decision:** manual acceptance rejected separate NIP-05 domains per
alias. The unreleased feature was removed from the backend API, association
field validation, resolver, dialog controls, all five translation catalogs,
generated catalog, and feature-specific tests. No production cleanup or data
migration path was added. The existing global Custom NIP-05 domain,
inheritance, authenticated impact preview, existing identity/relay shortcuts
and all WP1a/b/c functions are retained. The original WP1c removal allowlist
and guard are restored exactly. WP1d.1b Cloudflare code/data has not changed.

The global domain applies uniformly to every direct and referenced identity.
A legacy WP1d.1a test-only stored field no longer affects resolution and is
rejected as an API input. Until that field is removed from the isolated
test data it is an unknown field to the existing conservative removal guard;
this is intentional, not a bypass. No published version used this field.

### Focused test-volume cleanup and reuse

Docker access is unavailable in this session. The operator-only
`work/restart-wp1d1c-test.sh` validates the signed checkpoint, image,
designated clone, mounts, original volume exclusivity, and web/relay ports.
It stops only the designated clone, mounts only its volume into a temporary
network-disabled helper using the existing immutable image, removes only
the abandoned `nip05_domain_override` key from local identity-map records
if present (with an exact private original config backup and atomic write),
and restarts the same container. It prints only counts/status, never
configuration contents. A no-op leaves config untouched; no other volumes,
credentials, keys, relay settings, wallets, NWC, database or history change.
If cleanup/restart fails, stop and inspect the isolated test instance before
resuming; the original deployment is never started or modified. This is
one-time development-test housekeeping, **not an installation migration**.

### Focused regression tests

Local checks use synthetic temporary config and the existing Python/Node
environment. The old alias-override tests were deleted and replaced by
tests that verify global domain resolution, ignored abandoned test-only
values, rejected input, unchanged public lookup, and preservation of WP1c
unknown-field safety. The affected preview and dialog harnesses were
updated (including the five-language check). **7/7 targeted local unittest
tests passed** in `/tmp/wp1d1c-final.D6eI0e/run.log`. The operator-only
cleanup payload was separately exercised against a synthetic file: exact
backup, unchanged remaining data, idempotency and duplicate-key rejection
all passed. Catalog consistency (662 console keys × five languages),
JavaScript/shell syntax and Git whitespace checks passed. Six focused
release-runtime tests are prepared, not executed here because the Docker
socket is inaccessible. No standalone Cloudflare regression suite or
previously accepted WP1a/b/c runtime suite was repeated. The existing
test container and its volume remain untouched pending the operator
command below.

### Manual acceptance

```bash
cd ~/Documents/Codex/2026-12-20/new-chat-3/work
./verify-wp1d1c.sh && ./restart-wp1d1c-test.sh
```

Open `http://127.0.0.1:18049/app`. The same dual-backend instance and
relay port 18050 are retained.

1. Open at least two Lightning addresses (preferably shared identity and
   independent identity). No individual-domain toggle or field is present.
   Active NIP-05 addresses all show the global Setup domain.
2. Disable NIP-05 in a test identity, verify the inactive address is not
   copyable, and re-enable deliberately. Zaps and relay controls are unchanged.
3. In Setup select global Custom NIP-05; preview that all impacted names
   use it. Cancel once; if saving, use only a test value. Base-domain changes
   preserve the explicit global Custom value. Switch global source back to
   inheritance and verify intended addresses follow the base.
4. Verify the affected NIP-05 preview, shared-profile shortcut and that the
   removed test-only metadata does not block ordinary allowed identity removal
   after the isolated test-volume cleanup. Restore test Setup values if needed.
   No DNS publication or deletion. Previously manually confirmed Cloudflare
   zone behavior need not be retested.

**WP6:** review/update the October 2023 Public Suffix List; document a
repeatable update and maintenance procedure, retain the upstream license
and verify parity of server/browser suffix handling. No PSL change in WP1d.1c.

No builds, commits, pushes, platform packaging changes, WP1d.2 or WP1d.3.

## Final acceptance – 2026-12-20

Status: ACCEPTED (WP1d.1 including WP1d.1a, WP1d.1b
and WP1d.1c)

Manual acceptance confirmed:

- Automatic and custom Cloudflare zone selection.
- Preservation of the Cloudflare zone and zone ID
  when switching between subdomains.
- Extended domain-change preview.
- Global NIP-05 domain and automatic inheritance.
- Complete withdrawal of per-alias NIP-05 domains.
- Successful cleanup of the single test override,
  including a backup.

Release-runtime tests:

- WP1d.1b: 12/12 passed.
- WP1d.1c: 6/6 passed.
- Total: 18/18 passed.

No outstanding functional issues remain.

Public Suffix List updates and long-term maintenance
remain scheduled for WP6.

WP1d.1 is technically and manually fully accepted.
WP1d.2 has not been started.
