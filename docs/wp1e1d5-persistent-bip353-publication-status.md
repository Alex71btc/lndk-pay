# WP1e.1d.5 – Persistent BIP353 Publication Status

Baseline: signed checkpoint `9636f33dad556d94bbcb3176b2038d9f0b8278af` (feat/v0.4.6-wp1a).
Status: IMPLEMENTED, LOCAL TARGETED TESTS PASSED. Release-runtime and manual acceptance pending.

## Cause and correction

WP1e.1d.4 deliberately applied strict-public DNS results in the current card
only. A later list request reconstructed publication status exclusively from
the saved offer and matching Cloudflare metadata. In DNS Mode None, no
provider evidence existed; navigation, reload and restart consequently
discarded the successful public verification.

The new optional `public_bip353_alias_checks` map in the existing configuration
stores only local observation metadata, keyed by alias: canonical payment DNS
name, SHA-256 of the exact offer, latest check timestamp and outcome, and
last successful verification timestamp (Unix milliseconds). No new database,
credentials, key storage, data migration or DNS operations are introduced.
The ordinary config transaction preserves dedicated evidence from the latest
file rather than stale snapshots. Atomic config updates discard evidence when
the effective DNS name or offer changes or an alias is removed; reverting
later does not recover the old evidence. Results from in-flight checks with
a changed binding or competing evidence are not committed. A busy check does
not replace prior evidence. Config I/O failure is not reported as success.

The existing strict DNSSEC resolver is reused unchanged. The new
authenticated, CSRF-protected POST to `/api/bip353/verify-published` (aliases,
public source) persists results from the per-card and central alias checks.
The existing GET remains read-only for compatible clients, provider checks,
and history/standard address verification. No Offer generation or DNS write
is performed by the check. No recurring DNS queries are introduced.

For the matching binding, the latest explicit public observation determines
the card status: validated exact match is published; validated absence,
different offer, invalid/ambiguous TXT or unavailable verification is
prepared with the relevant result. A previous successful timestamp remains
available as history for that binding, including after a later unsuccessful
check. Legacy Cloudflare fields, local preparation semantics, history, zone
configuration and wallet ownership are untouched. Without an explicit public
observation, existing provider-based status behavior remains unchanged.
A subsequent provider-only read cannot override the latest public
observation. More actions shows the last successful public-check time and
explicitly states that it is not a live availability guarantee. Both existing
manual verification actions remain; no visual redesign or change to the
accepted checkbox/status-dot design. Five UI catalogs and the generated
console asset are synchronized.

## Test evidence

53 distinct targeted local tests passed across the affected persistence,
DNS and UI paths:

- 7 new persistent-publication tests (real temporary config file; exact
  round-trip, binding and invalidation/restore, negative rechecks, concurrent
  config changes, busy/atomic failures, authorization and legacy Cloudflare
  evidence/history; no network or private application data).
- 8 existing manual DNS workflow/strict resolver and history tests.
- 3 console card/CSRF/translation tests, extended for saved and failed
  observations and reload.
- 24 configuration transaction and field ownership tests.
- 9 alias/domain resolution and DNS record parsing tests.
- 1 provider read-only repair preview and 1 strict DNSSEC worker test.

The cross-process lock test initially failed due to the pre-existing local
Argon2 test dependency being supplied via PYTHONPATH, which the subprocess
test replaces. Import reproduced the missing module. A temporary local test
environment referencing the same existing packages (no install or project
dependency change) passed that unchanged test. The changed persistence/UI
tests were rerun after final adjustments. Five-language catalog generation
and check, script syntax and Git diff check passed.

The Docker Desktop API socket is not accessible from the agent session. The
original v0.4.5.1 release image has therefore not been exercised for this
correction here. `../verify-wp1e1d5.sh` prepares 14 targeted release-runtime
tests with pinned image ID, network disabled, read-only source mounts and
isolated tmpfs. The existing test instances and all volumes remain untouched.
`../restart-wp1e1d5-test-instances.sh` is the adapted guarded restart-only
script for the two existing instances, accepting normal and /host_mnt bind
paths. Run it only after successful release-runtime testing.

## Maintainer acceptance

1. On Fresh (18051/18052; existing fresh.alex71btc.com), use a manually
   published alias with DNS Mode None. Check public DNS; matching strict
   DNSSEC yields green BIP353 published. Inspect More actions for timestamp.
2. Reload the browser and switch navigation away/back; green and timestamp
   remain without another DNS query. Repeat after the guarded restart of the
   existing container, with all data retained.
3. Recheck a known missing/mismatching/unverifiable fixture if available; the
   corresponding prepared status and reason must survive reload. A failed
   recheck is not presented as live success; prior success time is history.
4. On an existing disposable test alias, a deliberately replaced offer or
   changed effective DNS name must lose old evidence. Do not alter live
   aliases or real DNS records solely for this test; synthetic coverage
   verifies this case. Manual check remains possible under More actions.
5. Existing instance (18049/18050; test.alex71btc.com): confirm historical
   Cloudflare status, offers and identity/NWC settings are unchanged; verify
   a chosen alias if desired. Five translations checked locally.

No third acceptance instance, DNS/tunnel change, new image, commit or push.
The WP1e.2 architecture proposal is separate from this follow-up checkpoint;
no WP1e.2 functionality has been implemented. Practical LNDK acceptance
remains separately open.

## Final WP1e.1d.5 acceptance – 2026-12-21

Status: IMPLEMENTED AND FULLY ACCEPTED

The maintainer confirmed:

- All 14 targeted release-runtime tests passed.
- All six manual acceptance tests passed.
- Verified BIP353 publication status persists across
  browser reload, menu navigation and container restart.
- Existing Cloudflare publication evidence is preserved.
- Both existing acceptance instances and their data
  volumes are preserved.

The previously reported 53 local tests remain valid.
No additional test repetitions or image builds are required
for this development checkpoint.

The correction is approved for a separate signed commit:

WP1e.1d.5: Persist verified BIP353 publication status

The signed WP1e.1 checkpoint remains unchanged in history.

The practical LNDK BOLT12 acceptance remains a separate
outstanding test item.

The WP1e.2 architecture proposal remains outside the
development worktree. WP1e.2 implementation has not started.

No further code changes, builds, pushes or releases.
