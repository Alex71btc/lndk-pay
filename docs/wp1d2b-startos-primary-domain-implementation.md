# WP1d.2b – StartOS Primary Domain Implementation

Status (2026-12-20): implementation and offline checks complete; isolated release API tests and actual StartOS acceptance pending. Baseline: `cae77ba2dc616394fc5f010b6921bd869d6237a6`. Approved architecture: [WP1d.2](wp1d2-startos-primary-domain-design.md).

## Implementation

- `backend/setup_config.py` validates the optional `BOLT12_PAY_STARTOS_PRIMARY_URL` using the existing HTTPS URL and IDNA domain validation plus the existing offline Public Suffix List. Only a public-domain-shaped HTTPS origin, with root/empty path and default port, qualifies. Empty, local/Tor, IP, reserved, unknown/nonregistrable suffixes and malformed origins are ignored. No reachability probing. Known suffix eligibility is conservative: unavailable/stale PSL data can suppress the convenience hint, not manual Setup or existing behavior.
- `backend/app.py` exposes normalized `startos_primary_domain` (or null) and a separate `startos_domain_prefill` boolean only in authenticated Setup. No URL/credential disclosure. Existing ENV resolution, setup revision, saved-domain priority and mutation/CSRF path remain unchanged.
- The scoped first-domain assessment requires current backend bootstrap lifecycle state, no existing domain policy, custom domain/address, DNS or Cloudflare credentials/config, aliases/retired aliases, identity or pending Zap state, legacy name maps, explicit standard offer selection, unassigned receiving backend, conflicting ENV, NWC connections, offer/transaction/BIP353/backend-object history. Reads only NWC metadata and the database in read-only mode; failure/ambiguity disables the prefill, not Setup. A perfectly empty restored config cannot always be distinguished from an unused new domain setup; the draft is still never saved implicitly.
- `setup-draft.js` starts with true server state. In an eligible unconfigured install the draft explicitly chooses inheritance and factory address names, including materializing a receiving address previously masked by matching ENV fallback. The general `guided_defaults`/legacy resolver stays intact. A differing existing base gets an explicit adoption action which changes only the draft base, not existing custom sources or individual address settings; no blanket adoption. Normal domain adjustment, preview, Save setup, confirmation/revision conflict and validation remain in force. Cancel restores server state without re-prefill in that editor session. Existing draft survives language change/rebase, without re-binding to a changed hint. The hint is hidden if saved or drafted base equals it.
- `setup-ui.js`, console HTML and five translation catalogs/generated asset provide the inline action and clearly distinguish suggested configuration from verified public access. Relevant asset revisions incremented. No new dialog or persistent source/model.

## StartOS packaging handoff

The actual release packaging source lives separately from the authorized writable development worktree. It was kept untouched; the versioned source candidate is `deploy/packaging/startos-primary-domain.patch`. It applies to the verified v0.4.5.1 wrapper (`f503fa1ff748ef6ae4d933606337d0d00243cc06`, SDK **5.0.0**, StartOS minimum 0.4.3).

The patch leaves `startos/primaryUrl.ts`, `fallback: false`, `lnurlEnv` and all four existing variables, SDK lockfile, service/relay interfaces and manifest unchanged. In `startos/main.ts` it reads the existing stored choice using the SDK's reactive file-model API and compares it with `bestUsable(effects).const()`. Only matching eligible stored/current HTTPS origin hostnames emit the optional hint. The app independently validates it; the four older variables still work for local/Tor and older wrappers exactly as before. No SDK upgrade or new package dependency.

At the next authorized packaging stage, apply the patch in a clean compatible wrapper checkout alongside the existing release process (pairing the new app image with the updated wrapper matters; only one component alone cannot provide this integration). Verify applicability before applying. No package rebuild or actual StartOS installation has been performed here.

## Targeted verification

| Check | Result |
| --- | --- |
| Python public-origin validator (including IDNA, case, explicit 443, 20 invalid/unsuitable categories) | PASS, using existing local venv |
| `app/tests/setup_draft.cjs` | PASS, existing domain/Cloudflare scenarios and new prefill, ENV address materialization, cancel/restore, rebase, existing override preservation, identical/missing hint |
| `ConsoleI18nTests.test_switch_preserves_setup_editing_qr_and_pending_requests` | PASS, real shipped JS controller in DOM fixture: prefill, discard, explicit adoption, identical-domain hiding, all five languages, no new requests |
| `scripts/build_i18n.py --check --scope console` | PASS, 664 keys × 5 languages; verification only |
| StartOS package patch `git apply --check` | PASS against the existing release wrapper |
| Patched wrapper `app/tests/startos_primary_domain_env.mjs` | PASS, actual typed helper executed via existing Node TS stripping, including missing/mismatched choice, local/Tor, insecure, invalid URL |
| Patched temporary wrapper TypeScript `tsc --noEmit --incremental false` | PASS against installed SDK 5.0.0 and existing dependencies; no emitted files/build |
| Python source syntax and tracked diff whitespace | PASS |
| New authenticated API tests and affected prior API regressions | PENDING. Docker socket inaccessible in this session; local Python app import blocked by missing existing release dependency `argon2`. No dependency installation. No API results claimed. |

Run the prepared operator-local script `work/verify-wp1d2b.sh` (sibling of this worktree) using the existing pinned v0.4.5.1 release image. It uses no pull, isolated network, disposable /data, read-only source mounts and synthetic test data; it executes seven targeted tests. No production or existing test volumes are mounted. Verify the three new API cases and the three existing domain regressions before acceptance. The previously accepted Cloudflare/NIP-05 code is unchanged; no full regression suite requested.

## Manual StartOS acceptance plan (after a later authorized candidate is available)

1. On StartOS 0.4.3 or actual supported target, install the candidate with no selected Primary URL. Verify StartOS Web UI works via local/Tor, no public suggestion, no new mandatory action. Select the existing **Set Primary URL** action and a public HTTPS origin; verify the service re-runs and setup offers it without retyping.
2. On demonstrably unused setup, inspect prefilled base, factory receiving names, inherited LNURL/BIP353/global NIP-05 domain. Verify no stored setting before Save. Cancel and verify no new configuration; click adoption again, then Save setup. Inspect preview and existing confirmation when applicable. Verify no automatic DNS publication, offer creation, or change in NIP-05/Zap activation. Restart and confirm saved values persist.
3. On an existing or restored test instance with different saved base and custom global NIP-05/LNURL domains, zone and zone ID: select a new eligible Primary URL. Verify old settings remain, one optional adoption action appears, Cancel/skip leaves all unchanged. Select adoption and inspect changes; save deliberately. Same zone retains ID/token; changed automatic zone uses existing ID invalidation. Verify individually configured fields and existing Lightning addresses, identity mappings, offers, NWC and history are retained except the explicitly confirmed inherited domain changes. Equal selected/saved domain: no extra hint.
4. Choose local/Tor, HTTP, nonstandard HTTPS port or remove chosen host while another interface address exists. Verify no automatic public suggestion, no replacement of saved base, old availability task behavior preserved. Restore/still select the eligible hostname and verify the suggestion returns only if different. Test actions while service stopped and running, including same-host scheme/port changes.
5. Change Primary URL while Setup is open and editing. Verify restart/revision conflict protection and review/Cancel/rebase; no silent draft rebinding. Check short/narrow UI and all five languages. Verify HTTPS, LNURL callback, already-published BIP353 and NIP-05 from an independent public client, only where intentionally configured; no automatic DNS changes.
6. Verify existing Docker/Umbrel with no hint and legacy ENV values remain unaffected. Real StartOS upgrade/restore and service lifecycle checks remain mandatory; local source and tests alone are not this acceptance.

## Scope / disposition

No migration, extra persistent configuration, automatic domain synchronization, relay/CLN/WP1d.3 changes, SDK upgrade, new dependencies, package or image builds, commits or pushes. The existing external wrapper and isolated test instance remain unchanged. The architecture report from WP1d.2 is retained.

## Technical acceptance – 2026-12-20

Status: IMPLEMENTED AND AUTOMATED TESTS PASSED

All seven targeted release-runtime tests passed using
the original, unchanged v0.4.5.1 release image.

WP1d.2 is technically complete. Native StartOS
integration and manual acceptance remain pending.

### Mandatory release candidate integration

- Apply deploy/packaging/startos-primary-domain.patch
  to the separate StartOS packaging repository.
- Perform native manual StartOS acceptance according
  to the existing acceptance test plan.
- Successful native StartOS acceptance is a mandatory
  release gate for the final v0.4.6 release.
- Defer additional container and package builds until
  the common release candidate.

No SDK upgrade or additional dependencies are required.
No general data migration has been introduced.

The existing WP1d.1 domain inheritance and Cloudflare
zone management architecture remains unchanged.

WP1d.3 has not been started.
