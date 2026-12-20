# WP1b.1 — Nostr identity & Zaps UX

**Release target:** BOLT12 Pay v0.4.6
**Base:** signed, accepted WP1a checkpoint `c3ac55a3bd929c5a9fda9dad4245b6b74a325a07`
**Branch:** `feat/v0.4.6-wp1a` (unchanged)
**Status:** WP1b.1 host runtime tests passed (41, maintainer-confirmed); WP1b.1a shortcut correction implemented, targeted navigation tests passed; manual recheck of the corrected shortcut pending.

## UX and implementation

- The address-bound dialog exposes external identity relays as an editable multiline list for existing profiles with a valid stored public key. One WebSocket URL per line; clearing the list restores the existing default-relay fallback (not an opt-out from external delivery).
- Linked addresses edit the owning identity profile, not a duplicate copy. The dialog identifies the source alias and explains the shared effect. A newly associated identity can be edited in the same dialog after its first save.
- Legacy identities backed only by the environment/name map remain visible but read-only for relay editing in WP1b.1: no implicit key materialization or legacy migration.
- Identity settings (corrected in WP1b.1a) loads the owning identity profile via the existing shared-tool controller, then opens the existing Nostr / Identity tool on the same Lightning Address Manager page, scrolls to it and focuses its summary. Relay Manager navigates to the existing protected `/relay` page.
- Unsaved changes and requests in flight prevent shortcut navigation; Save remains explicit. Closing the dialog discards drafts as before. Language switching preserves the draft.
- The hints distinguish NIP-05/external encrypted Zap delivery from integrated NWC and notification routing. Existing colors, dialog conventions, icons and all five languages (EN/DE/ES/FR/PL) are retained.

## Persistence and security

The existing authenticated, CSRF-protected `/api/identity-config/zap` endpoint accepts an optional relay list only on the confirmed save action. It resolves the profile owner on the server under the existing setup revision and strict config transaction. A relay-only save changes only that profile's `relays`; it does not add activation flags, modify alias mappings, regenerate keys, change the selected wallet, replace pending Zap jobs, change NWC data, or alter integrated relay settings. Combined option/relay changes are written atomically.

The server checks a maximum of 20 entries, URL length (256 UTF-8 bytes), WebSocket URI syntax, host/port, whitespace, credentials and fragments; it deduplicates entries. It reuses the NIP-57 relay URL syntax checks and the WebSocket parser without making network probes. Existing private external relays remain valid; no public address, new relay, or delivery policy is automatically enabled. Public receipt egress checks are unchanged.

## WP1b.2 — Legacy migration, read-only findings

No new startup migration, rewrite, data normalization or key operation has been introduced. The following findings are from source inspection only, not a live-volume audit:

| Existing source | Current behavior / migration concern |
| --- | --- |
| `identity_map[alias]` | Contains public key, relays, independent NIP-05 and Zap flags; `zap_managed` distinguishes managed Zap activation. Relay edit must not implicitly set this flag. |
| `zap_identity_alias` / `nip05_use_zap_identity` | References the source profile, while per-address flags remain independent. Preserve reference direction, key and alias ownership; do not duplicate or collapse profiles merely because keys match. |
| `NOSTR_NAME_MAP` / `nostr.name_map` | Legacy fallback name mapping at startup; environment takes precedence over config. The raw environment string and dict paths warrant separate tests (the existing normalization helper is not called by current assignment). Do not materialize environment keys or infer new permissions in WP1b.1. |
| Legacy Zap status and LNURL | `_zap_activation_status`, `_zap_configured`, legacy LNURL key resolution and managed resolution are distinct. Explicit false, implicit defaults, missing keys and shared references need a pre/post comparison before any migration. |
| `nostr.default_relays` / `NOSTR_DEFAULT_RELAYS` | Existing startup fallback and public NIP-05 publication use different code paths (effective startup/default list vs raw config default list). Preserve current behavior here; verify custom/default/empty lists and environment overrides in WP1b.2. |
| `nostr.zap_poll_interval` / `NOSTR_ZAP_POLL_INTERVAL` | Existing startup migration for historical intervals is independent of identity editing; unchanged. |
| `pending_zaps`, encrypted key store, `local_relay_zap_notifications` | Receipt jobs, signer identity, notification keys and integrated/external delivery policy are independent. Existing encrypted-key migration/recovery code must not be rerun or replaced by a Zap settings migration. |

For WP1b.2: inspect a read-only copy of the designated test configuration, count legacy/managed profiles and dangling references without logging keys or credentials, compare LNURL/NIP-05 visibility, recipients, effective external relays and delivery policy, and define an explicit reversible migration before modifying anything. No live diagnostic is claimed in this WP because Docker access is denied.

## Targeted test results

- The accepted WP1a HEAD and good GPG signature were verified; initial worktree was clean.
- 15 local frontend/catalog tests plus 17 subtests passed (dialog save/dismissal, shortcut navigation, relay draft, five-language switching, catalogs and layout checks not requiring the backend). Two backend-dependent layout cases were deselected.
- Python AST syntax, JavaScript syntax, translation catalog generation/check and Git diff whitespace check passed.
- Eleven isolated checks of the actual relay URL helper functions passed (valid/private URLs, deduplication, default reset and invalid URL rejection). These bypass app startup and do not substitute for the API tests.
- The targeted API and relay test collection was attempted but blocked by missing `argon2` in the existing host venv. No dependencies were installed or existing environments modified. Docker daemon access was denied by the session.
- Additional API tests are implemented: shared relay persistence/NIP-05/notification lookup, resetting defaults, preservation of legacy flags, pending jobs and delivery policy, stale revision, CSRF/confirmation, invalid URLs, environment-only rejection and combined atomic save. They had not executed during the initial implementation session; subsequently the maintainer confirmed 41 host runtime tests passed.
- Run the separate host helper `../verify-wp1b1.sh` (from this worktree) using the exact previously verified local release image. It mounts code/tests read-only, uses only disposable tmpfs and runs the targeted suites with network disabled. No tests touch existing wallet data.

## Manual acceptance

Reuse the existing WP1a container on web 18049 and relay 18050; its source mounts are the same worktree. Restart that container only after host-side verification, preserving its original data volume, network, LND audit attachment, and backend credentials. Do not start the original WP4.2 instance or create another clone. No builds are needed.

1. Open `http://127.0.0.1:18049/app` and use the existing login. Open Nostr identity & Zaps for an existing test address and check its source alias, npub, flags and relays.
2. On an existing test identity, add/remove a relay, Save and reopen. Check persistence, then restore the original relay list. If testing the default fallback, record the original list first; an empty list selects the existing defaults. Check a linked address where available; the source profile should reflect the same list without changing either address's flags, key or wallet.
3. Enter an invalid URL, verify rejection, then discard the draft. No other settings should change. No real payment required merely to check persistence.
4. Verify Identity settings loads the original identity profile and expands the existing Nostr / Identity section on the same page; Relay Manager opens the existing page. Check no change in integrated NWC/notification mode, public address or relay enablement. Check both shortcuts are disabled when a draft is pending.
5. Check DE/EN/ES/FR/PL, especially draft preservation and labels on a narrow display. Confirm existing NIP-05/Zap behavior and established NWC connections using only intended test wallets. Use an existing known test identity for real Zap acceptance if desired; no credentials should need re-entry.

## Changed files

- `app/backend/app.py`
- `app/frontend/public/index.html`
- `app/assets/zap-activation.js`
- `app/i18n/console/{de,en,es,fr,pl}.json` and generated `app/assets/i18n/console.js`
- `app/tests/test_zap_activation.py`, `app/tests/zap_dialog_dismiss.cjs`, `app/tests/test_console_i18n.py`, `app/tests/console_language_switch.cjs`
- This report. The host verification helper is outside the worktree.

No Delete Identity, domain inheritance, automatic relay integration, Relay Connectivity Check, NWC relay migration, CLN, packaging, builds, commits, pushes or releases.

## WP1b.1a — Identity settings shortcut correction

The manual WP1b.1 acceptance identified that the original Zap settings shortcut opened Zap Notifications rather than Nostr / Identity. This correction replaces only that navigation target and its translated label. The shared controller exposes the existing `loadIdentityConfig(alias)` GET path; no new API, save request or migration is introduced.

- Use the original identity alias returned by the activation API, including when the receiving address references a different shared profile. If an address has no assigned profile, load its own alias; an unresolved/blocked identity does not navigate.
- Retain the busy and draft guards during the GET. On success, close the dialog, expand Nostr / Identity, scroll and focus its summary. On failure, stay in the dialog and report the existing error; do not relabel stale identity fields.
- Keep the external relay editor and Relay Manager shortcut unchanged. Invalidate the affected browser asset cache revisions.

Targeted checks: two pytest cases passed (real dialog/shared-tool controllers with simulated DOM and HTTP; five-language live switching); JS syntax, generated catalogs and Git whitespace checks passed. The controller test verifies direct/shared source selection, loaded saved key/relays/flags, no extra POST, blocked/unassigned identities, failed load, unchanged manual GET and Relay Manager navigation. The 41 previously passed host runtime tests were not repeated because backend and persistence code are unchanged by WP1b.1a.

Files in this correction: `app/assets/shared-tools.js`, `app/assets/zap-activation.js`, public/admin HTML (admin: shared asset revision only), five console translation sources and generated asset, `app/tests/zap_dialog_dismiss.cjs`, `app/tests/console_language_switch.cjs`, this report.

Manual recheck: hard-refresh the existing manager page; open an address with an existing (ideally referenced) identity and click Identity settings. Verify the source alias, stored key, relays and flags are automatically loaded and that the Relay Manager shortcut still works. No build, commit or push.

## Final acceptance – 2026-12-20

Status: ACCEPTED (WP1b.1 including WP1b.1a)

All 41 release-runtime tests passed, including the
separately executed test using the existing local
diagnostic script.

Manual acceptance confirmed:

- Direct editing and persistent storage of external
  identity relays.
- Shared relay lists for referenced identity profiles.
- Independent relay lists for standalone Nostr identities.
- Correct default relay lists for newly created identities.
- Synchronization with the existing Nostr / Identity settings.
- Identity Settings shortcut automatically loading the
  correct original identity profile.
- Correct Relay Manager shortcut navigation.

No outstanding functional issues remain.

### Deferred test infrastructure follow-up (WP6)

Investigate the missing local test dependency required
by the Zap diagnostic script and improve reproducibility
of the affected test.

The operator-specific diagnostic script must remain local
and must not be included in the public repository.

This follow-up is not a release blocker for WP1b.1.

WP1b.2 legacy migration remains out of scope and has
not been started.
