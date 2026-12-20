# WP1c.2 — Remove Identity implementation and acceptance

- BOLT12 Pay v0.4.6; base checkpoint `cc2d816e6605da831d70a36db76da48ee23a6ec1`.
- Approved design: `wp1c1-delete-identity-design.md`; WP1b.2 remains closed without legacy migration. Both previous reports are preserved.
- Status: **WP1c.2 functional tests (55 release-runtime tests) and manual functional acceptance confirmed by maintainer. WP1c.2a UX polish implemented; targeted re-verification and visual acceptance pending.** No new image, commit or push.

## Implementation

- Existing Nostr identity & Zaps dialog: Remove identity / Identität entfernen, inline confirmation with selected address above it, reference/profile-specific explanation, localized blocking reasons and dependent count, safe cancel focus, draft and busy protection. Success reloads the current profile/card; failure re-reads the authoritative config and never resubmits automatically. Existing shortcuts and external-relay editing retained. All five console catalogs and generated assets updated with cache revisions.
- Existing authenticated GET/POST identity-config/zap API, distinct confirmed remove action, strict field allowlist, CSRF, existing target gates and HMAC setup revision. Server computes the scope and removal eligibility rather than trusting a client-supplied profile or dependent count.
- One local direct profile or reference is replaced with only `{"zap_managed":true,"zap_enabled":false,"nip05_enabled":false}`. No legacy migration, profile cascade, key rotation, new signer initialization, wallet/backend change, Offer or address deletion. Reassociation remains available through the existing managed dialog. A reference does not delete the source even on last detach. Shared sources (including disabled references), external/shadowed legacy definitions and ambiguous configurations are protected. Duplicate-key independent profiles retain existing aggregate NIP-05 behavior; ambiguous change to another published profile is blocked.
- Removal revalidates the target, revision, references, fallback and pending jobs against the latest raw configuration inside the existing atomic mutation lock. It writes only the selected entry and retains concurrent unrelated queue/config changes. No queue maintenance, receipt deletion or history rewrite during removal.
- Additional nonblocking owner-only sibling lock `.config.json.zap-admission.lock` protects against concurrent payable Zap admission between pre-validation, wallet invoice creation and durable queue insertion. Shared lock for existing Zap admissions across their await; exclusive lock for destructive removal, never across an await in the removal path. Recheck effective recipient/signer and managed record after acquiring admission to prevent a stale pre-validation from issuing an invoice after removal. The existing capacity reservation remains process-local; the additional lock protects removal against cooperative app workers across processes. Unrelated admissions may briefly defer removal. No lock is taken for ordinary payments. No private-key or data-format change.
- Affected nonterminal jobs, uncertain attribution and in-flight admissions block removal until ordinary processing finishes. Old unverified expiry is not terminal. All terminal receipt/delivery data remain intact; revocation can remove old notifications from the integrated access projection for only the detached alias. Previously published Nostr events cannot be recalled.
- Uses the existing runtime access-policy lock/refresh. A failed refresh yields a committed-config warning (HTTP 503 with structured code), not a successful runtime update; no rollback of config or duplicate mutation. The existing relay fail-closed child stop/recovery also covers unexpected policy-projection exceptions. Synthetic combined access-frame verification confirms NWC pairs, own receipts and the delivery epoch remain unchanged while the targeted alias's notification projection is revoked. No changes to the Go relay, packaging, LNDK or Android Companion.

Conservative boundaries: the existing registration/privacy/backend-availability gates for the address-bound dialog remain; standalone NIP-05 profiles outside that manager and externally configured legacy identities are not removed here. Uncertain/malformed data is retained. The existing legacy compatibility readers and WP6 audit follow-ups remain.

## Files

- Backend: `app/backend/app.py`, `app/backend/config.py`, `app/backend/local_nwc_relay.py`.
- UI: `app/frontend/public/index.html`, `app/assets/zap-activation.js`, `app/assets/i18n/console.js`, five `app/i18n/console/*.json` catalogs.
- Tests: `app/tests/test_zap_activation.py`, `app/tests/zap_dialog_dismiss.cjs`, `app/tests/console_language_switch.cjs`.
- Operator-only helpers outside the Git worktree: `../verify-wp1c.sh`, `../restart-wp1c-test.sh`.

## Test evidence

Final local targeted run: **50/50 passed**, including eight new direct transaction/authorization-projection tests, existing Zap resource/queue and request limits, integrated notification and selected receipt tests, dialog/controller and five-language console tests. Used only temporary synthetic config/data, existing local Python environment supplemented with existing local dependencies; this is not the published release runtime. Final local log: `/tmp/wp1c-verified.Escy92/run.log`. Catalog consistency, Python/JS/Bash syntax, Git whitespace checks passed.

The first host attempt hit a missing Argon2 dependency; the available local dependency directory resolved that. The host HTTPX/ASGI authentication setup timed out; the unchanged checkpoint also timed out in the existing auth/CSRF test with the same host environment (12-second timeout), so the entire authenticated HTTP suite is not declared passed. An initial direct regression run also included the already documented operator-only diagnostic dependency (`scripts/wp432-zap-diagnose.py` unavailable in this worktree); it was not copied or repeated in the final targeted run, and its WP6 follow-up remains. No other unexplained failure in the final local set.

Docker socket permission is denied in this coding session. The operator runner selects the existing exact local v0.4.5.1 image by previously verified immutable image ID, mounts modified source and tests read-only, uses only disposable tmpfs, no network/credential/real volume access and no pulls/builds. It selects 55 targeted release-runtime test methods, including all activation/API removal tests. Result is pending; do not mark WP1c technically accepted until it passes.

## Manual acceptance (after successful release-image tests)

Run from the existing development workspace:

```bash
cd ~/Documents/Codex/2026-12-20/new-chat-3/work
./verify-wp1c.sh
```

Only after all selected tests pass, restart the already running isolated clone so Python loads the changed bind-mounted source:

```bash
./restart-wp1c-test.sh
```

The restart helper verifies exact checkpoint and image, original source stopped, unique running labeled test clone, distinct existing data volume, read-only worktree binds and loopback ports 18049/18050. It never creates or deletes a container, volume or network and does not ask for backend credentials. No restart has been executed by the coding session.

1. Open `http://127.0.0.1:18049/app` and use the existing login. Use disposable receiving aliases/profiles rather than removing the previous accepted test identities.
2. Own direct local identity (including NIP-05-only): cancel once, then Remove identity. Confirm identity/relay settings cleared and Zap/NIP-05 off, no new signer or network publication. Verify address, BOLT12 Offer, wallet, ordinary receiving and history unchanged; reopen and reassign a profile intentionally.
3. Two aliases sharing a source: original removal blocked and dependent count shown; detach one referencing address; verify original profile and all other aliases, relay lists and flags unchanged; detach last reference and verify source remains until explicitly removed.
4. Check external legacy read-only and open-Zap reasons if matching fixtures exist; no need to change operator configuration or force invoices/receipts into a pending state just for manual checking. Synthetic tests cover those cases. A user wishing to remove an identity with pending jobs should wait for ordinary settlement/delivery.
5. Check Identity settings and Relay Manager shortcuts, translations/confirmation, no stale draft submission; verify both LND and Phoenixd NWC connections and transaction history in the existing clone. With integrated notifications configured, the intended access revocation must not change other aliases, NWC pairs, budgets or URIs.
6. Share final test summary and manual acceptance findings. No signed checkpoint or later work package assumed.

No new Legacy migration, private-key change, test-data edit, container change, release build, commit or push was performed by the coding session.

## WP1c.2a — UX polish after manual functional acceptance

The maintainer confirmed the 55 release-runtime tests and practical removal of independent and referenced profiles, protection of shared sources and successful reassociation. The requested polish does not change the removal guard, mutation, admission, persistence, runtime refresh or compatibility paths.

- No unsolicited removal warning on opening the ordinary settings. Clicking Remove identity reloads the authorized, no-store preview and shows a compact separate view inside the same native dialog. A blocked profile is still clickable for explanation, but the confirm action is hidden and disabled. A shared blocker lists actual current references (full configured Lightning addresses for registered/standard aliases, plain aliases for standalone profiles), rendered as list-item text; the previous count-only phrasing is replaced in all five locales.
- The API adds only a display-only `removal.references` field, calculated from the same authorized configuration snapshot. The existing server guard and its dependent count are unchanged. A change to an allowed profile's revision during the on-demand read requires a fresh deliberate click; a new blocked state is shown without a confirm action. The existing confirmed POST/revision/CSRF checks remain. A conflict at POST reloads and shows a newly blocked preview without a repeat POST.
- Settings and confirmation are sibling views, so normal controls are fully hidden during confirmation. The selected address and consequences remain visible; cancel/escape restores settings, focus and scroll position without writing. Wrapped text/buttons, viewport-height limit and internal scroll support small screens. No new dialog or configuration level.
- Targeted local verification: **4/4 passed** (authenticated current reference preview/no-store/deny anonymous, separate and height-bounded markup, real controller simulation including stale preview, cancellation and blocked reasons, five-language live switching). Generated i18n catalogs, Python/JS/Bash syntax and Git whitespace checks passed. The previous 55 tests were not repeated. The HTTP shared-reference test was supplemented with an assertion for the display-only field; only two affected API methods are selected in the separate release-image helper `../verify-wp1c2a.sh`. Docker access is denied here, so that run is pending. Local Chromium could not start due to sandbox filesystem restrictions; real narrow-screen appearance remains a manual acceptance point.

After successful targeted release verification, restart only the existing clone using the unchanged `../restart-wp1c-test.sh`:

```bash
cd ~/Documents/Codex/2026-12-20/new-chat-3/work
./verify-wp1c2a.sh
./restart-wp1c-test.sh
```

Manual acceptance: check ordinary open without warning; click Remove on a shared source and verify the actual address/alias list, no confirmation action and cancel returns to the intact settings; check an eligible disposable identity at narrow viewport width and height (title, scroll, address, Cancel, Remove identity); cancel and reopen. Check language switching. No additional builds, data modifications, container restart, commit or push performed here.

## Final acceptance – 2026-12-20

Status: ACCEPTED (WP1c including WP1c.2a)

All 57 release-runtime tests passed.

Manual acceptance confirmed:

- Removal of standalone and referenced Nostr identities.
- Protection of shared source identity profiles.
- Successful reassignment after identity removal.
- Blocking reasons displayed only after clicking Remove identity.
- Explicit listing of referencing Lightning addresses.
- Compact confirmation view.
- Correct cancellation and restoration of the settings dialog.
- Correct layout in narrow browser windows.
- German and English user interfaces.

WP1c is technically and manually fully accepted.
No outstanding functional issues remain.

The WP1b.2a and WP1c.1 architecture reports are included
in the checkpoint. No new legacy migration will be
introduced in v0.4.6. Existing compatibility is preserved.

WP1d has not been started.
