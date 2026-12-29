# WP4c – Final development checkpoint for BOLT12 Pay v0.4.6

29 December 2026 · Branch `feat/v0.4.6-wp1a` · Signed base `3700bd55bc3a30e27f6b7fe74b517ea8a0f3b948`

## Acceptance and scope

The maintainer accepted WP3 and WP4 through WP4a.6. This supersedes pending practical checks in the earlier implementation notes. The accepted flows include publishing and removing identity proofs, the green address status, browser extension, QR, deep link and bunker sign-in, shared identity across both managers, switching and disconnecting. The maintainer verified the full Zap notification path with a dedicated NIP-46 signer without a stored personal notification nsec, including delivery after container restart without reopening the UI or signing in again. All three final WP4a.6 UX checks passed. The local WP4a.6 release log also records successful runtime and host UI checks.

## Repository and snapshot evidence

The worktree root, branch and base matched the request. Git verified the base signature with fingerprint `7C1CD1A079E2351B7DEF9E180295D5E79F6FAE4F`. The real staging area was empty. The initial inventory contained 29 modified and 31 new files. WP4c adds only this record and the supplied [WP4b report](wp4b-final-nostr-security-review.md), with Markdown hard breaks represented by backslashes to avoid trailing spaces.

The supplied `bolt12-pay-wp4b-review.zip` had SHA-256 `93372b8228b786297924a9f70f0b3aea7213f1e6caf38feeb010950ef4f3bf74`. After removing the archive root prefix, SHA-256 of each regular file's bytes was compared with the tracked and non-ignored untracked worktree inventory before adding these two reports. All 651 shared paths matched, including all 355 archived app files. No application content divergence was found.

- The archive alone included a worktree .git pointer, excluded from comparison and staging.
- The archive omitted the unchanged tracked .env.example and lnd submodule reference. Neither is part of the change.
- Of the initial 60 changes, 59 matched the archive. The remaining security test file matched the separately supplied test source byte for byte (SHA-256 `fe6258cedcdae1d1b8857a321a7d8e7927fa7815bdf6bb45503c448e6fa025a8`).

The archive comparison covers content, not Git provenance, deployment configuration or proof of the exact runtime used for every test.

## Security and verification

The supplied Python 3.12 logs confirm 99 tests and 37 subtests passed in the first run, then 130 tests passed in the expanded run. Each log reports 12 warnings. The runs overlap through inherited tests. The two additional negative cases cover logout with a pending remote signature and isolation of a connected signer across admin sessions. WP4b found no confirmed critical or high vulnerability or release blocker within its risk-based scope.

Keep the single-worker process model and trusted HTTPS/proxy configuration. The review does not certify every route, browser sink, relay conflict, resource limit, storage race or delivery failure. See WP4b for residual risks. WP4c repeated no runtime or payment tests.

WP4c checked the tracked diff and the complete proposed diff with an isolated Git index, including whitespace and file scope. Syntax checks covered 17 Python sources, 16 JS/CJS files, 11 inline scripts in three HTML files and 10 JSON catalogs. A targeted credential-pattern check found no matching secrets. No logs, databases, archives, local operational scripts or backups are included.

## Proposed checkpoint

`feat: complete Nostr identity publishing and NIP-46 signer integration`

The 62 paths below cover 26 application files, 21 test files and 15 reports. Signing and the separate development-branch push require maintainer authorization. After verified backup of the signed checkpoint, proceed to WP5a Android Companion v1.2.3 inventory. No Android changes or release actions are included here.

```text
app/assets/header-nav.js
app/assets/i18n/console.js
app/assets/i18n/pay.js
app/assets/nostr-connection.css
app/assets/nostr-connection.js
app/assets/nostr-publication.js
app/assets/notification-signer.js
app/assets/shared-tools.js
app/assets/zap-activation.js
app/backend/app.py
app/backend/config.py
app/backend/nip39.py
app/backend/nip46_signer.py
app/frontend/admin/index.html
app/frontend/admin/relay.html
app/frontend/public/index.html
app/i18n/console/de.json
app/i18n/console/en.json
app/i18n/console/es.json
app/i18n/console/fr.json
app/i18n/console/pl.json
app/i18n/pay/de.json
app/i18n/pay/en.json
app/i18n/pay/es.json
app/i18n/pay/fr.json
app/i18n/pay/pl.json
app/tests/console_language_switch.cjs
app/tests/header_nav_ui.cjs
app/tests/nip39_ui.cjs
app/tests/nostr_connection_ui.cjs
app/tests/nostr_publication_ui.cjs
app/tests/notification_key_removal_ui.cjs
app/tests/notification_signer_ui.cjs
app/tests/pay_language_switch.cjs
app/tests/test_console_alias_addresses.py
app/tests/test_console_i18n.py
app/tests/test_nip39.py
app/tests/test_nip46_signer.py
app/tests/test_nostr_manager_layout.py
app/tests/test_notification_key_removal.py
app/tests/test_notification_signer.py
app/tests/test_pay_form_interactions.py
app/tests/test_pay_i18n.py
app/tests/test_public_pages_i18n.py
app/tests/test_wp4b_security_edges.py
app/tests/test_zap_activation.py
docs/wp3a-nip39-external-identities.md
docs/wp3b0-lawallet-publication-research.md
docs/wp3b1-one-click-nostr-publication.md
docs/wp3b2-nostr-publication-reliability-design.md
docs/wp3b3-reliable-nostr-publication.md
docs/wp3b4-final-publication-ux.md
docs/wp3b5-wp4a-simple-nostr-publication.md
docs/wp3b6-wp4a1-complete-nostr-onboarding.md
docs/wp4a2-central-nostr-connection.md
docs/wp4a3-nostr-connection-reliability.md
docs/wp4a4-unified-nostr-signing.md
docs/wp4a5-notification-signer-final-ux.md
docs/wp4a6-final-nostr-ux.md
docs/wp4b-final-nostr-security-review.md
docs/wp4c-final-development-checkpoint.md
tests/test_pwa_handoff_assets.py
```
