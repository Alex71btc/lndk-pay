# WP1b.2a — Legacy Zap Settings Migration Design

- Release target: BOLT12 Pay v0.4.6
- Authoritative base: `cc2d816e6605da831d70a36db76da48ee23a6ec1`, `feat/v0.4.6-wp1a`
- Date: 2026-12-20
- Status: **Closed — binding decision: no new legacy migration in v0.4.6; WP1b.2b cancelled.** No production implementation. See section 9 for the final decision and the available operator inventory.
- WP1a and WP1b.1 (including WP1b.1a) accepted. Prior WP1b.1 report records the 41 release-runtime tests and manual acceptance; they are not rerun here.

## 1. Decision summary (historical design proposal)

Sections 1–8 preserve the analysis and previously evaluated options for traceability. The binding decision in section 9 supersedes all implementation recommendations, migration plans, inventory prerequisites and proposed WP1b.2b tests. They are not release requirements.

Do not perform a blanket conversion of legacy Zaps. The current storage and runtime activation models are distinct, and the old implementations do not have a single consistent definition of “enabled”. A migration based solely on a bool, the dialog badge, or the presence of a public key can change public LNURL behavior, NIP-05 discovery, or the authorized recipients of the integrated relay.

Recommend a single shared migration in the application, not three package-specific migrations:

1. Inventory source shapes and conflicts locally; do not write anything.
2. After explicit design approval, implement a pure, deterministic planner and baseline-vs-candidate behavioral comparison.
3. Move only provably equivalent, **file-owned** legacy identity records into `identity_map`, and convert only equivalent, already-active legacy records to managed status. The common path should be small; all ambiguous records remain untouched and continue to use their existing compatibility path.
4. Retain external environment configuration, fallback semantics, notification policy, existing key storage, and legacy readers until their separate deprecation criteria are met.
5. Apply an atomic, reversible transaction only after an accepted dry run and implementation tests. No automatic repair of historical inconsistencies. No global user-facing configuration migration toggle, no new dialog in this work package.

If the live inventory is empty or contains only already-managed identities, the migration is a no-op. Do not write a marker, regenerate keys, or change configuration merely to declare completion.

This design allows a bounded safe migration even when some legacy identities cannot be migrated. It does NOT promise that every old installation can be converted without a decision by its operator.

## 2. Source inspection at the accepted checkpoint

Start point: `docs/wp1b1-nostr-identity-zaps-ux.md`, especially its legacy findings and final acceptance. The source worktree is clean before this report; GPG reports a good signature for the stated checkpoint. The local trust database is not writable in this session. This is a source review, not a live payment or security audit.

### 2.1 Sources, precedence and lifetime

| Source | Current behavior | Classification |
| --- | --- | --- |
| `nostr.name_map` | Historical alias-to-public-key map, read at startup by `_get_setting` from `CONFIG_JSON_PATH`. The current default file contains an empty map. | File-owned legacy storage; nonempty, safe entries are candidates. Empty map is harmless, not a migration task. |
| `NOSTR_NAME_MAP` | A nonempty environment value takes precedence over the *entire* file map, not per alias. Empty string or unset falls back to file. The result is assigned directly to the module global. | External operator-owned compatibility input; retain, not a DB/file-owned migration source. |
| `identity_map[alias].nostr_pubkey` | A nonempty stored key wins over the name-map fallback in the direct legacy LNURL lookup; no per-key validation/normalization at that lookup. Managed lookup resolves the selected profile then uses its stored key or the map fallback. | Current canonical storage. Preserve keys, entry order and aliases. |
| `zap_identity_alias` | Managed recipient resolution follows exactly one reference to a source profile, not a recursive chain. A source may be referenced by multiple receiving aliases. An unresolved reference can fall back to the name map at the source name. | Current reference model; never flatten, deduplicate or change direction during migration. |
| `zap_managed`, `zap_enabled`, `nip05_enabled`, `nip05_use_zap_identity` | Per-address state; readers differ in their use of absent flags, truthiness and explicit True. | Current semantics and legacy compatibility marker; not uniformly redundant fields. |
| `identity_map[alias].relays` | Source-specific ordered list. Missing/empty falls back to defaults; on the notification route a normalized empty result also falls back. | Current regular configuration; no global rewrite, deduplication or default materialization. |
| `NOSTR_DEFAULT_RELAYS` / `nostr.default_relays` | Nonempty env overrides file for startup runtime; env text split by comma. NIP-05 uses the raw config default list instead. | Regular operator/default settings; keep both existing paths. |
| `NOSTR_ZAP_POLL_INTERVAL` / `nostr.zap_poll_interval` | Existing setting controls worker timing. Historical 15-to-1 interval migration already runs on startup when env not set. | Regular operator/performance setting; not a new migration target. |
| `NOSTR_SERVER_PRIVKEY`, `NOSTR_NOTIFY_NSEC`, encrypted store, legacy secret fields | Nonempty env takes precedence over saved secret in `_get_secret`. The notification signer can fall back to the app signer. Existing encrypted-key migration/recovery owns plaintext legacy key cleanup. | Separate security lifecycle; never copy, read for migration, rotate, reset, unlock or regenerate. |
| `pending_zaps`, relay settings and notification policy/epoch | Queue, settlement, delivery and local relay authorization state. | Current live state; outside migration. |

Evidence: `app/backend/app.py`: `_get_setting`, `_get_secret`, `_get_nostr_pubkey_hex_for_name`, `_load_nostr_name_map`, `_get_nostr_identity_for_name`, `_identity_relays`, `_managed_zap_entry`, `_lnurl_zap_keys`, `_notification_signing_privkey_hex`. `app/backend/zap_notifications.py`: `identity_recipient`, `recipient_map`.

Important additional finding: `_load_nostr_name_map()` can parse a historical comma-separated alias:value string and normalize alias spelling, but it is not called by the current global assignment. Actual readers use `.get`, `.keys` or `dict(environment)`, so a raw environment string (or malformed file value) is not reliably supported by those consumers. A public key in npub form is also not normalized by all legacy consumers. Do not assume a textual name map was operational just because a parser exists. Do not silently restore/activate such entries as part of this migration. Inventory the input format, test both the historical and intended path, and treat any parser repair as a separate, explicit compatibility decision; no JSON-string extension or silent coercion.

The setting file and runtime file can differ: `CONFIG_JSON_PATH` (setting lookup, defaults migration) versus `APP_CONFIG_PATH` (runtime transactions). Only one shared file supports an atomic move. Require the same resolved file for automatic migration; split files or externally managed/read-only files stay unchanged. Never migrate data between those paths on a guess.

### 2.2 Separate truth tables are required

The main readers are not interchangeable:

| Surface | Legacy (not strict `zap_managed is True`) | Managed |
| --- | --- | --- |
| LNURL metadata `allowsNostr`, `nostrPubkey` | Uses app receipt signer, even when no recipient/key or explicit false is configured (if signer exists). | Requires enabled flag and valid resolved recipient, then an available signer. |
| LNURL callback Zap admission | Signer required. Direct stored public key or name-map fallback is expected recipient; does not check the old `zap_enabled` flag. `_parse_zap_request` compares the signed p tag only if expected key is nonempty. | Rejects disabled/invalid recipient; validates the resolved canonical recipient and signer. |
| BOLT12 Pay discovery | Requires `_get_nostr_identity_for_name` to supply a nonempty key, enabled flag and signer. A nonempty partial legacy entry does not fall back for this lookup. | Uses the same key/signing decision as managed LNURL. |
| Activation dialog | `_zap_configured` defaults missing `zap_enabled` to true only with a valid resolved key. It uses reference resolution even for legacy status. `legacy`/waiting/off badge; not proof of actual callback admission. | Uses configured bool plus signer/recipient readiness. |
| Integrated encrypted notifications | `recipient_map` starts with name map, then applies explicit false/malformed overrides, resolves references and filters hex keys. | Same recipient map; managed status alone does not grant authorization. |
| NIP-05 named lookup and aggregate listing | Only a stored `identity_map` record with truthy `nip05_enabled` is published. Stored direct key wins; without it, only explicit `nip05_use_zap_identity is True` resolves the referenced/fallback key. A name-map-only identity is not published merely because legacy helper/UI flags default true. | Same NIP-05 code, independent of Zap managed state. |

Code evidence: `lnurl_pay_metadata`, `lnurl_callback`, `_parse_zap_request`, `_payment_target_discovery`, `_zap_configured`, `_zap_activation_status`, `_zap_activation_view`, `nostr_well_known` in `app/backend/app.py`.

Critical example: a legacy identity with a valid stored key and explicit `zap_enabled=false` can display “off” and be excluded from integrated recipients while LNURL metadata still advertises a signer and the legacy callback does not honor that false flag. Setting managed true + false would change actual LNURL acceptance; setting true would violate the configured disabled state. Neither is a transparent migration. Mark this as a behavioral conflict and preserve its record. Escalate as a separate confirmed security/compatibility decision; do not hide the conflict or call it a successful conversion. Similarly do not add disabled managed entries to unspecified names simply to make the metadata look consistent: legacy signer-only advertisement on other names would change.

Other blockers: partial records with only relays/flags and effective fallback names; noncanonical hex or npub in old raw paths; conflicting stored/reference keys; unknown-type flags; malformed names, dangling references, chains/self-cycles; unresolved signer errors. A parseable key is not enough. For example, the managed path normalizes an npub to hex while legacy raw comparison and recipient projection do not consistently do so. This can change actual acceptance or local recipient eligibility. An empty/stale/locked signer must not be repaired by the planner. Compare valid available and unavailable/locked signer states symbolically, and exclude invalid/unknown error states from automatic conversion.

### 2.3 Address, relay and privacy semantics

- `_resolve_lnurl_alias` selects a configured alias before legacy map/wildcard resolution. `_receiving_lnurl_alias` checks the bound backend availability. Address resolution, fixed amounts, BOLT12 offers, public receiving backend, lifecycle/retired aliases and DNS/NIP-05 domain settings must not be migrated. An identity is not a wallet or receiving address.
- `_zap_activation_target` is scoped to the current registered/standard LNURL address, its domain, compatible mode and available backend. Pure NIP-05 identities and legacy wildcard-only names may exist outside that manager. Do not create a payment alias to make them fit.
- `nostr_well_known` checks aggregate listing policy and payment-page visibility for registered aliases; named lookup has a separate path. Its relay dictionary is keyed by public key: independent profiles with the same key may overwrite each other in aggregate iteration order. Preserve existing record order, duplicate-key shape and both named and aggregate behavior. No automatic merging on public-key equality.
- `_setup_pristine` also examines `identity_map`. Materializing the first identity on an otherwise pristine installation can change setup behavior. The migration must not turn a pristine instance into a configured one. Require an already explicitly configured existing receiving address and unchanged setup-pristine result.
- `_effective_default_nostr_relays` uses normalized startup values, falling back to the target five-default list for empty/old six-default lists. The existing `_migrate_default_nostr_relays` independently updates missing/old file defaults; this occurs after the module reads the runtime default list. Preserve actual existing behavior (including any raw-vs-effective distinction at startup). Do not merge it with identity migration.
- `nostr_well_known` exposes a profile's raw explicit list or raw file defaults, while `_identity_relays` and `_notification_relays_for_pending_zap` use normalized effective defaults. Old strings, malformed lists, duplicate URLs and empty lists do not necessarily behave alike. Preserve list values, order, presence and inheritance; do not materialize the default list into a new profile (future operator changes must still apply). Do not revalidate/rewrite unchanged legacy relay URLs as though they were new WP1b.1 edits.
- Privacy mode, public listing, hidden/paused wallets, DNS and wildcard settings remain gates in their respective existing paths. An eligible identity migration cannot broaden any of them.

### 2.4 In-flight Zaps are not identity records

Receipts and encrypted notifications have independent delivery state.

- `lnurl_callback` creates a durable `pending_zaps` job with receiving backend, payment hash, raw signed request, recipient/payer, invoice, amount, sender-selected relays and expiry. Managed new jobs pin `expected_receipt_signer`; old jobs may lack it. Own-receipt projection may carry a separate `local_receipt_signer`.
- `_build_zap_receipt_event` reuses a saved signed receipt; new receipts honor a pinned signer where present. Existing jobs are NOT backfilled with a new signer assumption. Preserve every signed event, per-relay result, timing, settlement evidence, retry and delivery checkpoint.
- Receipt publication uses the job's original sender-selected relays (or raw startup `NOSTR_DEFAULT_RELAYS` fallback for an old missing/empty list). External encrypted DM delivery computes identity relays at retry time via the current profile/alias or identifier fallback. Thus preserving queue bytes alone is necessary but not sufficient: compare effective external DM destinations for existing jobs before/after, including their order.
- `zap_notifications.policy` distinguishes external, both, integrated and disabled and authorizes local projection only with the planned and current local mode, unchanged valid epoch, matching recipient, non-private mode and verified event/settlement. No automatic change to an epoch, access list, integrated enablement, public URL or policy.
- Maintain the exact `recipient_map` (alias identity and normalized key) and local staging eligibility before/after. Do not requeue, drop, prune, settle, resend or re-sign anything during migration. Do not call `_get_pending_zaps` from an inventory script (it can normalize/write the queue).

The managed path pins the signer for **new** Zap jobs; conversion of an otherwise equivalent legacy-enabled identity changes that internal protection for future invoices. This is a lifecycle/security improvement already present in managed behavior, not a rewrite of existing receipts. Explicit design acceptance is required for this difference; if strict equivalence includes future signer-reset behavior, restrict the migration to storage-only until approved.

Evidence: `app/backend/app.py` `_build_zap_receipt_event`, `_notification_relays_for_pending_zap`, `_deliver_zap_notification`, `_process_pending_zaps_once`, `_zap_is_terminal`; `app/backend/zap_notifications.py` `planned_mode`, `policy`, `eligible_for_local`, `projection`.

## 3. Proposed migration rules (not implemented)

Distinguish two transformations. Storage normalization moves a file-owned name-map record into the current identity storage. Managed activation conversion changes the legacy execution branch; it is separately contingent on equivalence and the new-job signer-pinning decision.

| Candidate | Proposed action in WP1b.2b, subject to verified equivalence |
| --- | --- |
| Current managed identity with complete stored key/reference | No write; already current. |
| Direct stored legacy identity with canonical, valid lowercase 64-hex public key and explicit true or absent Zap flag, no reference or overlapping name-map key, already existing explicit LNURL address | Convert legacy mode only: `zap_managed=true`, `zap_enabled=true`; retain all other fields exactly, including missing NIP-05 flag, relay list and existing order. Conditional on comparison of metadata, discovery, callback, NIP-05 and local recipients including signer states. |
| File name-map-only record with canonical valid public key, no identity_map entry, no env override, existing explicit LNURL address, no malformed/conflicting dependency | Move one public-key mapping atomically to a new direct `identity_map` entry. Preserve previously not-published NIP-05 via explicit `nip05_enabled=false`, retain default inheritance (do not copy relays). If equivalence permits, set managed true + Zap enabled true, otherwise leave source untouched for later decision. Verify the default/public flag distinction; raw editor previously defaulted true but did not publish. Remove only the successfully moved key from file name_map in the same commit, never the entire nostr object. |
| Shared references to an otherwise eligible source | Preserve reference and per-address flags. Source conversion only if all dependents, publication sites and pending-job paths remain equivalent. No flattening; do not auto-promote a legacy referenced receiving entry in the first implementation. |
| File fallback plus partial stored profile, managed fallback without stored key, same-key or conflicting duplicate in both sources | Defer initially. Several consumers pick different keys/flags; even a same-key overlap can be a future configured fallback. Leave as-is and inventory. No silent override or duplicate materialization. |
| Environment-sourced map, noncanonical/textual mapping, explicit false/ambiguous flags, invalid/missing key, inactive or unknown address, reference chain/cycle/dangling source | No automatic conversion. Existing data remains unchanged; report reason category. Operator-managed env stays supported/read-only where currently applicable. |
| No entries, already complete modern state | No-op, no marker-only write. |

The initial narrow rules deliberately defer even potentially safe variants until the real inventory and fixtures establish their semantics. In particular a candidate-shaped record in the diagnostic output does not imply that it is eligible. Real cryptographic public-key validation (`_zap_public_key`), strict alias shape, raw-vs-effective comparison, all environment precedence and authorization constraints are gates. Existing malformed/unknown values are not fixed or removed. Never interpret a private key, nsec or secret-store field as an identity key. A 64-hex string alone cannot establish key provenance: require the value to originate from the existing public-key-only mapping with the existing effective recipient, not any private-key field.

Additional safeguards:
- No over-limit write (existing identity_map limit 200; local notification projection limit 256 distinct recipients); do not introduce new limits that truncate old records. Leave a candidate untouched if a new entry would exceed an existing bound.
- Exclude any proposed alias/source if ambiguity propagates through a reference or duplicate-key aggregate publication. Keep NIP-05-only or unregistered identities untouched in the initial migration rather than inventing payment associations.
- Explicit false means false for intended activation. Do not “repair” by setting true to match an old incorrect acceptance path. If operator later elects to enforce disabled Zaps consistently, make that a separately reviewed behavior change with appropriate notice and tests.
- Where the only difference is the private dialog status becoming managed “on” instead of “legacy” or an imported file-owned profile becoming editable, this is intended UX, to be approved; public visibility and payment/notification behavior must remain equivalent.

## 4. Transaction, idempotency, rollback and error handling

### 4.1 Future implementation sequence

1. **Read-only plan:** derive baseline from the accepted checkpoint's real resolution logic, not the UI badge or a newly normalized surrogate. Compute candidate in memory. Compare baseline and candidate side by side for the union of affected identities, all reverse references, registered/standard and relevant wildcard/legacy paths, named and aggregate NIP-05, signer present/unavailable, current backend modes, relay inheritance, pending jobs and recipient authorization. Record only counts and reason codes. Where the old path throws, do not claim equivalence by suppressing the error. A rejected candidate must leave source data untouched.
2. **Approval:** accept rules, dry-run counts and any intended new-job signer binding before writes. Do not add a new public UI endpoint for migration. Prefer a single common application upgrade hook, enabled/approved first on the isolated test instance. No recurring worker migration and no automatic rerun after manual rollback. The exact final rollout trigger (explicit controlled migration vs safe startup after acceptance) must be approved in WP1b.2b, not assumed here.
3. **Atomic application:** run before identity/name-map startup snapshots are captured and before request/worker admission, or require a controlled stopped-instance maintenance operation followed by a normal restart. Do not run while a live worker relies on an old module-global name map. Existing startup defaults and independent secret-store lifecycle must not be called by the identity migration. Do not import `backend.app` as a read-only helper.
4. Under the existing `config_write_transaction` / `update_raw_config` shared lock, re-read the raw config (do not materialize DEFAULT_CONFIG), validate same resolved source/runtime file and unchanged source/env/dependencies, recompute or compare the accepted plan, apply only eligible scoped changes. Use `_atomic_write_config` semantics (owner-only temp, fsync, atomic replace, directory fsync). No await/network/backend I/O inside transaction. Do not overwrite credentials, pending jobs or concurrent wallet/relay configuration. Keep existing config policies and unknown fields. Explicitly extend the transaction guards for the changed source/metadata fields in WP1b.2b: `identity_map` is already protected, but `nostr.name_map` is not a setup revision dependency and the generic writer can hold a stale `nostr` or new journal snapshot. Preserve latest unrelated `nostr` settings; protect the moved name-map keys/journal from stale writes and include their relevant snapshot in revision/CAS checks. If protection cannot be proven, do not enable migration.
5. Add a bounded private rollback journal **in the same atomic config transaction** (proposed versioned internal key, name not a public API contract). Only store before/after field presence and values for migrated public mapping keys and touched flags, new-entry shape, order information as needed, and version/rollback state. Do not duplicate the whole config or copy unknown fields or secret state. Verify no endpoint/export exposes this internal journal; preserve its owner-only storage and writer protection. If no eligible changes, do not add a journal. Journal metadata must never be treated as an identity or public listing. This is a proposal, not a schema change today.
6. Re-running on already applied records produces the same result and no writes. Do not mistake a newly edited profile for a legacy candidate because an old source is still present. A completed version or a rollback marker must prevent automatic remigration; any later explicit batches have fresh plans and scoped journals. Do not discard unresolved legacy inputs.
7. **Rollback:** compare current values against expected migrated fields under the same lock, undo only unchanged migration-owned changes, restoring exact absent-vs-present distinctions and original file name-map entries/order as required. For a newly added profile, require it still matches exactly and no new reference or relevant dependency was created after migration; otherwise defer rollback to an explicit conflict-resolution operation. Never replace the whole current config, DB or queue with a historic copy. If any change would restore stale behavior, alter a currently authorized recipient/delivery path, or collide with a later edit, fail closed and retain the record/journal. Recompute the same equivalence checks against current unmodified state. A normal restart must refresh startup snapshots before traffic. Keep newly created jobs (including pinned signer), new NWC state and user changes. A downgrade of the application alone is not the rollback protocol.

### 4.2 Failure policy

| Failure | Required handling |
| --- | --- |
| Invalid JSON, unsupported top-level type, split paths, read-only config or mismatched environment | No write; existing compatibility source remains untouched, report category. |
| Alias/key conflict, noncanonical key, invalid flag, reference ambiguity, limit exceeded, behavioral mismatch | Skip dependent candidate group atomically; preserve current data and flag category. No guessed fix or new key. |
| Stale plan, concurrent edit/worker update, pending privacy cleanup, lock contention | Replan under current snapshot or abort. Never force-write. Existing protection against pending cleanup stays in force. |
| Pre-replace failure / crash | Original config and source remain intact. Atomic journal and migration are both present or neither; after replace/fsync uncertainty, reread and reconcile before retry, never blindly reapply. |
| Rollback conflict or changed external configuration | Abort scoped rollback, preserve all later changes, report category; require explicit operator choice. |
| Unsupported legacy raw map/invalid signer | Existing condition is not repaired by migration. Retain current fallback behavior; separately document compatibility/security issue. No store initialization or key substitution. |

## 5. Platform and data-boundary review

Source snapshots inspected:
- Git worktree Docker examples `app/docker-compose.example.yml`, `deploy/docker-compose.umbrel.yml`, `deploy/packaging/*-backend-lifecycle.patch`, `app/entrypoint.sh`.
- Local v0.4.5.1 StartOS release checkout (HEAD `f503fa1`): `startos/main.ts`, `startos/fileModels/config.json.ts`, `assets/start.sh`. Main volume at /data, config paths explicitly identical, package file model read-only and uses loose objects; app transaction helper owns package writes. StartOS feeds primary URL/LNURL and LND bridge settings externally.
- Local Umbrel community store v0.4.5.1 manifest `alex-bolt12-pay/docker-compose.yml`: data bind mount to /data and APP_CONFIG_PATH/CONFIG_JSON_PATH set to /data/config.json. The inspected packaged environment has no explicit NOSTR_NAME_MAP override; this does not establish other operators' environments.

Keep the common app migration; never rewrite Docker Compose, .env, Umbrel app metadata or StartOS SDK-generated environment/volume ownership. Defaults remain configurable through the existing interfaces. Accept mounts/permissions exactly as provided. For customized deployments with externally-managed name maps, differing file paths or read-only mounts, defer conversion without forcing file copy or changing precedence. Existing backup/restore and StartOS password/credential/lifecycle actions must keep their transaction contract. No packaging change is required merely to inventory or design. Deployment-specific behavior remains subject to future targeted acceptance.

## 6. Read-only test-instance inventory

At the time of this original analysis, Docker access in the coding session was denied. The operator subsequently ran the helper; see section 9 for the counts available from that run. Source/default fixtures cannot establish the contents of the running clone. The previous WP1a clone creation explicitly allowed forwarding NOSTR_NAME_MAP, NOSTR_DEFAULT_RELAYS and signer variables from its source; thus absence of env overrides must be checked, not assumed.

Prepared a local, operator-side helper, outside the public worktree:

```bash
cd ~/Documents/Codex/2026-12-20/new-chat-3/work
./diagnose-wp1b2a-legacy.sh
```

It verifies the exact accepted HEAD, unique running labeled clone, its own volume and loopback web/relay ports (18049/18050); aborts rather than selecting another instance. It uses only a stdlib Python reader in the running clone; no app imports, no SQLite or secret files, no network calls, no container/volume creation, no startup and no writes. It reads a single atomically-replaced JSON file and only relevant environment setting presence/format. Output is fixed categories and numeric counts (omitted zero categories are zero); no raw aliases, key values, URLs, payment hashes, invoice data, event bodies, paths or credentials. The raw name-map text parser is an inventory approximation, not the existing runtime behavior. The helper classifies key shapes, not cryptographic validity or proven eligibility. An env override makes file fallback non-effective; unresolved-reference counts in that case are provisional, not runtime-equivalence evidence.

The live app can independently update configuration/queue after the snapshot. No assertions about unlocked signer state, payments, external relay health or NWC data are inferred. Obtain the anonymized output before selecting actual-case fixtures or approving the migration. If no candidate category is reported, explicitly consider no-op and avoid implementation just to migrate empty defaults. The helper is deliberately not public or part of the future migration implementation.

## 7. Historical migration test plan (cancelled; not run)

Build synthetic fixtures with generated test public keys, never use real identities or secrets. Reuse existing targeted tests and exact release runtime; use only temp config/data, mock wallet admission/settlement, disable network in automated tests. The inventory will select the actual legacy variants, while still keeping the security-critical negative cases regardless of count.

| Priority | Synthetic configuration / scenario | Required assertion |
| --- | --- | --- |
| P0 | Current managed direct + referenced profiles (LND/Phoenixd), no legacy map | Byte-for-byte no-op; no journal, no store calls. |
| P0 | File-only canonical hex entry, configured standard/registered alias; absent env | Candidate storage move; formerly unpublished NIP-05 remains unpublished, same recipient, same metadata, discovery and callback behavior in available/unavailable signer states; inherited relay behavior retained. Remove only migrated key, second run no write; rollback exact scoped state. |
| P0 | Direct active legacy entry with Zap flag missing/true and NIP-05 missing/false/true | Same published name/relay result, same recipient and admission, per-address flags preserved; managed mode and new receipt pinning only if approved. |
| P0 | Legacy explicit false or partial record with conflicting discovery/callback; absent or invalid key; raw npub/mixed-case hex | No automatic write or activation (even if normalized key would be valid); surface inconsistency, not a false pass. |
| P0 | File + env override, env empty/unset, comma text/JSON-looking/malformed map; stored key conflict; split config paths | Whole-map precedence preserved, external settings never copied/changed; raw parser ambiguity rejected/deferred. |
| P0 | Reference to file-only source, reference with own key, multiple dependents with different flags, dangling/self/chain, duplicate direct pubkey with independent relay lists | Compare one-hop reference and aggregate NIP-05 ordering; no flattening or duplicate merging. Reject/defer unresolved or non-equivalent group. |
| P0 | Pending unpaid and settled LND/Phoenixd jobs; existing signed receipt/DM; unpinned legacy job, pinned managed job; retry results | Entire queue deep-equality at migration/rollback; unchanged recipient, original invoice binding, sender relay list and evaluated DM fallback; no worker/crypto/store reset invoked by migration. Future settlement processes existing jobs once with existing signer and security checks. |
| P0 | External/both/integrated/disabled delivery, existing epoch, matching/nonmatching recipient and private mode | No changes to policy/epoch/recipient map/local projection, no newly authorized event, no delivery fallback change. |
| P0 | Lock/concurrent alias change, concurrent queued event or stale generic writer, pre/post replace failure, malformed config, pending cleanup | Preserve newly written unrelated config, NWC/queue and credentials; no partial moved source, stale resurrection or loss of journal. Verify idempotence and rollback CAS; refuse rollback after new edits/dependencies. |
| P1 | Custom per-profile list, empty/missing/malformed/duplicate list, defaults old/target/custom, env override, raw NIP-05 vs effective runtime fallback | Identical effective relay destinations/order, raw public NIP-05 response and inheritance; no revalidation of retained legacy lists. |
| P1 | Registered alias vs wildcard/retired/hidden address, pristine setup, privacy, paused/detached backend, NIP-05-only and aggregate listing, dual-backend owner | No new alias, change of owner, visibility or capability; no DNS/offer mutation or LND/Phoenix credentials touched. |
| P1 | Max identity size; repeat upgrade and restore; managed source shared by multiple receiving aliases | No overflow/truncation; explicit no-op for existing managed records, no limit regression or profile edit side effects. |
| P2 | Manager dialog and Nostr / Identity shortcuts on migrated and deferred profile, all five languages | Correct source alias, editable file-migrated entries only, unchanged relays/flags and navigation; no automatic save or signer creation. |

Reuse suites:
- `test_zap_activation.py` and `test_lightning_address_manager.py` for current managed, legacy, privacy/wallet and default-relay behaviors. Add focused differential public endpoint fixtures (in the old implementation the signer flag is not an adequate oracle).
- `test_integrated_zap_notifications.py`, `test_integrated_zap_receipts.py`, `test_zap_receipt_publisher.py` only for scenarios affected by identity resolution and signer/relay persistence, plus original signature/egress security assertions if a shared resolver changes.
- `test_config_transactions.py`, `test_runtime_config_writers.py` for atomicity, conflict/rollback, concurrent queue and protected state. A structural diff allowlist is a primary gate; include missing-vs-present and unknown fields.
- Target an existing NWC binding/budget/permission preservation check and relay access projection check, not a full NWC/payment regression. Compare relevant files/DB state privately, no identifiers in logs. No new builds of unchanged LNDK, relay, or companion.
- WP6 operator-specific Zap diagnostic dependency follow-up remains independent. Do not commit the operator's original diagnostic script.

Manual acceptance, after implementation approval and successful automated tests:
1. Inventory the existing WP1a test clone (18049/18050) and record baseline privately, then only use that clone. No production config copy or new wallet credentials. Pin checkpoint and take owner-only existing backups before any later approved write.
2. Run dry plan and inspect anonymized counts, especially deferred groups. No candidate conversion if verification is inconclusive. Apply only approved groups, verify no new public visibility and no signer initialization.
3. Verify Identity settings loads original profile and WP1b.1 direct/shared/independent/default lists remain correct. Check NIP-05 publication (both named and listing) and LNURL metadata against baseline; if appropriate use real low-value test Zaps from a controlled test client to LND and Phoenixd and confirm receipt and notification delivery. Do not use production wallet or force a receipt repeat.
4. Verify existing pending receipt/notification state and NWC ownership/URIs, budget/permissions; normal restart and repeat upgrade must be no-op. Demonstrate scoped rollback on synthetic fixture/approved clone without rolling back worker updates.
5. Platform acceptance: existing Docker/Umbrel/StartOS data layouts and custom env setting precedence; no separate codebase or packaging version split. Use targeted smoke/upgrade tests as required at release, not all previous 41 tests by default.

## 8. Can legacy dialogs be retired?

Not in WP1b.2a and not immediately after a storage migration.

- The Nostr / Identity editor is still the explicit profile manager (including NIP-05-only or non-receiving profiles, direct key configuration, standalone editing). It is also the destination of the newly accepted Identity settings shortcut. The address-bound activation API rejects replacing an existing profile and is only available for configured LNURL receiving addresses. It is not a full replacement.
- The old editor's `_save_identity_entry` merges an entry and removes `nip05_use_zap_identity`; it does not automatically remove an existing `zap_identity_alias`. Direct and reference semantics can diverge if used incorrectly. This is a reason to require reference-safe capability parity before retiring/rerouting that editor, not a change to it in this work package.
- Zap Notifications is not a legacy identity map editor. It contains notification/app signer lifecycle and encrypted store status, while Relay Manager owns integrated distribution settings. These regular independent functions remain.
- Later, only after inventory and migration acceptance, consider reducing redundant identity configuration surfaces if standalone profiles, reference-aware edits, read-only external definitions, explicit key changes/association, flags and relays are supported safely. Keep existing API compatibility for operators/clients until a separately approved deprecation. Do not remove the legacy compatibility reader just because the test clone has no old records.

## 9. Final decision — WP1b.2 closed (2026-12-20)

**Binding maintainer decision: no new Legacy Zap Settings migration in v0.4.6. WP1b.2b is cancelled.** Preserve all existing legacy readers, file/environment precedence, current identity maps, existing default-relay and key-store compatibility paths and behavior. No conversion, cleanup, migration marker, journal, startup hook, parser change or new migration tests. Do not remove legacy dialogs or compatibility code as part of this decision.

The operator executed `diagnose-wp1b2a-legacy.sh` on the existing WP1a test instance and supplied anonymized JSON in the central coordination chat. Available confirmed counts from the excerpt:

| Category | Observed |
| --- | ---: |
| Stored identity entries / managed entries | 4 / 4 |
| Canonical hex public-key shapes / absent direct keys | 2 / 2 |
| File `nostr.name_map` entries | 0 (dictionary) |
| Environment name-map, default-relay and poll-interval overrides | 0 / 0 / 0 |
| Nonempty saved default relay list | 1 |
| Saved poll interval present | 0 |
| Duplicate direct key groups | 0 |
| Current encrypted-notification delivery mode disabled | 1 |
| Malformed alias map / non-dictionary effective name map | 0 / 0 |

The available transcript excerpt ends after the managed/key counters; the complete reference, NIP-05 and pending-job counters could not be recovered in this session. Missing counters are not inferred. In particular two absent **direct** keys are not evidence of missing identities: current profiles can reference another source. The observed four managed profiles, empty legacy map and no environment override support the no-migration decision for the test instance, not a claim that all existing installations lack legacy settings. The maintainer's release decision is unconditional and does not depend on obtaining the missing counters.

### WP6 targeted audit follow-ups

- Compare actual legacy LNURL metadata/callback admission against `zap_enabled=false`, absent flags, discovery and integrated notification recipient authorization. Record whether the mismatch is a security or compatibility issue and require explicit approval for any behavior change; do not activate or normalize old profiles silently.
- Examine historical `NOSTR_NAME_MAP` input formats (including comma-separated alias:value strings and malformed values), the unused `_load_nostr_name_map` parser, raw runtime consumers and whole-map precedence for env vs file. Use synthetic fixtures, no real keys or secrets. No automatic parser repair or migration authorized here.

Proceed directly to WP1c.1 (Delete Identity design). The report and local diagnostic helper from WP1b.2a are retained. The final decision changes documentation only; no new tests, migration, production code, container, configuration or package modifications, builds, commits or pushes.
