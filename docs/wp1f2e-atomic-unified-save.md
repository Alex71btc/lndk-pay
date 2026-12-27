# WP1f.2e – Atomic Unified Save

Date: 2026-12-27. Status: **IMPLEMENTED; targeted local checks passed; original-release runtime and maintainer acceptance pending**.

Baseline: signed `e7a7aa59f1c744906b71db0110c1fdfb80cf9944`, branch `feat/v0.4.6-wp1a`. Branch, HEAD, signature (Good signature; trustdb was not writable), worktree status and other worktrees checked. All the previous 22 working-tree entries, including the accepted technical review `docs/wp1f2d-security-architecture-review.md`, were retained. No production instance, existing acceptance container, data volume, real connection or wallet was modified.

## 1. Implementation and security boundary

The WP1f.2d finding is confirmed: independently committing a relay POST followed by a settings PATCH allows the new relay to run with the previous payment authorization if the PATCH is not committed. The new combined operation removes that intermediate committed state. This is a fix of the save contract, not a change to the replay protection.

`POST /api/admin/nwc/connections/{id}/relay` accepts its existing relay fields and revision, with an optional strict `settings` object:

```json
{
  "revision": 7,
  "relay_source": "external",
  "relay_url": "wss://relay.example",
  "settings": {
    "name": "Example",
    "allow_get_info": true,
    "allow_get_balance": true,
    "allow_pay_invoice": false,
    "max_payment_sat": 500,
    "budget_period": "day",
    "budget_amount_sat": 0
  }
}
```

All input is subject to the existing strict settings validation (unknown/nested fields forbidden; strict booleans/integers, bounds and period), current-revision check, original signer/client identity, target validation, public-access proof, Pay/NWC unlock and CSRF. As with ordinary settings PATCH, a zero recurring allowance with enabled payment permission is rejected; zero with revoked payment permission is valid. Existing legacy policy is unchanged. The activation state is not an editable field in this contract. The ordinary PATCH and relay-only POST remain compatible.

The lock order remains relay-control → LND operation/maintenance guard → runtime → dispatch → short existing SQLite transactions. The dispatch lock drains admitted wallet operations before canceling the affected transport groups. No Replay wait under the locks. The raw mutation merges settings and assignment in **one** temp-file/fsync/rename/directory-fsync replacement; the selected record gets one settings revision increment. A real relay change increments generation and samples the original full 60-second cutoff immediately before raw replacement, after SQLite preparation; a settings-only same-target call does not increment the relay generation/cutoff. A no-op/same-target recovery does not rewrite the record. The original secret envelope, pair identifiers, backend, enabled flag, other records and legacy fields remain intact. Access revocation and ACK precede worker scheduling; old queued requests and pending responses remain fenced by the existing mechanisms.

The runtime verifies complete written metadata, including permissions/limits, name, carry windows, enabled state, binding and revision, and the unchanged client identity after successful combined persistence. The response includes the actual stored general fields for a combined call; the reported target/previous/unknown state considers the complete policy, not just the URL. Existing GET projection remains authoritative for activation. A confirmed config does not guarantee client connectivity; runtime pending is separate.

The frontend uses only one write for each Save:
- general-only → existing PATCH;
- relay-only → existing POST;
- combined → POST including the full settings object and original revision;
- no-op or cancelled confirmation → no write.

The subsequent GET for a successful combined call is read-only, refreshes the budget totals/activation, and verifies both target and settings. There is no PATCH after a relay POST. A missing/mixed response is not a successful combined save; explicit read of the actual old or new record is required before deciding whether to save again. An explicit previous-state read preserves the relay target and general draft. Success requires confirmed configuration and appropriate runtime state. Stored-but-pending, unconfirmed and conflict outcomes are not shown as success; URI/QR remain hidden as required until existing confirmation/projection gates permit them. Explicit recovery uses the stored target and revision, not the unconfirmed draft. No automatic retry or rollback. The five translated confirmation strings now describe the combined write and preserved consumption/history; three unused two-write-only messages were removed. Dialog layout, inline proof, replay countdown, Auto-Lock and duplicate-click protections are unchanged.

## 2. Cross-store durability and recovery

The JSON record and SQLite budget ledger do **not** participate in one cross-storage database transaction. The already accepted BudgetStore period-transition protocol is reused without schema changes:

1. Validate the existing policy and CAS; prepare compatible `editable-v1:` accounting mode and carry/date accounting in the first durable SQLite transaction (only when required by period change).
2. In the existing second SQLite write transaction, atomically replace the complete JSON record while reservations/settlements are serialized. Finalize the editable account marker and commit.
3. Only after durable store completion and read-back verification refresh the integrated access policy and start worker(s).

If interrupted before replacement, the old complete record and compatible ledger marker survive. After replacement but before final SQLite commit, the full new record survives; the compatible prior marker is reconciled to the actual persisted period by existing `_ensure`/startup recovery. After both commits, the full new record is authoritative even if the worker has not started yet. In-flight and uncertain reservations remain reserved; historical consumption/carry, payment hash and request claims are not reset, and no wallet operation is replayed.

A same-process lost directory-fsync or SQLite finalization acknowledgement is reported as unconfirmed, with the selected pair fenced and integrated access revoked as appropriate. Recovery requires both successful directory sync and existing budget reconciliation before lifting the fence; a ledger error retains the recovery-required state. A definite pre-write failure resumes the previous full policy, with any preparatory marker compatible with that policy. Policy/worker failures after both commits are runtime-pending, not an instruction to roll back. After process restart startup ledger recovery precedes worker scheduling and the old generation's capability does not become valid again. No additional persistent journal/state, key rotation, payment replay or migration was introduced.

## 3. Executed tests

Local host tests executed in the existing `~/lndk-pay/app/.venv` with already installed Argon2 modules from `~/lndk-pay/.worktrees/wp2b-khatru/wp2b-results/local-python-deps`, read-only. No dependencies installed or modified. Initial host attempts without these modules failed at import (Argon2 missing); those failures were environment blockers, not passing tests. The corrected host runtime uses real API, encrypted store, SQLite budget/claim ledger, runtime scheduler and dispatch gates; worker transport/backend availability and wallet handoff are synthetic. Test data, DBs and process fixtures used temporary paths only.

Final local verification (script `../verify-wp1f2e.sh --local`, log `../wp1f2e-local.3nIGcz.log`):
- **24/24 targeted Python backend tests passed**, including ten new `AtomicSaveTests`, three actual subprocess crash/restart tests, the converted prior WP1f.2c.1 persistence test, and ten directly affected relay/budget regressions.
- **1/1 UI-controller unittest passed** in the same run (25/25 total).
- Additional latest Node controller checks passed: combined success and pending, recorded failure/unknown response, explicit read of old/full new/mixed state, no second write or implicit rollback, old-state explicit retry, unconfirmed URI protection/recovery, general-only PATCH recovery, four directions, confirmation cancellation, revision conflict, draft preservation, single in-flight save, inline public verification and Auto-Lock. Shared relay-diagnostics checks passed.
- Five Pay catalogs and regenerated asset verified, now **1,297 keys × 5 languages** after retiring the three obsolete messages. Node syntax, Python AST syntax, script shell syntax and Git diff check passed.

Concrete security regression: the existing relay-only API (as required for compatibility) still preserves the previous rights; with no PATCH, the synthetic 90-sat reservation under the previous 100-sat maximum is admitted. The combined POST now persists the revoked payment permission and zero allowance alongside the new binding in one raw write. The first possible new worker sees the new policy and cannot reserve even 1 sat. The old worker cannot dispatch after cutover, and the new request claim prevents re-execution. A separate expansion test confirms that the old relay remains under the restrictive policy until the combined cutover; the new binding alone can reserve the newly permitted amount. No actual payment submitted. Tests also exercise reduced/expanded limits, zero-budget validation, carry and unresolved reservations, invalid relay/settings/extra fields, auth/CSRF, disabled pairs, same target/no-op, competing revision and dispatch drain, pre-rename and post-rename failure, lost SQLite finalization, explicit recovery when the ledger remains unavailable, runtime pending, four reassignment directions, shared ingress/capability rotation, and intact encrypted envelope/other pair.

Actual host process interruptions (`test_nwc_atomic_save_restart.py`): before rename after budget preparation; after rename before final SQLite commit; after both commits before worker activation. Each test terminates a real process via `os._exit`, starts a new process with the same temporary store/SQLite DB, runs normal budget recovery and real scheduler with inert transport, and verifies actual old/full-new configuration, revision/generation/cutoff, unchanged uncertain reservation, duplicate claim/hash, no limit/budget bypass and no stale binding. All three passed. This is not a real Khatru network test or a physically simulated disk/power failure.

## 4. Original-release verification still required

Docker Desktop socket access in this session was denied. No release image execution or native Khatru acceptance is claimed. Two new actual process-abort tests in the existing Khatru fixture are prepared (after combined store before policy; after real policy ACK before worker), with real local/shared ingress token admission and revocation, actual restored new policy, unchanged ledger and duplicate checks. They could not be run here. The original-release script runs the 24 relevant backend tests plus these two Khatru cases (26 total), with the original immutable v0.4.5.1 image, read-only worktree binds, temporary tmpfs data, no network/ports/volumes, pulls or build. It checks signed baseline/branch/diff/image ID. Shell syntax verified; host mode executed successfully. Do not mark the package release-runtime accepted until the operator's run succeeds.

Run on the Ubuntu host:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1f2e.sh"
```

If Docker Desktop requires the known mount prefix:

```bash
BOLT12_PAY_BIND_ROOT="/host_mnt$HOME/Documents/Codex/2026-12-20/new-chat-3/work/v046-wp1a" \
  bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1f2e.sh"
```

For reproducible host-only checks with the existing installed modules:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1f2e.sh" --local
```

Remaining risks/limits: the full production-release dependency/Khatru combination and manual client acceptance are pending. Crash tests establish the app's single-instance persistence/recovery guarantees, not arbitrary disk corruption or concurrent unsupported independent writers. A deliberately separate legacy relay POST and PATCH are still separate operations by design (backward-compatible API); only the new combined contract is atomic. A previously admitted/handed-off/uncertain payment remains governed by the existing no-retry/reservation discipline. Runtime pending is not connectivity, and after uncertainty only an explicit current-state read/recovery is appropriate. No changes were made to replay semantics or countdown.

## 5. Changed files (WP1f.2e delta)

- `app/backend/app.py`: strict optional settings object, shared setting validation/mapping, actual combined response.
- `app/backend/nwc.py`: one raw-record replacement and shared relay metadata mutation.
- `app/backend/nwc_budget.py`: reuse validation and existing ledger preparation/finalization around combined record.
- `app/backend/nwc_runtime.py`: dispatch-drained combined persistence, complete read-back, ledger-aware explicit recovery.
- `app/assets/shared-tools.js`: one-write strategy, complete response validation and read-only reconciliation.
- `app/i18n/pay/{en,de,es,fr,pl}.json` and generated `app/assets/i18n/pay.js`: confirmation wording/obsolete messages.
- `app/tests/nwc_reassignment_ui.cjs`, `app/tests/test_nwc_relay_activation.py`: adapt accepted sequential tests to atomic behavior.
- `app/tests/test_nwc_atomic_save.py`, `app/tests/test_nwc_atomic_save_restart.py`: new real store/API/dispatch/ledger and actual subprocess tests.
- `app/tests/test_nwc_reassignment_restart.py`: two additional actual Khatru combined restart cases; existing cases retained.
- This report, plus local operator script `../verify-wp1f2e.sh` (outside repository as previous verification scripts).

All earlier WP1f.2 changes and both architecture/implementation reports preserved. No new dependencies, migrations, production/test-instance changes, real payments, full regression, build, commit, push or release. WP1f.3, AMP, NIP-39 and early-read/replay work remain out of scope.

## 6. Manual acceptance (after original-release test success)

Use both existing acceptance instances. The already prepared restart script validates container/image/volume/mount/port identity and only restarts those two containers. Do not reset either database.

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/restart-wp1f2-test-instances.sh"
```

1. On a designated test NWC connection, record existing budget usage and name; change relay and reduce the payment permission/maximum/budget (no payment required). Click Save once and confirm once. Reopen; check both the relay and general settings, URI/QR and existing countdown. Confirm existing identity/backend and budget consumption are preserved.
2. Repeat a deliberate permission expansion with a different relay only on a designated test connection; check target/rights both persisted together. No actual wallet payment is required.
3. Confirm general-only edit and relay-only edit, no-op, cancel, inline verification with unsaved drafts, lock/expiry; then reload/reopen. No unexpected automatic write or activation of disabled connection.
4. If a pending/unknown/conflict is reported, inspect the saved state first and use explicit recovery only as appropriate. Never retry an uncertain payment. Verify other existing pairs and both test volumes remain intact.

No commit or push before explicit maintainer acceptance.
