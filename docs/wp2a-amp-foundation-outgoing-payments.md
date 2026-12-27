# WP2a – AMP Foundation & Outgoing Payments

Date: 2026-12-27. Branch: `feat/v0.4.6-wp1a`. Verified signed base:
`6c8dcbb5833efa213b61b2ed508822b541e3c407`.

**Status: ACCEPTED – WP1 complete; WP2a outgoing AMP and final
corrections technically and practically accepted. Ready for the
signed WP2a development checkpoint.**
The signed base is unchanged; the worktree and index were clean on entry
to the original analysis. Existing documentation changes and other
worktrees were preserved.

## 1. Prior investigation and source basis

Read the December 14 WP4b report from its existing worktree:
`~/lndk-pay/.worktrees/wp2b-khatru/docs/wp4b-amp-architecture-security.md`.
It already identified the concrete ZEUS/LND use case, collapsed incoming
settlements, lack of demonstrated Phoenixd support, and the missing
correlation identifier on loss of the first payment update. The current
source and baseline probes independently confirm those architectural
findings. NWC support is explicitly outside WP2a.

Primary sources:

- [LND AMP guide](https://docs.lightning.engineering/lightning-network-tools/lnd/amp)
  and [Router SendPaymentV2](https://lightning.engineering/api-docs/api/lnd/router/send-payment-v2/).
- [TrackPaymentV2](https://lightning.engineering/api-docs/api/lnd/router/track-payment-v2/).
- [Pinned LND source](https://github.com/lightningnetwork/lnd/tree/4ccf4fc24c750d098cf24566ef4bbc0311c7d476):
  the main project's LND gitlink is exactly this commit; its objects are
  available in the existing local LND source checkout
  `~/bolt12-debug/lnd`, read via `git show`. No submodule was initialized.
  Relevant files: `lnrpc/routerrpc/router.proto` (SendPaymentRequest,
  TrackPaymentRequest), `lnrpc/routerrpc/router_backend.go` (around lines
  976–1007, 1705–1727), `routing/router.go` (935–942, PreparePayment),
  `lnrpc/routerrpc/router_server.go` (SendPaymentV2), `lnrpc/lightning.proto`
  (Invoice, AMPInvoiceState, AMP and Payment), `lnrpc/invoicesrpc/invoices.proto`
  (LookupInvoiceV2), `feature/default_sets.go` (SetInvoiceAmp).
- Local official LND tags `v0.13.0-beta`, `v0.14.0-beta`,
  `v0.20.0-beta` and `v0.21.0-beta` inspected for schema and identifier
  behavior. The prior WP4b report additionally documents the 0.20.8/0.21.8
  source inspection and patch-level AMP recovery fixes. [0.14 release notes](https://github.com/lightningnetwork/lnd/blob/v0.14.0-beta/docs/release-notes/release-notes-0.14.0.md).
- [Phoenixd](https://github.com/ACINQ/phoenixd) and the earlier verified
  [v0.9.2 API](https://github.com/ACINQ/phoenixd/blob/v0.9.2/src/commonMain/kotlin/fr/acinq/phoenixd/Api.kt),
  [lightning-kmp v1.13.2 feature registry](https://github.com/ACINQ/lightning-kmp/blob/v1.13.2/modules/core/src/commonMain/kotlin/fr/acinq/lightning/Features.kt)
  and [outgoing validation](https://github.com/ACINQ/lightning-kmp/blob/v1.13.2/modules/core/src/commonMain/kotlin/fr/acinq/lightning/payment/OutgoingPaymentHandler.kt).
  Current local Phoenixd checkout is older (75ae285, v0.5.1-1,
  lightning-kmp 1.9.0); its regular `payinvoice` path agrees with the prior
  finding. The browser could not retrieve the specific newer GitHub source
  blobs this turn, so the v0.9.2/KMP finding is attributed to the prior
  report, not claimed as a new independent inspection. No live Phoenixd
  capability probe was performed.

## 2. Native AMP contract

AMP is an LND extension, not the ordinary Basic MPP feature (bits 16/17).
The LND AMP feature pair is 30/31. Explicit LND AMP invoices advertise
required bit 30. A decoder should inspect the numeric feature bit vector
of the signed BOLT11 invoice for the pair; do not rely on a Python library
feature name. The host bolt11 2.0.0 enum, for example, labels pair 15
differently; the project release pins bolt11 2.2.0. Verify the raw-bit
decoder in the original release environment before accepting it.

A native direct LND payment uses RouterRPC POST `/v2/router/send`:
`payment_request`, `amp: true`, explicit existing fee ceiling and
bounded timeout, with the amount only supplied in the amountless case.
Do not use the legacy unary channel transaction RPC, downgrade an AMP
invoice, override its payment address, set arbitrary destination features,
or fabricate shard secrets. For fixed-amount invoices compare the entire
msat amount with the authorized amount. Apply the existing exact backend
binding and self-payment rejection before submission.

LND 0.13 introduced AMP; 0.14 supports reusable static AMP invoices.
These are protocol minimums, not recommendations to run old LND releases.
The supported/deployed LND versions and relevant patch-level recovery
fixes must be tested at release; the source establishes API feasibility,
not a real-payment result. Keep LNDK/BOLT12 independent. For Phoenixd,
there is no evidence of native LND AMP support or Set-ID recovery in the
verified prior API/KMP version; refuse AMP explicitly for this backend
rather than route to LND or assume ordinary MPP is equivalent. No need
to change global backend selection or receive capabilities.

Invoice `p` identifies the AMP invoice; `s` is its payment address;
each payment set has a freshly generated 32-byte Set ID, and each HTLC
has its own hash/preimage. LND generates Set ID and root share in
`extractIntentFromSendRequest` and uses `LightningPayment.Identifier()`
as its durable payment identifier. `Payment.payment_hash` returns the
Set ID despite the field name. An HTLC preimage is not the preimage of
the original invoice or a proof of the whole AMP set. Trust definitive,
identity-matched, amount-checked terminal RouterRPC states, not that
preimage or a successful HTTP status alone.

## 3. Concrete blocker in the current Payment Lifecycle

- `app/backend/app.py:_pay_bolt11_invoice` sets the attempt hash to the
  invoice's original payment hash, uses the legacy endpoint/fallback,
  and has no AMP flag. `_record_lnd_submission` durably inserts pending
  before the call and rejects pending/settled duplicates by backend,
  direction and payment hash. `_send_lnd_payment` requires the returned
  hash to equal the recorded one before accepting a terminal result.
- `_track_lnd_payment` and `_check_pending_lnd_payment` query the
  recorded hash. LND tracks AMP by Set ID, not invoice hash. The existing
  proof for ordinary local BOLT11 cancellation cannot resolve AMP.
- `_sync_lnd_payment_history` imports the backend payment identifier
  separately. It deliberately does not resolve a pending local
  submission via snapshots. Simply substituting the returned Set ID at
  the end is too late when the process loses the first frame; it also
  creates a risk of duplicate history rows and incorrect Fiat assignment.
- `SendPaymentV2` persists a generated identifier, subscribes, launches
  payment, and then streams results. A process can die after wallet
  handoff but before the first ID-bearing frame reaches the app.
  Standard RPC does not accept a caller-assigned AMP Set ID. Even a
  perfectly written SQLite transaction cannot atomically cover that
  remote boundary. A match by invoice/amount/time or a unique-looking
  ListPayments candidate is not proof; other clients can pay the same
  reusable invoice independently.
- For the same AMP invoice a new native call creates another set, so
  relying on LND's normal payment-hash deduplication is insufficient.
  The existing HTTP request has no stable independent intent ID.
  Repeated user authorization and replay of the same submitted action
  must be distinguishable. That is a payment-identity/data-model change,
  not just an additional boolean argument.

The existing code cannot provide the requested crash/restart and
duplicate-safety contract merely by adding `amp=true`. No payment with
unknown status may be automatically retried, reclassified as failed by
missing history, or guessed to belong to an attempt.

## 4. Decision proposal (approval required)

Recommend a narrowly scoped, additive AMP attempt journal, rather than a
general payment database migration or changes to LND/LNDK. Separate
the user authorization/attempt ID, signed invoice identity, and
LND-generated Set ID. Existing normal BOLT11, MPP and BOLT12 rows and
payment methods stay in place.

Proposed contract:

1. Generate a high-entropy action ID per explicitly authorized send
   action; send the same ID if the UI ever retries that action (no
   automatic write retry). The backend atomically binds it before RPC to
   the invoice fingerprint/hash, original payment address (only as
   needed), exact msat amount, fee limit, backend ID, node public key,
   network and creation time. Reject reused IDs with different data and
   prevent concurrent attempts for the same invoice/wallet while any
   prior attempt is pending/unknown. Keep lock scope limited to DB
   state transitions; never hold global locks to wait for settlement.
2. Use the existing authenticated/CSRF-protected direct wallet route.
   Only the direct LND BOLT11 branch may invoke AMP. NWC/LNURL/Zap paths
   must not acquire AMP capability accidentally through shared helpers.
   Preserve self-payment check, node binding, existing amount/fee limits,
   and current response/error boundaries. No new wallet selectors or
   general settings.
3. Consume native streamed states with intermediate updates enabled.
   Atomically record the first valid Set ID received from the request's
   own stream and enforce immutability. Subsequent frames must match
   that ID and expected payment identity; use terminal status and
   actual value/fee from LND. Serialize final history projection under
   the real Set ID (backend/direction namespaced); do not retain a
   second spendable/settled history row for the local attempt. Keep
   pending rows visible and preserve audit evidence. Do not retain
   secret shares or private keys in new records.
4. After restart with known ID, use TrackPaymentV2 on the original node
   and node/network binding. Use a single atomic status/history
   transition; prevent Fiat/CSV duplicate rows and stale snapshots.
   Do not automatically resend in any state. Only definite non-handoff
   or matching terminal failure permits a new intentional attempt.
5. After interruption before the first ID, remain explicitly unknown and
   block new submissions for that invoice/wallet; do not infer ownership
   from approximate history matches. Continue to show other independent
   backend settlements accurately, without claiming they prove the local
   attempt. A separate verified/manual resolution design is needed for
   this rare boundary; missing payment records or deletion are never
   evidence of nonpayment. This is safe but may require operator
   investigation and leaves an unresolved attempt blocked.
6. Reusable outgoing invoices: a new intentional action after a
   confirmed settlement requires explicit authorization, distinct action
   ID and a visible prior-payment warning; old action-ID replays return
   the previous state. If this contract is not approved, limit the first
   outgoing pilot to one successful app-originated payment per invoice.
   Never transform a duplicate click into a fresh AMP set.
7. Consider a separate follow-up investigation of a truly exact
   pre-frame backend correlation mechanism if automatic recovery of
   every attempt is required. `first_hop_custom_records` is a native
   field present in examined 0.19+ tags and persisted in LND's
   PaymentCreationInfo, but it carries wire TLVs to the first hop.
   It is not a private local idempotency key, can affect privacy and
   channel/peer compatibility, and does not by itself prevent replay.
   Do not use it without explicit design approval, collision/privacy
   review, bounded complete recovery scans, and actual isolated LND
   interoperability tests. No additional transmitted identifier in the
   recommended pilot.

Data model proposal for WP2a: additive AMP-specific attempt record keyed
by user action ID with nullable Set ID, stable node/network binding,
invoice fingerprint, exact amount and fee ceiling, timestamps, state
and evidence; unique (backend, node, Set ID) where known. Preserve the
ordinary history schema and its references. The initial invoice identity
is not a settled transaction. No broad migration or hash rewrite.
The final design needs an agreed mechanism for pending-history display,
known-ID reconciliation, and operator-visible unresolved cases, including
the existing node-disable/replacement gate. Treat raw financial
records as sensitive; no full invoice, payment secret or AMP shares in
logs. Persist only data needed by authorized payment/history APIs.
The journal, its UI contract, history/Fiat projection, and recovery
fences are the requested architecture decision boundary.

## 5. Incoming reusable AMP – next WP, no implementation now

`AddInvoice(is_amp=true)` creates an explicit AMP invoice.
With LND 0.14+ an identical invoice can receive independent sets.
Spontaneous AMP (`accept-amp`) is separate and not necessary for
explicit AMP invoice creation. No need to alter server settings in WP2a.

The current `_invoice_to_tx_history` / `_upsert_invoice_history` map the
whole invoice by `r_hash`, `value` and top-level `settle_date`.
After two settlements they still overwrite one row. The amount may be
nominal rather than the sum; the top-level invoice may stay SETTLED.
Existing history and NWC/Fiat consumers assume an individual payment
identity. A reusable invoice is not itself a settlement.

Proposed future separation:
- Invoice record: backend/node/network, invoice hash, signed invoice,
  memo, original creation/expiry, amount specification, state.
- Settlement record: invoice FK, backend/node/network and normalized
  Set ID (unique), exact `amt_paid_msat`, `settle_index`,
  `settle_time`, state; do not aggregate a set across distinct IDs or
  count HTLC shards as separate payments.
- `amp_invoice_state` provides the per-set fields; only settled sets
  generate settled history items. For detailed HTLCs use
  InvoicesRPC LookupInvoiceV2 by set_id and HTLC_SET_ONLY.
- Process historical and new sets idempotently; re-read aggregate maps
  and use a persisted per-node settlement cursor only when coverage
  is proven. A recent invoice-add cursor alone misses new settlements
  on old invoices. Transactionally record completed sets plus the
  cursor; replay after failure cannot duplicate history/notifications.
- Project one history/Fiat/CSV row per set, use its actual settlement
  time, amount and correct wallet, preserve msat precision (including
  sub-sat amounts) and use only the completed set's fiat reference.
  Current wallet_fiat_history.py keys quotes by history identity and
  uses HTLC resolve or settled timestamp for current references.
- Existing aggregate records cannot safely be split without retained
  authoritative set proof. Keep historical evidence; avoid double
  accounting of an old aggregate plus reconstructed sets. Plan an
  explicit, idempotent backfill and compatibility/read strategy later.
  Keep AMP aggregates/shard preimages out of ordinary NWC proof,
  notification and zap semantics until those contracts are separately
  reviewed. No data migration in this architecture phase.

## 6. Baseline verification (not implementation acceptance)

Three focused diagnostic tests passed using the existing host Python
environment (bolt11 2.0.0) and actual application functions with
temporary SQLite and simulated HTTP responses:

1. Signed synthetic BOLT11 with numerical AMP bits 30 and 31, ordinary
   MPP and plain invoice; exact raw feature vector recovered.
2. Hypothetical successful AMP RouterRPC response with a distinct Set ID:
   current sender omitted amp, rejected the returned identifier as
   unknown, left the invoice-hash pending row, and queried the wrong
   hash on reconciliation. A duplicate was blocked locally, with no
   additional send. This is a baseline diagnostic, not a claim that the
   old request would produce a successful AMP response on real LND.
3. Two synthetic settled sets (2 and 3 sats) imported via current
   _upsert_invoice_history: one row with nominal 2 sats and two sets
   retained only inside raw_json. The earlier collapse is reproduced.

Docker access denied at the Desktop socket. No LND (regtest/mainnet)
or Phoenixd instance contacted; no actual payment. The original
v0.4.5.1 release image is unchanged and remains untested for this
probe. Worktree-external, temporary-data diagnostic helper and runner:
`../probe-wp2a-amp.py`, `../verify-wp2a-architecture.sh`.
Host invocation succeeded, Bash syntax checked:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp2a-architecture.sh" --local
```

For the exact original release image (no pull/build/network, temp data,
read-only source mounts; not executed here):

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp2a-architecture.sh"
```

When required by Docker Desktop, set
`BOLT12_PAY_BIND_ROOT=/host_mnt$HOME/Documents/Codex/2026-12-20/new-chat-3/work/v046-wp1a`.
The probe intentionally reproduces the baseline deficiencies and should
not be counted as an implementation regression suite.

## 7. Required acceptance after an approved implementation

- Signed numeric-bit detection (AMP required/optional, MPP, ordinary,
  malformed or expired, wrong network, fixed/amountless).
- Auth, CSRF, explicit selected backend, unavailable/unsupported
  Phoenixd, amount and fee limits, self-payment; never use legacy or
  BOLT12 endpoints for AMP.
- Native stream: first ID, mismatched ID, malformed frame, terminal
  success/failure, fee/value mismatch, read timeout/uncertain result.
- Duplicate clicks, repeated HTTP action ID, competing independent
  actions for same invoice, distinct intentional new payment after
  settlement, different wallet/node/network and same invoice.
- Actual process interruption before request/after handoff before first
  frame/after ID persistence/after terminal state but before history;
  restart and read-only tracking, no resubmission, no duplicate rows.
- Conflict between independent external payments and unresolved local
  attempt; ambiguous absence, stale scans, setup node replacement gate,
  Fiat and CSV projections once per actual Set ID.
- Targeted ordinary BOLT11/MPP/BOLT12 and out-of-scope
  NWC/LNURL/Zap regressions; five languages and affected cache asset
  references if changed.
- Isolated native LND regtest API check at supported patch versions,
  including static AMP invoice from a second node, only with permission
  for the synthetic isolated payment operation. Maintainer manual
  acceptance with a test ZEUS/LND AMP invoice on the existing isolated
  setup: preview identifies AMP, selected LND only, verify authorized
  sats/fee, one terminal history row and actual Set ID; reopen after
  restart; Phoenixd clearly rejects. Do not make a real wallet payment
  without separate authorization.

Changed repository files in this phase: this architecture report and
`docs/wp1f2-nwc-relay-reassignment-ui.md` (WP1f.3 6/6 acceptance).
No productive API/UI changes, runtime/DB changes, migrations, new
dependencies, test-instance changes, full regression, build, commit,
push, tag or release. Await the AMP payment-identity decision before
making larger implementation changes.

## 8. Approved implementation – outgoing AMP only

The maintainer approved the additive journal described above. No existing
history migration or re-interpretation of historical rows is performed.

### 8.1 Durable intent, native execution and result

- `backend/amp_payments.py`: new SQLite table `amp_payment_attempts`,
  with a locally generated SHA-256 attempt ID, exact canonical invoice
  fingerprint and invoice payment hash, explicit backend ID, actual LND
  node identity/network, authorized amount and routing-fee ceiling in
  msat, timestamps, state, unique native Set ID and minimal result evidence.
  The original invoice and memo are retained in the associated history
  row, not duplicated in the journal. SQLite uniqueness protects one
  unresolved attempt per invoice hash and LND backend, even if a node is
  unexpectedly replaced. The attempt identity is not the invoice hash.
- Existing Pay authentication and CSRF protect
  `POST /api/pay-amp/prepare` and `POST /api/pay-bolt11`.
  The former validates the signed invoice, amount, expiry, destination,
  network, selected backend and LND version. It issues an expiring,
  capacity-limited, one-use confirmation bound to the current Pay session,
  exact payment parameters, backend revision and predecessor attempt.
  The raw token is not persisted; its hash is the local attempt ID.
  The authoritative head is checked again inside a SQLite write transaction.
- Before a RouterRPC invocation, a `prepared` row and provisional
  `tx_history` entry (`amp-outgoing-<attempt ID>`) commit together.
  A second durable compare-and-swap marks `submitted` and updates the
  history status before the single native send. No SQLite transaction
  is held across network awaits. The established LND operation and
  configuration guards are retained; no new runtime architecture.
- The only native send is `POST /v2/router/send` with `amp: true`,
  original signed invoice, existing direct RouterRPC ceiling of 5,000
  sats, capped native timeout and in-flight updates enabled. Only an
  amountless invoice supplies `amt_msat`. No legacy unary fallback, no
  automatic retry, no address override, no local AMP cryptography. The
  existing TLS, macaroon, backend and configuration protections apply.
  The current fee ceiling is retained rather than quietly changing
  the application's established fee policy; it is explicitly shown
  during confirmation. Native LND chooses AMP shards/Set ID.
- First valid native identity binds `Payment.payment_hash` as the Set ID
  (not BOLT11 `p`), together with exact signed-invoice fingerprint and
  amount. Subsequent stream, TrackPaymentV2 or matching ListPayments
  evidence must refer to the same payment. Invalid fee or terminal
  details cannot settle the attempt; a proven Set ID is retained where
  possible for later tracking. Unknown/late evidence never replaces a
  confirmed terminal result. Result and canonical history projection
  commit atomically in the same SQLite database.
- A successful confirmed set has one outgoing history row keyed by Set
  ID. No payment-level preimage is claimed for AMP; only minimal
  status/value/fee/resolution evidence is stored, not root shares, HTLC
  preimages or the confirmation bearer. A stale asynchronous generic
  ListPayments write cannot overwrite the owned canonical row. The
  existing optional local fiat capture is called for a settled row;
  no new fiat/CSV or incoming history architecture is included. Exact
  msat are recorded in the journal/evidence; existing sat-based history
  columns remain integer sat projections. A verified HTLC resolution
  time is used if available, not an invented settlement timestamp.
- Ordinary BOLT11/MPP paths are retained. The generic LND helper
  rejects AMP rather than silently using the old hash-based sender;
  no AMP support is added to NWC, Zaps, LNURL or LNDK. Direct
  Phoenixd AMP is explicitly rejected; no backend switch or downgrade.
- Privacy cleanup knows the additive table and cannot erase unresolved
  attempts, including if their provisional history projection is absent.
  LND deactivation/reattachment also retains the pending-payment
  safeguards. No changes to existing test instances or volume contents.

### 8.2 Duplicate protection and recovery contract

| Durable state at interruption | Automatic action / manual Check status |
| --- | --- |
| No row / unused confirmation | No send was fenced; old in-memory confirmation lost on restart. A new review is required. |
| Prepared, before submission fence | No RPC is allowed. Check status can close this exact prepared row using CAS; then a fresh explicit confirmation is possible. |
| Submitted, no Set ID (including after handoff or an ID received only in memory) | Outcome unknown. No payment submission, retry, release or amount/time inference. Remains blocked across restart. |
| In flight, known Set ID | Read-only TrackPaymentV2 using the exact Set ID and original node/network; matching native ListPayments evidence is also usable. No resubmission. |
| Terminal frame received before local commit | If Set ID was already saved, read-only tracking can establish the final result; otherwise remains submitted/unknown. |
| Terminal evidence and projection committed, response lost | Replaying the same confirmation cannot send again. It can return the authoritative saved result (or fail safely if its original validation context is no longer available). |

A fresh explicit confirmation after a verified terminal failure or success
may create a genuinely new attempt. A previous successful payment of the
same reusable invoice is disclosed in the confirmation. Concurrent grants
created against the same head cannot both start independent attempts;
replaying one consumed grant cannot create another native payment.
This is application-local protection, not global deduplication of other
independent clients paying the same reusable invoice.

**Manual recovery:** open Lightning History on the original configured
LND node and use the existing Check status action. If a valid Set ID was
recorded, the app requests only that payment's authoritative status.
A missing native record, an unavailable node, conflicting result or
timeout does not prove a failed payment. If no Set ID was saved, keep the
attempt blocked: inspect the original node's read-only payment records
(including incomplete payments), relevant operational logs and any
recipient-side settlement evidence, without exposing credentials or
preimages. Matching amount, timestamp or invoice alone cannot establish
the identity of this local attempt because independent payments of one
AMP invoice are valid. There is intentionally no force-unlock or
mark-failed button for this state. Any future operator-assisted adoption
would need independent definitive correlation and a separately reviewed
procedure; do not edit/delete journal rows, reset the database or
resend to bypass the block. The fail-closed restriction is accepted
rather than inventing an upstream correlation field.

### 8.3 Existing payment UI

AMP preview uses the raw numeric BOLT11 feature pair 30/31; MPP alone is
not AMP. Amountless AMP permits an explicit sat amount. Existing Pay
dialog, selected wallet and payment-in-progress guard remain; a second
explicit confirmation displays the exact amount (sats and msat), maximum
fee and a previous-payment warning where applicable. A cancellation
does not send. Payment input/backend changes invalidate the confirmation.
An ambiguous transport response after confirmed submission warns against
resending; no automatic retry. History makes AMP and unconfirmed
submission distinguishable and uses the existing status-check action.
English, German, Spanish, French and Polish are provided. The generated
Pay catalog revision is 94 in Admin, Public and Relay HTML; the inline
payment logic lives in existing Admin HTML. The existing network-only
PWA behavior remains unchanged.

### 8.4 Initial targeted evidence and acceptance plan

Host test command (existing venv, host bolt11 2.0.0, synthetic signed
invoices, actual SQLite, mock native transport):
`bash ../verify-wp2a.sh --local` from the worktree. Log:
`../wp2a-local.2bxixB.log`.

- 26/26 directed Python tests passed: 15 AMP cases, one actual
  process-interruption test with seven independent crash/restart
  boundaries (14 child processes), and ten immediately related
  existing payment/auth/privacy/form regressions.
- Abrupt exits use os._exit(73) in separate processes with the same
  isolated temporary database. Handoff count is persisted separately
  by the synthetic transport. The fresh process reads the journal
  and checks that no additional native send occurs. All seven passed:
  after prepared, after submitted before handoff, at handoff, after
  receiving an ID before its persistence, after known ID, after the
  terminal frame before its commit, and after atomic terminal commit.
  An initial version of the restart test incorrectly decoded the
  already-decoded history JSON a second time; corrected the test, not
  the production safety assertions.
- 8/8 direct Node UI scenarios passed; 4/4 targeted PWA/cache checks
  passed; generated catalog check 1,318 keys x five languages passed.
- The first host AMP module invocation also collected the imported
  existing BackendTests fixture class (76/76 total at that stage);
  changed the fixture import to avoid accidental extra collection.
  Those earlier successful tests are not included in the targeted
  acceptance total above. No full application suite was run.
- The three prior architecture diagnostic counterchecks remain valid
  as baseline reproduction, not fresh implementation test results.
- At the time of this initial implementation review, release runtime
  was pending: Docker Desktop API socket access
  returned Permission denied. No image builds or pulls, no changes
  to containers, data volumes, node configuration or production
  installations. No actual wallet RPC payments. Native release ABI
  against bolt11 2.2.0 and LND patch-level behavior must be confirmed.
  The worktree-external `../verify-wp2a.sh` runner is Bash-syntax
  checked and its complete --local path executed successfully.
  It pins the original v0.4.5.1 image ID, removes network access, binds
  only source/test directories read-only and uses disposable /data
  and /tmp. No existing volumes or backend credentials are used.

The original release test was subsequently run on the maintainer's
Ubuntu terminal (see final acceptance below):

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp2a.sh"
```

If Docker Desktop requires the known shared host path:

```bash
BOLT12_PAY_BIND_ROOT="/host_mnt$HOME/Documents/Codex/2026-12-20/new-chat-3/work/v046-wp1a"   bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp2a.sh"
```

Practical acceptance, only after separate authorization of the synthetic
or low-value isolated native payment: use the existing test instances,
selected LND and a ZEUS/native LND AMP invoice on the matching network.
Check preview, exact amount and fee, cancellation, terminal success
and single Set-ID history entry; reload and check status. Only after
explicit authorization for a second payment, deliberately pay a reusable
invoice again, confirm the prior-payment warning, and verify a distinct
Set ID and no repeated entry for the first set. Select Phoenixd and check
the incompatibility message without making a payment. Do not induce a
real uncertain payment; those boundaries are covered synthetically.
At this initial stage, the supported API contract was source-verified
and host-tested; native acceptance was subsequently completed.

Files: new `app/backend/amp_payments.py`, `app/tests/test_amp_payments.py`,
`app/tests/test_amp_restart.py`, `app/tests/amp_payment_ui.cjs`; modified
`app/backend/app.py`, `app/backend/privacy_cleanup.py`,
`app/tests/test_privacy_cleanup.py`, `app/frontend/admin/index.html`,
`app/frontend/admin/relay.html`, `app/frontend/public/index.html`,
five `app/i18n/pay/*.json`, generated `app/assets/i18n/pay.js`,
`tests/test_pwa_handoff_assets.py`, this report and the previously
updated WP1f.2 closing report. Runner/logs remain outside the worktree.

Incoming reusable AMP invoices and individual settlement/fiat/CSV
identity remain WP2b/WP2c; the earlier architectural proposal remains
the basis. No NWC, Zaps, LNURL or LNDK implementation changes, no
dependencies, full regression, commit, push, tag or release.

## Practical acceptance and targeted corrections – 2026-12-27

The maintainer confirmed the original release-runtime run in the
unchanged v0.4.5.1 image: 26/26 Python tests (including seven actual
restart scenarios), 8/8 AMP UI scenarios and 4/4 PWA tests.
Native LND AMP payments were then successfully accepted in practice:
AMP detection, fixed and variable amounts, terminal LND SUCCEEDED,
and the outgoing AMP history entry including its fiat value.

Two UI/payment-path corrections were requested before final WP2a
acceptance:

- Ordinary amountless BOLT11 invoices incorrectly retained the
  disabled “Amount comes from invoice” field. This predates WP2a:
  the signed base `6c8dcbb5833efa213b61b2ed508822b541e3c407`,
  `app/frontend/admin/index.html` at lines 5847, 7488 and 8424,
  unconditionally disabled the amount input for BOLT11. The
  corresponding direct LND payment helper (base
  `app/backend/app.py:3706`) recorded an entered amount in the
  attempt but omitted it from the actual REST payment request.
- The success output used ordinary BOLT11 text even when the
  native response identified an AMP payment.

### Correction

Use the signed invoice's local, exact millisatoshi amount to expose
`amountless` for both ordinary BOLT11 (including MPP) and AMP,
independent of the backend. A fixed sub-sat invoice must not be
mistaken for an amountless invoice because of rounding. Fixed
amounts are shown in the locked field and the signed invoice
remains authoritative; the payment request carries no amount
override. Amountless invoices unlock the field for a positive,
whole-sat amount, validated before the payment or AMP preparation
request. The direct payment API also rejects invalid amounts
(including zero, fractional/non-integer input and amounts above
the existing monetary bound); a missing amount for an ordinary
amountless LND invoice or an inconsistent fixed amount is rejected
before dispatch.

The current preview is tied to the exact normalized invoice.
A different invoice clears the prior amount; refreshing the same
verified variable-amount invoice retains the typed value. A stale
or missing preview cannot cause submission with the wrong amount.
The existing single-flight guard and conservative AMP confirmation
and unknown-outcome behavior remain in place.

Only the direct ordinary Wallet Manager LND path now passes the
selected amount as `amt` (int64 encoded as a JSON string).
The existing LND SendRequest and RouterRPC SendPaymentRequest
protobuf definitions both provide this field; on the already
supported exact route-not-found fallback, the RouterRPC timeout
is bounded consistently with the native AMP path. No new retry is
introduced; the existing fallback conditions, fee handling,
durable duplicate detection, and history/recovery machinery are
unchanged. Phoenixd already supports ordinary amountless invoices
through its native amount parameter; its implementation is
unchanged. The AMP journal, native AMP submission, authorization,
fee limits, Set-ID handling and recovery are unchanged. The new
ordinary amount handling is restricted to origin web/method
bolt11, not NWC or LNURL.

Preview and existing AMP confirmation retain the AMP label.
Success output and toast use AMP-specific wording only when the
payment response identifies mode amp; the amount summary states
whether the entered or invoice amount was used. Existing AMP
history labels are preserved. All five catalogs are updated and
the generated Pay asset is rebuilt; its URL revision is raised
from 94 to 95 in Admin, Relay Manager and Public frontend. The
PWA asset-reference guard and external WP2a restart-script
preflight are updated to the same revision. No PWA cache-policy
change is needed.

### Targeted verification

Local test runner `../verify-wp2a-acceptance-corrections.sh --local`
passed (log `../wp2a-corrections-local.I0k0pk.log`):

- 18/18 Python tests: six new signed-invoice amount regressions,
  plus directly affected AMP, ordinary/MPP, LND/Phoenixd, BOLT12,
  LNURL separation, preview and payment-form regressions.
- All eight existing AMP UI scenarios and the new production-
  function dialog test: four invoice variants, seven transitions,
  same-invoice draft preservation, rejected invalid/missing
  amounts, stale preview and explicit AMP cancellation; correct
  payment payload and success labels for each variant.
- 4/4 PWA asset/cache tests; generated catalog check
  (1324 keys × five languages); JavaScript and Bash syntax checks
  and `git diff --check`.

The new runner reuses the already pinned v0.4.5.1 image with
network disabled, disposable data, and read-only source mounts.
At the time of the correction, the release-runtime run was pending
because the Docker Desktop socket was not accessible to the session.
The maintainer subsequently completed the corrected release run
(see final acceptance below).
No real payments or acceptance-container restarts were performed
as part of the correction. No new image or dependency is required.

The targeted release verification command used on Ubuntu:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp2a-acceptance-corrections.sh"
```

After successful verification, restart both existing acceptance
instances without recreating them or resetting either data volume:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/restart-wp2a-test-instances.sh"
```

For manual acceptance, load each of the four invoice types in the
same Wallet Manager dialog and switch between them. Check the
locked fixed amount, editable variable amount, reset on changing
invoice, positive integer validation, and AMP-specific preview and
confirmation. Check the revised success/history wording on an
explicitly authorized practical payment only. No additional real
payment is needed for automated verification.

Correction files: `app/backend/app.py`, `app/frontend/admin/index.html`,
`app/frontend/admin/relay.html`, `app/frontend/public/index.html`,
five `app/i18n/pay/*.json`, generated `app/assets/i18n/pay.js`,
`app/tests/test_bolt11_amountless.py`,
`app/tests/bolt11_amount_ui.cjs`, `app/tests/amp_payment_ui.cjs`,
`app/tests/test_pay_form_interactions.py`,
`tests/test_pwa_handoff_assets.py` and this report. The two
operational scripts and logs stay outside the Git worktree.

Incoming AMP amount/settlement history, fiat and CSV work remain
WP2b/WP2c. No NWC, LNDK or incoming history changes, no builds,
commits or pushes.


## Final WP2a acceptance – 2026-12-27

Status: ACCEPTED. The maintainer confirmed 6/6 final practical
acceptance points. WP2a is technically and practically complete.

### Verified automated evidence

The original release run, `../wp2a-release.YbI3nj.log`, reports
26/26 Python tests, including the seven actual simulated process
interruption/restart boundaries, 8/8 AMP UI scenarios and 4/4 PWA
tests. The original fixture compatibility issue was corrected without
changing the production payment safety mechanisms.

The first final-correction release run,
`../wp2a-corrections-release.yoPX0U.log`, passed 17/18 tests.
The sole error was the Node-dependent UI unittest attempting to
invoke Node.js in the original release image where Node.js is absent.
The external verification script was corrected to execute that test
on the host, retaining all other test cases and assertions.

The latest actual final-correction run,
`../wp2a-corrections-release.abJNRY.log`, was reviewed at checkpoint
preparation and confirms:

- 17/17 Python tests in the unchanged v0.4.5.1 release image.
- 1/1 Node-dependent Python UI test on the host (18/18 combined).
- 8/8 AMP UI scenarios; the four-invoice-variant dialog test with
  seven transitions, invalid amounts, stale preview and cancellation
  passed.
- 1,324 translation keys in all five languages.
- 4/4 PWA tests.
- Final runner output: “All WP2a correction checks passed
  (release runtime and host UI).”

These are separate, partly overlapping targeted runs, not a count of
unique tests across all of WP2a. No additional tests or builds were
performed for this checkpoint review. Logs and operational scripts
remain local, outside the Git worktree.

### Practical acceptance

The maintainer confirmed the final practical acceptance (6/6),
including the earlier successful native LND AMP payments with fixed
and variable amounts, terminal SUCCEEDED status, the outgoing AMP
history entries with fiat values, and successful repeated payment
of the same reusable AMP invoice with separate history entries.
The final corrections to ordinary amountless BOLT11 handling and
AMP-specific presentation are accepted. No real payment was initiated
by the checkpoint review.

### Outstanding diagnostic item: older pending history entries

Older unresolved Pending entries remain an open diagnostic item.
Their payment outcome and root cause have not been independently
established at this checkpoint. The successful new AMP payments and
separate history entries do not prove the outcome of older entries.
Preserve the entries and any associated recovery/deduplication
evidence. Do not retry an uncertain payment, force a terminal status,
delete evidence, release existing reservations or infer settlement
from a newer payment. A later targeted diagnosis should correlate
the original backend identity and available authoritative payment
identifiers/status information read-only before deciding on any
reconciliation. No diagnosis or data correction was performed here.

WP1f.3 real-payment acceptance (6/6) is included in
`docs/wp1f2-nwc-relay-reassignment-ui.md`. Previously recorded
independent release gates and limitations remain open. Incoming
reusable AMP invoices and incoming settlement/fiat/CSV identity
remain WP2b/WP2c; neither was started.

Ready for the signed WP2a development checkpoint. No additional
functional changes, tests, builds, commit, push, tag or release.
