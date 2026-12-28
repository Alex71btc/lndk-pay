# WP2d – Final AMP integration and safety review

Date: 2026-12-28. Branch: `feat/v0.4.6-wp1a`.
Signed review checkpoint: `2295492894fc979ef192356839baedfa0a965648`.

**ACCEPTED – WP2 in full (WP2a through WP2d, including WP2b.1 and
WP2c.1). No release-blocking defect demonstrated. The maintainer has
confirmed three historical AMP Pending entries and explicitly accepted
their unchanged retention. The diagnostic item is closed by maintainer
decision; the underlying payment outcomes are not reclassified.
Ready for the signed documentation checkpoint and development-branch
push. No further investigation or test repetition is authorized.**

The checkpoint's GPG signature was verified, the branch and HEAD match,
and the worktree and index were clean before the review. The complete WP2
commit range (WP1 checkpoint `6c8dcbb5833efa213b61b2ed508822b541e3c407`
through HEAD) has no Git whitespace errors. WP1, the three signed WP2
checkpoints and their prior acceptance records are preserved. No new
production changes, builds, real payments, commits, pushes or releases.

## 1. Evidence reviewed (not rerun)

The signed WP2a, WP2b/WP2b.1 and WP2c/WP2c.1 reports establish the
architecture, source-verified API contract and practical acceptance.
The following existing release logs were read and their success summaries
confirmed:

| Run | Existing evidence | Result |
| --- | --- | --- |
| WP2a native outgoing/recovery | `../wp2a-release.YbI3nj.log` | 26/26 Python, 8/8 AMP UI, 4/4 PWA |
| WP2a final corrections | `../wp2a-corrections-release.abJNRY.log` | 17/17 release Python + 1/1 host Node-dependent test, AMP UI and PWA passed |
| WP2b | `../wp2b-release.GEBV2F.log` | 16/16 Python, host UI and 4/4 PWA |
| WP2b.1 | `../wp2b-release.RzsPk8.log` | 22/22 Python, host UI and 4/4 PWA |
| WP2c | `../wp2c-release.81JYri.log` | 41/41 release Python, UI and 4/4 PWA |
| WP2c.1 | `../wp2c1-release.J73jsg.log` | 9/9 release Python, 10/10 AMP UI, 7/7 inline JS, 2/2 PWA, 1,343 keys in five languages |

Earlier failed fixture/dependency or environment runs remain preserved;
the successful final reruns supersede those specific failures. Counts
overlap and are not represented as a number of unique tests. The
maintainer's final practical acceptances are WP2a 6/6, WP2b 7/7,
WP2b.1 8/8, WP2c 9/9, WP2c.1 5/5, including native outgoing AMP,
repeated ZEUS payments, historical incoming import, the three independent
incoming payments of 2/12/21 sats, correct Fiat/CSV, ordinary amountless
history repair, app and Android notifications, no duplicates after
restart, and expiry/cache correction. These real-world results are
maintainer-confirmed; they were not independently replayed in WP2d.

## 2. Final integration and safety assessment

Source positions below refer to the reviewed signed checkpoint, not a
future release. This is a targeted integration review of WP2, not a new
whole-application security audit.

### Outgoing identity and submission

- `backend/amp_payments.py`, `Journal.begin`, `mark_submitted`,
  `observe` and `_project`: original invoice hash, local authorization
  attempt ID and native LND Set-ID are distinct. A partial unique
  SQLite index fences unresolved attempts per LND backend/invoice hash
  and a unique Set-ID prevents two journal records owning one native set.
  BEGIN IMMEDIATE and the predecessor-attempt check serialize competing
  confirmations. Journal and provisional history commit before handoff;
  a second compare-and-swap is required before the one native send.
- `app.py:8694–8908` (`_amp_payment_spec`, `prepare_amp_payment`,
  `_pay_amp_invoice`, `_check_pending_amp_payment`, `pay_bolt11`):
  explicit Pay authentication, CSRF, selected LND backend, node/network,
  signed invoice, amount, fee limit and expiry are checked. The
  expiring one-use confirmation binds the session, exact specification,
  backend revision and predecessor. The original signed request is
  sent to the native LND RouterRPC with `amp=true`, amount override
  only for amountless invoices and the existing explicit fee limit.
  There is no legacy endpoint fallback or automatic resend in the AMP
  path. Both prepare and send revalidate expiry before journal insertion
  or dispatch. The ordinary error paths remain distinguishable.
- Native returned `Payment.payment_hash` is the Set-ID in the AMP path.
  The attempt journal accepts matching native invoice fingerprint,
  exact amount, immutable Set-ID and valid status; successful outcome
  additionally requires acceptable fee and terminal evidence. A
  conflicting or incomplete result stays unresolved. Its projection
  atomically replaces the provisional row with the Set-ID row; stale
  generic LND history snapshots are fenced in
  `app.py:save_tx_history_item` and `_sync_lnd_payment_history`.
- After process loss a known Set-ID can be tracked on the original
  node/network. A submitted attempt without an ID remains blocked.
  A never-handed-off prepared record is the only one that can be
  closed using the prepared-state CAS without remote evidence.
  A missing or ambiguous payment record does not mean failure.
  Replaying an old confirmation cannot send again; a deliberately
  authorized subsequent reusable payment after terminal outcome can.
  No global inter-client exactly-once claim is made.
- Existing evidence: `test_amp_payments.py` (native repeat/duplicate,
  concurrency, no first frame, known ID, fee/identity, session
  binding, expiry before/after confirmation, snapshot fence);
  `test_amp_restart.py` (seven actual process interruption boundaries).
  No new payment or full regression is necessary for this review.

### Native receiving, accounting and notification integration

- `app.py:_create_bolt11_invoice` / `create_invoice`,
  `amp_invoices.py:verify_created`: explicit LND-only AMP creation via
  native AddInvoice; capability and signed native response are
  checked against node/network, requested amount, description and
  expiry. A reusable parent is not inserted as one paid transaction.
  No automatic accept-amp configuration or cryptography is added.
- `amp_incoming.py:settlements` / `store_parent`:
  one domain-separated history ID for each verified node/network/Set-ID.
  Native per-set settled status, positive integer msat, settle index
  and settlement time are authoritative. Multiple HTLCs or changing
  cumulative parent totals do not create extra payments. Non-settled
  sets are ignored. Duplicate evidence is idempotent and conflicting
  evidence is rejected. Old demonstrably AMP aggregate rows are
  retained but marked superseded when authoritative sets are projected.
  The history filter excludes superseded records from active accounting.
- `app.py:_invoice_to_tx_history` / `_upsert_invoice_history`:
  ordinary settled LND invoices use actual paid data; old zero
  amounts are repaired only with a valid matching invoice identity and
  native paid-amount evidence. Pending snapshots cannot downgrade
  settled rows. Phoenixd already uses its receivedSat data; its
  ordinary amountless handling is tested without inventing AMP support.
- Incoming exact integer msat is retained in minimal settlement
  metadata. History, `wallet_fiat_history.py` and
  `app.py:_tx_history_csv_response` use the established settlement-time
  rate machinery and exact incoming msat for calculation/decimal CSV.
  A missing historical quote is not filled using today's rate.
  Outgoing history keeps WP2a's established whole-sat projection with
  exact msat evidence in its journal.
- Eligible history rows and Companion outbox entries commit through
  the same SQLite transaction (`companion_push.py:
  queue_settled_payment_in_transaction`). No external dispatch occurs
  inside the history transaction. Stable identifiers, existing
  retry/delivery policy and browser deduplication are maintained.
  First-import historical AMP rows are silent. New settled sets of old
  parents are eligible even after delayed detection. A real external
  delivery acknowledgement gap cannot be made exactly-once by a
  local database transaction.
- `privacy_cleanup.py:_assert_idle` rejects unresolved journal
  entries even if their projected history is missing. Scoped LND
  cleanup includes scan state, history, outbox and appropriate Fiat
  references, retaining a non-identifying role/time deletion boundary
  to prevent old incoming records being silently re-imported.
  The current bound node/network is checked before AMP scan/recovery.
  Other backend records remain outside those operations.
- Existing evidence: `test_amp_invoice_creation.py`,
  `test_amp_incoming.py` (independent sets, actual interruption
  before/after commits and delivery acknowledgement, concurrency,
  pagination, backend separation, privacy, Fiat/CSV and old zero repair),
  notification lifecycle, Companion and PWA regressions. Real restart
  and notifications already passed during the maintainer's acceptance.

### Compatibility and scope boundaries

`app.py:_pay_bolt11_invoice` rejects AMP in the existing generic LND
sender; direct Wallet Manager AMP uses its own authorized path.
MPP-only features are not interpreted as AMP. Existing BOLT11/BOLT12,
NWC, LNURL, Zap and LNDK paths have not been expanded to support AMP.
The relevant pre-existing ordinary BOLT11 (including amountless),
MPP and BOLT12 regression cases were covered in the earlier directed
tests, not rerun here. Phoenixd is not silently selected as an AMP
fallback.

The generic historical import of a payment initiated by an independent
LND client (`_payment_to_tx_history`) still applies its existing
BOLT11/other-method classification and native raw history format when
there is no local AMP journal ownership. It is not proof of a local
attempt and must never be adopted based on invoice/amount/time alone.
Its AMP-specific presentation/sanitization was not expanded by WP2a
and is outside the approved direct Wallet Manager outgoing AMP scope.
No new public raw-history exposure was demonstrated. A general
external-payment history classification change is not a WP2 requirement.

## 3. Older Pending entries – read-only diagnostic

### Established from the source, not a claim about a real row

Several representations must be distinguished:

| Local representation | Safe interpretation and evidence |
| --- | --- |
| AMP journal, prepared | Durable fence not acquired; no handoff permitted by this state. Diagnostic performs no state change. |
| AMP journal, submitted/in_flight, no Set-ID | Local outcome unknown; no authoritative tracking identity. Keep blocked. |
| AMP journal with Set-ID | Read-only TrackPaymentV2 for that ID, original stored node/network, exact invoice fingerprint and amount; check terminal status and fee evidence. |
| Legacy ordinary pending with 64-hex native payment hash | Track that exact hash on the independently verified original backend, compare invoice if available. Current node alone does not establish historical ownership. |
| Legacy AMP invoice hash or provisional BIP353/BOLT12 key | Not necessarily a native payment ID. Do not query an AMP parent hash as a Set-ID and do not guess an ID from another payment. |
| No matching record, backend unavailable, unverified identity or conflict | Unresolved; neither infer failure nor release evidence. |

The old signed WP1 base used the ordinary invoice hash and did not set
the native AMP flag. Local upstream LND
`lnrpc/routerrpc/router_backend.go` (near lines 1060–1066) explicitly
requires that flag for native AMP invoiced payments. A pending row alone
does not establish that the old command even created an AMP set.
The new journal checks its own unresolved records rather than treating
every legacy history row as a new AMP attempt. If a real legacy
unresolved AMP row outside the journal is found, the same invoice
should not be deliberately paid again until its evidence is reviewed;
the exact originating command and node must first be established.
Do not declare such a hypothetical row settled or failed based on the
old implementation alone.

The existing authenticated reconciliation POST
`/api/lightning/lnd/reconcile` can change local payment state
(`_check_pending_lnd_payment` / `_check_pending_amp_payment`).
It is therefore not a read-only diagnostic and was not called.

### Final Pending diagnosis and maintainer disposition – 2026-12-28

The maintainer confirms the diagnostic result: **three historical AMP
Pending entries**. All three are to remain unchanged, with all associated
history and durable recovery/deduplication evidence preserved. The
maintainer explicitly accepts this residual state and closes the
diagnostic item for WP2. No further investigation, status correction,
deletion, reservation release, forced unlock or payment retry is authorized.

Evidence boundary: during the agent's original review Docker Desktop
denied API access. The detailed terminal diagnostic output (per-instance
counts, Set-ID/evidence classifications and native tracking verdicts) is
not available in this session or the retrieved prior conversation.
The count, AMP classification and retention decision above are therefore
maintainer-confirmed, not independently reproduced here. No particular
underlying LND result, root cause or definitive payment failure is
inferred from the three Pending rows. No further live check is required
or requested for the accepted WP2 scope.

The following one-time, worktree-external helper is retained for audit
only; it is **not to be rerun** as part of this checkpoint:
`../diagnose-wp2d-pending.sh`.

    bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/diagnose-wp2d-pending.sh"

It verifies the signed HEAD and branch, exact existing test-instance
identities/ports/image/mount and separate data volumes. It queries both
existing acceptance containers, never a production instance or backup.
It opens the existing SQLite database with mode=ro and query_only,
takes a bounded local snapshot and ends the read transaction before
any remote request. It uses only GET getinfo and GET TrackPaymentV2
for known native identifiers, with the original configured TLS
certificate and authentication, redirects/proxy disabled, at most
20 track requests per container, 5-second HTTP timeout and a bounded
overall diagnostic. It refuses insecure or unavailable TLS
configuration and does not use a parent invoice hash as an AMP Set-ID.
Both historical node binding and returned native evidence are
distinguished from a current-node-only match. No invoice, Set-ID,
payment hash, amount, preimage, config content or credential is printed;
only counts, method/origin categories and verdicts. The helper does not
import the application, run its reconciliation routines, create
invoices or transmit a payment.

Shell and embedded Python syntax were checked. A synthetic offline
fixture with an AMP submitted journal lacking a Set-ID and a
provisional BOLT12 pending row produced their expected separate
categories; zero track operations occurred and the SQLite file's
bytes were unchanged. The live helper's remote path was not executed by the agent. Its
earlier preparation and offline fixture are historical evidence only.
The final maintainer decision above supersedes the earlier open
diagnostic recommendation. No further execution is requested.

## 4. Resource efficiency of historical invoice synchronization

Read-only code inspection: `app.py:13094`, `13544–13612`,
`13751–13836`, `amp_incoming.py:scan_state/advance/store_parent`.

- Existing default background cycle: 10 s after completion (minimum
  configured 5 s), UI/request coalescing default 5 s, single
  TX_HISTORY_SYNC_LOCK. Successful scans share their completion timer;
  failed background cycles back off to 20, 40, 80 and at most
  120 s by default. LND unavailable/disabled is handled by the existing
  enable checks, HTTP timeouts and backoff (an unrelated UI-triggered
  request can still request synchronization).
- Every successful cycle reads at most 100 recent invoice parents
  and at most 100 older invoice parents; one persisted rotating scan
  offset. Older parents are repeatedly revisited because invoice
  add-index does not move when an existing AMP invoice gains another
  set. No full-history fetch per poll, additional worker or timer.
  Outgoing ListPayments pagination remains the existing separate
  path (up to two 200-payment pages while backfilling).
- When an LND binding is present, nested existing guards may perform
  additional getinfo checks: up to six getinfo calls for a cycle with
  four page reads (outer guard, explicit scan identity, guards for
  two invoice and two payment pages), excluding additional lookup
  work for new outgoing metadata/known pending attempts. In
  comparison with the previous completed one-time backfill, the
  continuous older invoice page and its normal guard plus the explicit
  scan identity call are real additional recurring work. Ordinary
  invoice pages also retain the existing LNDK payer-note lookup;
  AMP parents are excluded from that lookup. No claim is made that
  each cycle is exactly four HTTP requests.
- Approximate revisit times with a dense add-index, stable 10-second
  cycle, successful pages, ignoring processing/I/O time:
  10,000 parents ~16.5 minutes for the oldest page; 100,000 ~2.8
  hours; 1,000,000 ~27.8 hours. These are estimates, not delivery
  guarantees. New recent parents are processed each successful cycle.
- Each AMP parent is projected in one SQLite transaction over its
  settled sets; indexed exact lookups avoid duplicate inserts. New
  sets write history and optional local rate snapshot/outbox; an
  unchanged parent uses indexed lookups but no repeated monetary
  writes. The durable cursor changes only after both windows are
  safely processed. There is no database lock across network awaits
  in this path.
- Parent count is bounded; native response size and total number of
  sets inside one parent are not fixed-size bounded. Network,
  JSON decode, CPU and SQLite work grow with the number of sets and
  HTLCs returned. A malformed settled parent can keep the historical
  cursor from advancing until corrected; valid independent records
  in the processed page remain idempotent. These are documented
  conservative limitations, not evidence that the actual test
  environments are overloaded.

### Isolated measurement (new, not a regression rerun)

Using the existing host Python environment, production SQLite schema
and real `amp_incoming.store_parent` against a temporary DB under
/tmp, with synthetic native-format input, all events before the
notification baseline and no network/actual LND or external delivery.
SQL operation counts were collected without printing statement
contents. Each replay immediately followed the corresponding insert
on the same DB. Times are one illustrative run including SQL
instrumentation, not calibrated production benchmarks.

| Input | First import elapsed / CPU | Replay elapsed / CPU | Replay SELECT / INSERT |
| --- | --- | --- | --- |
| 100 parents × 1 set | 0.1744 / 0.0609 s | 0.0333 / 0.0333 s | 300 / 0 |
| 1 parent × 1,000 sets | 0.0520 / 0.0496 s | 0.0143 / 0.0143 s | 1,002 / 0 |
| 1 parent × 10,000 sets | 0.3132 / 0.3054 s | 0.1465 / 0.1465 s | 10,002 / 0 |

All 11,100 distinct synthetic settlement rows were recorded once;
replays inserted zero additional rows and no notification events were
created in the deliberately historical scenario. Final synthetic
database file ~8.1 MiB (8,511,488 bytes, includes all initialized
tables/indexes, not a per-set overhead measurement). No existing
data was used; temporary data was removed. The benchmark excludes
network transfer, LND serialization, full polling/ordinary history,
push sending and actual Fiat provider I/O. It does not establish a
production CPU or RSS maximum. No productive load test was performed.
The measured replay cost does not justify a new synchronization
architecture for v0.4.6. Observe worst-case old-parent latency and
large native invoice maps on real large deployments; consider native
settlement streaming only if later measured requirements warrant it.

## 5. Consolidated release documentation inputs

Suggested wording/qualifications for later README and Release Notes,
not yet edits to either:

- Native LND AMP payments and reusable AMP invoices (including fixed
  and variable amounts; LND 0.14+ API/feature floor, not a recommendation
  to run old LND versions). Explicit invoice creation does not require
  enabling spontaneous accept-amp.
- Successfully tested with ZEUS in the existing maintainer setup,
  including multiple outgoing payments and individual incoming
  settlements, history, Fiat, CSV and notifications. No universal
  ZEUS wallet mode or LSP compatibility claim.
- Ordinary Route Hints are passed to LND in the original invoice.
  Ordinary BOLT11 blinded paths are version-dependent; the examined
  LND v0.18.3-beta and local upstream source explicitly reject
  creating AMP invoices with blinded paths. No claim of support for
  that combination. See WP2c report section 10 for source/version
  details and the unverified pinned decoder blinded-tag behavior.
- Phoenixd is not treated as a native AMP backend without verified
  support. A specific Phoenix Wallet Android payment failed;
  its precise cause and AMP compatibility remain unverified. These
  are separate products, not a blanket claim of incompatibility.
- Confirmed reusable AMP settlements can be paid again after new
  authorization. Unknown outgoing attempts must not be automatically
  resent. An unknown Set-ID prevents unique recovery through currently
  used native RPCs; invoice/amount/time alone are insufficient.
- Expiry is enforced for BOLT12 Pay outgoing AMP validation. The
  native reusable invoice expiry is not a guarantee of absolute
  receiver-side revocation after a prior settlement (LND limitation
  documented in WP2b).
- Android Companion 1.2.2 receives AMP notifications with the
  existing V1 payload and generic Lightning classification; explicit
  AMP wording requires a small localized Android change, no protocol
  change. A possible app version 1.2.3 remains separate.
- Incoming history/Fiat/CSV retain exact native msat evidence;
  current Companion V1 amount field is whole sats (sub-sat precision
  requires separate protocol/client design). External push delivery
  is not guaranteed exactly-once across an acknowledgement gap.
  Historical backfill is silent and bounded, with possible delay for
  previously issued invoices in very large histories.

## 6. Release disposition

| Category | Finding |
| --- | --- |
| Release-blocking | None demonstrated by this targeted source/evidence review. No patch proposed. |
| Accepted residual historical state (non-blocking) | Three historical AMP Pending entries, confirmed by the maintainer. Preserve unchanged; diagnostic item closed by decision, not by claiming the underlying payment outcomes are resolved. No further investigation or payment retry. |
| Non-blocking | Android title/classification, separate possible 1.2.3 release; no protocol change needed for title. Independent external client payment classification outside direct AMP scope. |
| Known technical limitations | Unknown Set-ID fail-closed recovery, LND AMP/blinded paths and expiry semantics, unverified Phoenix Wallet Android compatibility, whole-sat Companion V1 amount, external delivery acknowledgement gap. |
| Optional later improvements | Resource/latency observation for very large histories, native settlement streaming if justified by measured need, exact Companion msat design if explicitly approved. |

Final decision: retain the accepted WP2 implementation as-is. The code
integration, existing test/acceptance evidence and isolated resource
check do not identify a mandatory engineering change. With the
maintainer's explicit acceptance of the three historical AMP Pending
entries, WP2 is fully accepted. All acknowledged limitations remain
documented and are not grounds for further WP2 development.

The signed documentation checkpoint is prepared against
`2295492894fc979ef192356839baedfa0a965648`, with exactly this report as
the sole intended commit file. The proposed subject is
`WP2d: Final AMP integration and safety acceptance`. The maintainer
will execute the signed commit and subsequent non-force push to
`origin/feat/v0.4.6-wp1a`. No release tag or release is authorized.
WP3 (including NIP-39) has not started.

This WP2d review changes only this repository report; the bounded
diagnostic helper is outside the Git worktree. No functional source
changes, new features, full regression, build, real payment, container
restart, data correction, commit, push, tag or release. The prior
checkpoints, logs, volumes, backup containers and other worktrees are
preserved. Android Companion, NIP-39 and all subsequent work remain
untouched.
