# WP2c – Incoming AMP settlement processing, history and notifications

## Status – 2026-12-28

**ACCEPTED – WP2c including WP2c.1. Ready for the signed development checkpoint.**

Implemented on `feat/v0.4.6-wp1a`, signed starting checkpoint
`55915e797e0d0c91e8ae3c047de2e651a2def967`. Branch, HEAD, valid GPG signature,
worktree and empty staging area were checked before checkpoint preparation.
WP2a and WP2b/WP2b.1 remain intact. Both original-image release verification
runs passed, and the maintainer confirmed full practical acceptance,
including the final restart and tunnel-cache checks (see section 11).
Real payments and container restarts were performed by the maintainer for
acceptance, not by the implementation or checkpoint-preparation session.
No builds, commits, pushes, tags or releases were performed. Android Companion
source changes, WP2d and NIP-39 have not started.

## 1. Verified native LND contract

Sources:

- [LND ListInvoices API](https://lightning.engineering/api-docs/api/lnd/lightning/list-invoices/)
  (Invoice, AMPInvoiceState, page offsets).
- [LND SubscribeInvoices API](https://lightning.engineering/api-docs/api/lnd/lightning/subscribe-invoices/)
  (add/settle indices).
- [LND v0.14.0-beta lightning.proto](https://github.com/lightningnetwork/lnd/blob/v0.14.0-beta/lnrpc/lightning.proto)
  and [invoice conversion](https://github.com/lightningnetwork/lnd/blob/v0.14.0-beta/lnrpc/invoicesrpc/utils.go).
- Local upstream checkout `~/bolt12-debug/lnd`, commit
  `2e6e61d30803408f4116209bc872cf61d4a0521c`:
  `lnrpc/lightning.proto` (Invoice/AMPInvoiceState/InvoiceHTLCState),
  `lnrpc/invoicesrpc/utils.go` (RPC conversion), and
  `invoices/update_invoice.go` (per-set accepted/canceled/settled accounting).

The native Invoice includes a map `amp_invoice_state` keyed by the
hexadecimal 32-byte Set-ID. The state of each set (not the parent) determines
whether it has settled. `settle_index` identifies that settlement in the node's
settlement stream, `settle_time` is Unix seconds, and `amt_paid_msat` is the
actual total for that set. These exact fields were verified in the v0.14.0-beta
tag and the current local upstream source, consistent with the receiving
version floor in WP2b. Native LND totals multiple HTLCs within each set. Its
parent Invoice reports cumulative paid amounts and may have a settled parent
state as soon as any AMP set settles. Neither is evidence for an additional
payment. No custom AMP cryptography or invoice reconstruction is used.

The application currently polls ListInvoices/ListPayments; it has no
SubscribeInvoices consumer to extend. The existing authenticated LND REST
transport, TLS configuration, and node identity checks are reused. Only
complete, positive, valid settled-set records are imported. ACCEPTED/CANCELED
sets and empty parents are not paid transactions. Malformed settled evidence
or conflicting evidence fails closed, without logging raw invoices.

## 2. History identity and accounting

`app/backend/amp_incoming.py` projects one immutable row per native set into
the existing `tx_history` table within its existing backend/direction/hash
primary key. The local 64-hex history ID is SHA256 of a domain-separated string
containing the verified LND node public identity, network and native Set-ID.
This avoids collision with the ordinary invoice hash namespace and supports
the existing activity deep link without storing a second history ledger.
The Set-ID, parent invoice hash, settle index and exact integer
`amount_msat` are retained in a deliberately minimal raw JSON object. No
HTLC root shares, child payment hashes, preimages, invoice secrets or credentials
are copied from the raw AMP parent. The projected row uses method `amp`,
direction `incoming`, the existing LND backend ID, the parent's description,
and the actual settlement time as both activity creation and settlement time.
The stored sat amount is numeric (including fractional sats where applicable);
the integer millisatoshi field is authoritative for exact Fiat and CSV
calculation. Repeated data cannot overwrite amounts or insert duplicate rows.
An inconsistent reuse of a Set-ID is rejected rather than guessed.

When full settled-set evidence for an exact parent is projected, a preexisting
historical parent row is marked `superseded` only if its own retained raw data
proves it is AMP. It is not deleted and its original amount, raw native
state and other data remain stored. The normal history, paging and CSV queries
exclude that synthetic aggregate so it cannot artificially inflate totals.
Unrelated historical rows are never changed by this operation.

## 3. Replay, historical backfill and recovery

One small additive scan-state table (`amp_incoming_scan`) retains the verified
LND node/network, first-observation notification boundary and next historical
invoice add-index cursor. It is not a payment history table. Each poll
processes the latest page (100 invoices) and at most one older ascending
page (up to 100), using the existing synchronization lock and LND operation
guard. The historical scan wraps to the beginning instead of considering old
parents permanently exhausted. No new subscription, worker, dependency or
background timer is introduced. This is necessary because reuse creates new
settlements without a new invoice add-index. The durable cursor changes only
after successful processing of the associated windows. An interruption before
cursor commit merely repeats an idempotent page. A conflict/incomplete settled
set prevents cursor advancement, but independently valid parents in that page
are still written and existing outgoing payment reconciliation can continue.

A first baseline is recorded even if LND currently has zero invoices. On
first upgrade, settlements at or before that baseline are historical imports:
they are shown in history but do not start a push backlog. Subsequent
settlements after that baseline remain eligible for a real new notification
even if a network outage or a process restart delayed detection. Same-second
events at the initial boundary are treated conservatively as historical.
The chronological cursor uses the add index only to enumerate parents, never
as a settlement deduplication marker. On a large invoice history the time to
revisit a very old parent can be a full rotation (approximately one old page
per normal 10-second polling cycle, subject to normal backoff and demand).
There is no instantaneous-delivery guarantee for old parents; native streaming
settlements would be a separate architecture decision if measured latency
becomes unacceptable. Malformed native evidence will conservatively keep a
page incomplete until valid evidence becomes available.

The already paid ZEUS native invoice from WP2b is an explicit practical
backfill case. No existing test wallet or live invoice was queried here.

## 4. Ordinary LND amountless invoices and Phoenixd

The old ordinary LND mapper used the original invoice `value` even after
settlement. It now prefers the native `amt_paid_msat`, then `amt_paid_sat`,
then deprecated `amt_paid` (verified upstream as millisatoshi). This handles
amountless invoices and real overpayment on fixed/MPP invoices. Ordinary
history retains the established whole-sat convention; the original native
invoice data retains msat precision. A missing paid amount for a zero-value
settled invoice is not used to create a new fake zero-value receipt. Legacy
zero-sat rows are repaired only with matching LND/incoming/valid 32-byte
invoice identity; no time/amount heuristics, no batch migration. A confirmed
settled row is not downgraded by an older pending snapshot. Existing metadata,
NWC classification and payer notes remain preserved. A corrected existing
settled row does not produce a new Companion event.

Phoenixd's existing native history conversion already uses `receivedSat`
when settled, rather than `requestedSat`. A targeted amountless regression
confirmed this. No Phoenixd runtime change was warranted.

## 5. Fiat, CSV and browser UI

Existing historical Fiat pricing is reused using the native settlement time.
A matching local pre-event cache sample can be retained in the same DB
transaction; existing historical lookup/reference/pinning and missing-quote
handling remain in force. No current spot price is substituted for a missing
historical rate. The numeric settlement amount calculation uses the exact
integer msat divided by 1000 for incoming AMP. Existing CSV columns and
filter/sort/export paths are unchanged; each AMP settlement gets its own row,
with exact decimal sats and native Set-ID in the existing payment_hash
column (as an AMP settlement identifier, not the reusable invoice hash).
The same native Set-ID and parent invoice hash are explicitly labeled in
developer details, and the synthetic local history ID is labeled separately.
No additional manager or public API. The existing activity row shows AMP
and the actual settlement amount; the five Pay locales were updated
(English, German, Spanish, French, Polish). The obsolete WP2b notice about
deferred incoming history was removed while preserving the AMP expiry caveat.

Asset versions: pay catalog rev 97 -> 98 in admin, relay and public;
payment-notifications.js v0.4.5-7 -> v0.4.5-8 in admin and public.
The existing network-only service-worker strategy remains unchanged.

## 6. App and Companion notifications

The existing Companion outbox insert is exposed as a caller-owned transaction
helper. New AMP history rows and their eligible notification events/delivery
rows commit together in one SQLite transaction. No send, external I/O or
private key export occurs inside it. The existing normal-payment queue
wrapper retains its own transaction and dispatch semantics. Existing
enabled-device rules, encrypted UnifiedPush, retry/delivery policy and
history deep links are reused. Each newly committed set gets its own event
and distinct history ID. Replay cannot create another event, even after
the retained outbox event itself expires, because the history row survives.
Before a commit both row and event disappear on interruption; after commit
both persist. The usual Companion worker wakes after commit and otherwise
polls the existing queue on restart.

The shared authenticated browser toast keeps its existing monitoring baseline,
cross-tab/recency deduplication and scope. AMP receipts receive the AMP label
and exact displayed decimal sat amount, and an explicit historical-import
marker prevents old first-import AMP receipts from creating toasts. Browser
notifications use the existing bounded client-side UX and are not a durable
offline notification log. Companion payload v1 is unchanged: it transports
whole sats (truncates fractional sat amounts, including potentially showing
0 for a sub-sat payment), receiving backend family and the opaque local
history ID. Exact msat remains available in the history and its CSV/Fiat
views. Exact fractional amounts in Android notifications require a separately
approved protocol/Android change; none is proposed or implemented here.

External delivery cannot be guaranteed exactly once: crash after remote
acceptance but before local delivery acknowledgement can retry the same
persisted event ID. The existing delivery/client deduplication is reused.
Once the local delivery is confirmed, restart does not resend it. Neither
case creates another history row or a second event ID. Actual subprocess
abort/restart tests exercise all relevant local commit boundaries and the
external acceptance/acknowledgement gap using a synthetic sender.

## 7. Privacy and backend isolation

The existing offline Privacy Cleanup recognizes and deletes the LND scan state
alongside its scoped history, outbox, and Fiat references. One additive,
non-identifying `incoming_history_privacy` table retains only the LND backend
role and last deletion time (no node ID, set ID or invoice hash). Incoming
records at or before that deletion time are not imported again. This also
prevents an already deleted ordinary receipt from resurfacing. A new
settlement on a reusable old invoice after the deletion boundary is a new
payment and may be imported. The boundary applies conservatively to that role
even if a different node is attached later; older incoming history of such a
node is not automatically reimported. No per-payment tombstones containing
identifying data survive the cleanup. Phoenixd's history/outbox and shared
prices are unaffected; unresolved outgoing payments/reservations still block
cleanup under the existing rules. The old WP2a unresolved outgoing Pending
entries remain a separate diagnostic point, not cleared or re-paid by WP2c.

The source of the node identity is authenticated getinfo (the existing
guard verifies any bound node/network before access). A mismatching scan
identity is rejected. No new public endpoint, CSRF/auth bypass or secret
logging is introduced. No edits to NWC, LNDK or outgoing AMP journal
implementation.

## 8. Changed files and test results

Production: new `app/backend/amp_incoming.py`; integration in
`app/backend/app.py`, `companion_push.py`, `privacy_cleanup.py`,
`wallet_fiat_history.py`. Frontend: `app/assets/payment-notifications.js`,
`app/assets/i18n/pay.js`, all five `app/i18n/pay/*.json`,
`app/frontend/admin/index.html`, `admin/relay.html`, and `public/index.html`.
Tests: new `app/tests/test_amp_incoming.py`, affected
`test_bolt12_incoming_payer_note.py`, `test_lightning_backends.py`,
`test_privacy_cleanup.py`, `payment_notification_lifecycle.cjs`,
`tests/test_pwa_handoff_assets.py`. Original WP2b scripts preserved;
new scripts are in the worktree's parent `work` directory, not in Git.

Final directed host run:
`../wp2c-local.Yef5li.log` – 41/41 Python tests (13 new AMP tests and
28 directly related regressions), host notification lifecycle and JavaScript
syntax (including all seven inline admin script blocks), 4/4 PWA checks,
1,342 Pay translation keys across five languages. The final explicit
legacy-hash and native-paid-evidence guard was subsequently added and its one affected
test rerun successfully. Actual subprocess interruption/reopen checks cover
before insert, after history insert before queue, after queue before commit,
after commit, after simulated external acceptance before acknowledgement,
and after committed acknowledgement. Tests also cover concurrency, per-set
amounts, multiple HTLCs, accepted/canceled sets, old-parent re-scan/persistent
cursor, failed evidence, privacy cleanup, backend isolation, Fiat/CSV, and
ordinary amountless/MPP-compatible settlement evidence. No live network
or payment is used.

During implementation, the Docker Desktop API was inaccessible to the agent
session (permission denied); the original-image run and restart were deferred
to the operator and have since been successfully completed (section 11).
The verification script pins the same signed HEAD/branch and unchanged
v0.4.5.1 image digest, overlays read-only sources, uses disposable data,
no network, no pull or build, and runs Node.js-dependent checks on the host.
Shell and embedded Python syntax were checked; the restart script preserves
the existing source-mount, image, port, backup, volume, network, and lock
validation, including the /host_mnt variant. It does not recreate or reset
either container.

## 9. Practical acceptance procedure (operator; completed)

The following was the original acceptance procedure, retained for audit.
The operator has completed the required original-image checks and practical
acceptance; see section 11. The commands do not need to be rerun for this
checkpoint.

Original verification command from Ubuntu:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp2c.sh"
```

If Docker Desktop requires the explicit shared root, set
`BOLT12_PAY_BIND_ROOT="/host_mnt$HOME/Documents/Codex/2026-12-20/new-chat-3/work/v046-wp1a"`
for that command. After successful verification:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/restart-wp2c-test-instances.sh" --check
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/restart-wp2c-test-instances.sh"
```

- Existing Fresh (18051/18052) and Bestands (18049/18050) data remain intact.
- Open Activity; allow polling/backfill to find the native AMP invoice
  already paid with ZEUS in WP2b. Verify actual amount, settlement time,
  LND assignment, AMP label, distinct Set-ID, Fiat and CSV. Historical
  import must not trigger old notifications.
- Only if the maintainer expressly authorizes real payments: pay the same
  reusable native AMP invoice twice via a compatible wallet, using differing
  small amounts if the invoice is amountless. Verify separate Set-IDs,
  correct individual amounts, one toast and one Companion event per new set,
  no aggregate or repeated transaction, and no duplicates after reload,
  navigation or restart. Confirm actual notifications with existing device
  settings. No new Android build is necessary for whole-sat receipts.
- Verify a previously affected ordinary zero-sat BOLT11 history row is
  repaired by actual LND settlement evidence, and test ordinary fixed and
  variable amount invoices. Verify Phoenixd remains unchanged and that
  no outgoing Pending row is automatically cleared by the new logic.
- Recheck CSV amounts and historical Fiat (or transparent missing rate) and
  verify the tunnel receives asset rev 98, notifications v0.4.5-8 without a
  manual cache deletion. The prior Phoenix Wallet Android sending failure
  is unverified and is not changed by this work.
- Original-image and practical acceptance are recorded separately in
  section 11. The signed development checkpoint is prepared, not executed
  by the agent. No push or release is authorized.

## 10. WP2c.1 – AMP notification and expiry polish (2026-12-28)

### Confirmed WP2c acceptance before this follow-up

The operator confirmed the original release-runtime run (41/41), PWA
checks (4/4), 1,342 translation keys in all five languages, successful
historical AMP backfill, repeated outgoing payments of a ZEUS AMP invoice,
and three separate incoming variable AMP settlements of 2, 12 and 21 sats.
App and Android Companion notifications, history, Fiat and CSV were
confirmed working. The local log `../wp2c-release.81JYri.log` confirms
that release verification succeeded. At this stage the final practical container restart check was still open;
it has since been confirmed (section 11).

### Expired outgoing AMP invoices

The signed WP2b checkpoint's `_amp_payment_spec` raised the generic
`amp_invalid` error for an expired invoice. An isolated A/B comparison
using the same signed synthetic expired invoice and the original function
extracted from Git reproduced HTTP 400 with "Invalid AMP invoice, amount,
network or destination."; the corrected function returns HTTP 400 with
`amp_expired` ("This AMP invoice has expired."). The original real invoice
reported by the operator was not supplied, so its expiry cannot be
retrospectively established from this reproduction alone.

The existing native BOLT11 decoder, explicit signature validation,
network, destination, payment hash/secret, AMP feature and amount checks
are retained. Expiry is classified only after those other checks succeed;
invalid invoices must not be relabeled expired. The existing default
expiry and inclusive expiry boundary are unchanged. Both prepare and
confirm validate before journal creation and dispatch. Expiry between
preview and confirmation therefore also stops the payment, without a new
journal row, history entry or LND call. No expiry extension, retry,
recovery or native payment-parameter changes were introduced. The frontend
preserves the specific error at both stages, translating it in all five
languages. The pay catalog is now revision 99 in all three HTML references;
notification asset revision v0.4.5-8 remains unchanged.

### Android Companion (no Android or protocol change)

The existing V1 payload already carries `type=payment_received`,
`method=amp`, `payment_type=invoice`, the amount, backend and distinct
settlement event identity (`payment_hash`). The existing sender, durable
notification claim and deduplication semantics remain unchanged.

In Android Companion 1.2.2 (`android-companion/app/build.gradle`),
`PushServiceImpl.java` parses the method and deduplicates events before
building the notification. Its amount headline uses
`push_payment_received_title`; `describePayment` recognizes Zap, BOLT12,
LNURL and keysend, but falls back to `push_method_lightning` for AMP.
The reported "Lightning Payment Received" is thus an Android-local
classification, not a server-provided title. There is no consumed payload
field that can override it. Reusing an unrelated field would break the
protocol contract and is not appropriate.

Minimal separately approved follow-up: recognize `amp` in the Android
`describePayment` method and add a localized `push_method_amp` string in
all five supported languages (English: "AMP Payment Received"), retaining
amount headline, backend, comments, Fiat and generic private lock-screen
presentation. If the literal headline rather than the classification line
must read "AMP Payment Received", select that localized headline only for
AMP and retain the amount in the body. Neither variant requires a new
payload version. Both require Android source changes and a new Companion
build/release, which are outside WP2c.1. Installed 1.2.2 clients continue
to receive normal AMP notifications with the generic Lightning label.
No Android files, payload format or notification dispatch were changed.

### ZEUS routing compatibility (read-only)

- BOLT12 Pay sends the unchanged, trimmed original BOLT11 payment request
  to LND `SendPaymentV2` (`/v2/router/send`), with native `amp=true` and
  `amt_msat` only for an amountless invoice. It does not reconstruct the
  invoice, strip route hints, choose paths or implement AMP cryptography.
- Native LND AMP supports ordinary BOLT11 route hints. The locally
  available upstream v0.14.0-beta `lnrpc/routerrpc/router_backend.go`
  passes `payReq.RouteHints` into route selection. This is consistent with
  the existing minimum AMP LND version. ZEUS documents route hint controls
  for embedded LND and automatic hints with LDK; the exact wallet backend,
  LSP mode and LND version affect what it can produce or pay. The successful
  practical ZEUS tests demonstrate the tested invoices, not every ZEUS mode.
- LND v0.18.3-beta introduced sending and receiving ordinary BOLT11
  invoices with blinded payment paths (distinct from earlier forwarding
  support). The upstream v0.18.3-beta and locally inspected LND checkout
  `2e6e61d30803408f4116209bc872cf61d4a0521c` explicitly reject creating
  AMP invoices with blinded paths in `lnrpc/invoicesrpc/addinvoice.go`
  ("AMP invoices with blinded paths are not yet supported"). The current
  `zpay32/invoice.go` also disallows combining route hints and blinded paths
  in one invoice. General BOLT11 blinded-path support is therefore not a
  guarantee of the AMP/blinded-path combination.
- Our AMP validation requires a valid destination and payment secret. An
  AMP invoice lacking the ordinary payment address cannot pass this gate.
  The local bolt11 2.0.0 decoder handles route hints; understanding of the
  blinded-path tag in the pinned release bolt11 2.2.0 decoder was not
  independently verified here. The original invoice remains intact when
  dispatched. No decoder or validation relaxation is justified by the
  presently demonstrated behavior. Revisit only if a supported upstream
  combination and a reproducible local incompatibility are established.
- No real ZEUS invoice, actual wallet version or route was queried and no
  payment was sent in this investigation. No additional routing change or
  UI option is necessary at present.

Upstream references:

- https://lightning.engineering/api-docs/api/lnd/router/send-payment-v2/
- https://github.com/lightningnetwork/lnd/blob/v0.14.0-beta/lnrpc/routerrpc/router_backend.go
- https://github.com/lightningnetwork/lnd/blob/v0.18.3-beta/docs/release-notes/release-notes-0.18.3.md
- https://github.com/lightningnetwork/lnd/blob/v0.18.3-beta/lnrpc/invoicesrpc/addinvoice.go
- https://github.com/lightningnetwork/lnd/blob/2e6e61d30803408f4116209bc872cf61d4a0521c/zpay32/invoice.go
- https://docs.zeusln.app/

### Focused verification and subsequent acceptance

The WP2c.1 verification script ran successfully with `--local`
(`../wp2c1-local.CJ6hXr.log`): 9/9 targeted Python tests, 10 frontend AMP
payment scenarios including the real translation/error parser, seven inline
admin JavaScript syntax checks, 1,343 translation keys in five languages,
and 2/2 targeted PWA checks. Signed synthetic invoices cover the expiry
boundary, expiry after confirmation, invalid signature/network/amount,
missing variable amount, conflicting feature flags and self destination;
rejected attempts are not dispatched or journaled. Notification regressions
check the existing AMP payload, ordinary/BOLT12/Phoenixd events and durable
deduplication. No full WP2c regression was repeated.

At implementation time, the Docker Desktop API was still inaccessible in
the agent session. The `../verify-wp2c1.sh` script preserves the signed
checkpoint, read-only source mounts, isolated temporary data, original
release digest and network-none policy; Node checks run on the host.
`../restart-wp2c-test-instances.sh` checks pay revision 99 and the new
localized error, retaining its earlier container, volume, network, mount
and backup checks. Shell syntax and embedded Python syntax passed.
The maintainer subsequently completed the targeted release-image run and
both restarts successfully (section 11). The following commands are
retained as the previously used procedure, not a request for another run.

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp2c1.sh"
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/restart-wp2c-test-instances.sh" --check
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/restart-wp2c-test-instances.sh"
```

Run the restart commands only after the release check succeeds. Then paste
an expired, otherwise valid AMP invoice into the existing pay dialog and
verify the specific translated error without submitting a payment. Verify
the updated asset revision through the tunnel, the unchanged earlier
2/12/21-sat settlements following restart, and no duplicate notification
or history entry. Existing Companion notifications retain their generic
classification until a separately approved Android change. Real payment
tests require separate authorization. The previously unverified Phoenix Wallet Android behavior and WP2a
unresolved Pending entries stay open; final practical restart acceptance
has now passed (section 11). WP2d and NIP-39 remain out of scope. No builds,
commits, pushes, tags, releases or agent-initiated live payments were made.


## 11. Final acceptance – 2026-12-28

Status: **ACCEPTED (WP2c and WP2c.1)**.

Both existing release-verification logs were read and their successful
completion summaries independently checked during checkpoint preparation:

| Verification | WP2c | WP2c.1 |
| --- | --- | --- |
| Original-release-image Python tests | 41/41 | 9/9 |
| PWA checks | 4/4 | 2/2 (targeted) |
| Host JavaScript syntax | 7/7 | 7/7 |
| Host UI checks | Notification lifecycle passed | AMP payment scenarios 10/10 |
| Translation coverage (five languages) | 1,342 keys | 1,343 keys |
| Maintainer practical acceptance | 9/9 | 5/5 |

Local evidence, retained outside the Git worktree:

- `../wp2c-release.81JYri.log`: all WP2c release-runtime and host UI checks passed.
- `../wp2c1-release.J73jsg.log`: all WP2c.1 release-runtime and host UI checks passed.

The existing logs contain non-fatal dependency deprecation warnings;
all required checks report success. No tests were repeated during final
checkpoint preparation.

### Maintainer-confirmed practical results

- Successful historical AMP backfill, including the native AMP invoice
  already paid with ZEUS during WP2b.
- Repeated outgoing payments of a reusable ZEUS AMP invoice succeeded.
- Incoming variable AMP settlements of 2, 12 and 21 sats were recorded
  separately, with correct amounts, settlement attribution and LND backend.
- History, historical Fiat equivalents and CSV exports are correct.
- App and Android Companion notifications worked using the existing
  notification architecture and compatible Companion payload.
- Both existing acceptance containers restarted successfully, with
  container IDs, images, data volumes, ports, networks and environment
  unchanged. No duplicate history entries or renewed notifications
  were observed after restart. The previously outstanding practical
  restart requirement is fulfilled.
- Ordinary amountless BOLT11 history entries with the prior zero-sat
  defect were corrected using the actual paid amount; the scoped
  ordinary BOLT11 and Phoenixd regression results remain valid.
- Otherwise valid expired AMP invoices now show the specific expiry
  error; the existing validation, journal and dispatch protection
  remain unchanged.
- Public tunnel-domain cache updating worked with the new pay catalog
  revision 99 and notification asset revision v0.4.5-8.

These practical results and infrastructure identity checks are the
maintainer's acceptance confirmations; the agent did not independently
replay live payments, query the acceptance containers or restart them
during checkpoint preparation.

### Remaining limitations and separately planned work

These do not constitute unfinished WP2c acceptance:

- Explicit AMP notification classification/title in Android Companion
  requires a small localized Android adjustment, not a protocol change:
  payload v1 already includes `method=amp`. Android Companion 1.2.3 is a
  possible separate release component, not yet implemented or committed.
- Companion payload v1 transports whole sats, not exact millisatoshi
  amounts. Exact msat remains available for AMP history, Fiat and CSV;
  any fractional-sat Companion protocol/Android change is separate.
- External notifications cannot be guaranteed exactly once across a
  remote-acceptance/local-acknowledgement interruption. The stable event
  identity, transactional history/outbox insertion and existing retry/
  deduplication semantics remain in place. The normal verified container
  restart produced no renewed notifications.
- Historical scan performance on very large invoice histories remains
  an observation point: rotating pagination is bounded per cycle and
  an old reusable parent may take a full scan rotation to be revisited.
- Older unresolved outgoing Pending entries from WP2a remain a separate
  diagnostic item; no automatic deletion, clearance or payment retry.
- AMP compatibility of Phoenix Wallet Android remains unverified (a
  prior payment attempt failed; exact cause not established).
- The LND upstream limitations for AMP with BOLT11 blinded paths remain
  documented in section 10. Standard Route Hints and native LND routing
  continue to be used; no speculative routing or validation changes.

### Signed development checkpoint

The signed starting checkpoint is
`55915e797e0d0c91e8ae3c047de2e651a2def967` on
`feat/v0.4.6-wp1a`. The intended checkpoint contains exactly 25 files:
22 tracked modifications and three new files (AMP settlement backend,
focused AMP settlement tests and this report). The additional WP2c.1
changes include the expiry error mapping, translated frontend references
and affected AMP tests. The full diff and whitespace checks were reviewed;
the staging area was empty before preparation. Local scripts and release
logs in the parent work directory are not included. No unrelated changes,
runtime credentials, test databases, Android source or backups are staged.

Proposed signed commit subject:

`WP2c: Incoming AMP settlements, history and notifications`

WP2c and WP2c.1 are technically and practically fully accepted.
Checkpoint execution is left to the maintainer. Android Companion follow-up,
WP2d and NIP-39 remain untouched. No new builds, test reruns, commits, pushes,
tags or releases were performed during final preparation.
