# WP2b – Native AMP invoice creation

Date: 2026-12-27. Branch: `feat/v0.4.6-wp1a`.
Signed base: `b7b58d4bc989d3c26a3a758ff3b56e276ca7ea08`.
The signature, branch, HEAD and clean initial worktree were verified.
WP1 and WP2a remain accepted; their reports and other worktrees are unchanged.

Status: WP2b and WP2b.1 technically and practically accepted (2026-12-28).
Ready for the signed development checkpoint. Incoming settlement accounting
and notifications remain deferred to WP2c. See the final acceptance below.

## Native LND capability and expiry

Sources:
- [Official Lightning Labs AddInvoice API](https://lightning.engineering/api-docs/api/lnd/lightning/add-invoice/):
  LND REST `POST /v1/invoices`, `is_amp`, `value`, `memo`,
  `expiry`, response `r_hash` and `payment_request`.
- [LND upstream issue #9463](https://github.com/lightningnetwork/lnd/issues/9463):
  open upstream report about already-paid recurring AMP invoices that
  may remain open despite expiration.
- The existing local upstream source at `~/bolt12-debug/lnd`, commit
  `2e6e61d30803408f4116209bc872cf61d4a0521c`, was inspected read-only.
  `lnrpc/lightning.proto` defines the parent AMP flag and per-set map.
  `rpcserver.go` passes `invoice.IsAmp` to native AddInvoice and uses
  the AMP invoice feature set; GetInfo reports the union of native
  feature sets. `lnrpc/invoicesrpc/addinvoice.go` defines
  DefaultAMPInvoiceExpiry = 30 days, enforces a one-year maximum and
  uses the native AMP feature vector. `feature/default_sets.go`
  contains AMP optional bit 31 and invoice-required bit 30.
  `invoices/invoice_expiry_watcher.go` and
  `invoices/update_invoice.go` show why canceling a parent with settled
  AMP HTLCs needs care. No universal expiry guarantee is made.
- The accepted WP2a report provides the v0.14+ reusable invoice
  compatibility baseline and numeric AMP feature recognition.

The existing authenticated Receive options API now returns
`amp_available` only when the selected LND backend is enabled and a
read-only GetInfo observation has a valid node identity, known network,
version >= 0.14 and advertised AMP bit 30 or 31. A missing version,
missing feature evidence, disabled backend or unsuccessful query
does not advertise support. Phoenixd is not probed for AMP.
Actual creation checks the same capability again, and the returned
signed invoice is independently verified. Mere version or feature
advertisement is not treated as proof of successful creation.

Explicit native invoices are separate from spontaneous AMP acceptance.
No automatic `accept-amp` setting or any LND configuration is changed.
No app-side AMP signing/cryptography is added; the existing BOLT11
signature verifier and numeric feature inspection are reused.

The 30-day default is retained, backed by the native source, not a
guaranteed server-side revocation date. Selectable durations are 1 hour,
1 day, 7 days, 30 days, 1 year. The API accepts a positive integer
number of seconds up to the LND maximum; it returns the signed invoice's
expiry timestamp, not a promise of absolute cessation of acceptance.
The UI warns that LND may continue accepting payments after expiry
following a previous settlement, consistent with the upstream issue.

## API, UI and safety (initial WP2b implementation)

The later WP2b.1 section supersedes the original amount constraints,
variable-amount UI and asset revisions described here.

Existing `POST /api/create-invoice` is extended additively with
`is_amp: true`, requiring explicitly selected `lnd-default`,
valid Pay authentication even when ordinary invoice creation has
historically been allowed without it, and existing CSRF checks.
No fallback to normal BOLT11 or another backend.

The AMP request requires an explicit positive whole-sat
`amount_sat` or explicit JSON null for a variable amount.
Invalid types, negative or zero amounts, values above the existing
monetary bound, invalid duration and invalid/overlong UTF-8 memo
are rejected. An omitted/null expiry means 30 days for AMP; it
continues to mean 3600 seconds for ordinary BOLT11. The ordinary
invoice path still requires a positive amount and sends the previous
payload. A native AMP request sends the existing AddInvoice fields
plus `is_amp: true`, with `value: "0"` only for requested AMP
variable amounts. The native response is checked for its valid
signature, AMP feature bits (not both mandatory and optional),
matching network, LND node public key, payment hash, payment secret,
exact amount or amountlessness, memo and expiry. A normal invoice,
mismatch or failed/unverified response is not exposed as an AMP
success. No automatic repeat if AddInvoice fails; the node may have
created an unused invoice even when its response could not be verified.

The Receive dialog in `app/assets/wallet.js` remains the only
management surface. Default BOLT11 remains ordinary. With confirmed
LND capability, an AMP checkbox reveals the variable-amount checkbox
and five durations. The selected mode controls the button label and
success heading. The existing text copy, QR, enlarged QR, backend
epoch guard and single-flight submission are reused. The controls
are disabled during invoice creation, and the response is rejected
if it does not explicitly identify AMP. A warning also explains that
incoming AMP payment history is deferred; remove that temporary
limitation notice when WP2c has been implemented and accepted.

All five Pay catalogs are updated. The generated Pay asset revision
is 96 in Admin, Relay Manager and Public; Wallet JS revision is 62 in
its sole Admin reference. The existing network-only service worker
is unchanged; its relevant revision regression includes both assets.

## Settlement boundary for WP2c

An AMP parent is not an individual incoming payment. Native AddInvoice
persists the parent on LND; WP2b deliberately does not create even a
pending local monetary transaction row for it. No zero-value settled
row or fabricated payment hash is generated.

The existing LND invoice-history upsert rejects AMP aggregate inputs
before converting or looking up/updating a transaction row. Positive
native AMP flags, per-set state, AMP HTLC evidence, numeric invoice
features, and the signed invoice feature fallback for older responses
with no feature map are recognized. The guard applies to the shared
LND sync/history upsert without modifying ordinary invoice behavior.
Existing historical rows are preserved untouched, including any
previously imported aggregate rows; this work neither reclassifies
nor deletes old payment information. No new ordinary settlement
notification, Fiat projection or payment history entry is produced
from an AMP parent in this path. There is no migration or extra
persistent invoice store; LND remains the source of truth for the
parent and its constituent sets.

WP2c must independently rescan the LND invoice history, including
older skipped parent records, not rely on the current ordinary history
cursor. Use backend/node identity and Set-ID with verified native
per-set settlement status, amount and settle time. Account separately
for multiple payments, preserve old data and ensure idempotent restart,
Fiat, CSV and notifications. Until then, do not interpret a parent
as a proof of payment, and do not initiate real incoming AMP payments
for acceptance of WP2b alone. Older unresolved outgoing Pending
entries remain the separate WP2a diagnostic item. No automatic
reconciliation or release of uncertain payment evidence.

## Targeted tests and operational preparation

The original WP2b local runner `../verify-wp2b.sh --local` passed, log
`../wp2b-local.WFQDtJ.log`:
- 16/16 Python tests (nine new AMP receive tests, seven directly
  affected invoice/receive/backend regressions). The tests use signed
  synthetic invoices, actual isolated SQLite, mock native transport,
  authorization/CSRF, fixed and variable amounts, exact duration,
  malformed or non-AMP responses, identity/hash mismatch, unsupported
  feature/version/backend, unchanged ordinary wire behavior and
  absence of aggregate history/notification effects.
- New AMP Receive production JS scenario passed: ordinary default,
  fixed and variable AMP, duration, copy and enlarged QR,
  duplicate-submit protection, rejected non-AMP result and Phoenixd
  exclusion. Four existing Receive UI scenarios also passed:
  receive-methods, receive-creation-stale, receive-offer-qr, receive-stale.
- 4/4 PWA tests. Generated catalog check: 1,338 keys × five languages.
- JS and shell syntax, embedded Python restart-script syntax and Git
  whitespace checks passed.

No actual wallet RPC creation or payment was initiated during automated
verification. At implementation time, Docker Desktop socket access was
denied in the development session; the maintainer subsequently ran the
release verification successfully (see final acceptance).

The release runner, based on the already proven WP2a runner, keeps the
original image ID, network disabled, disposable temporary data,
read-only source mounts and host-only Node tests. The restart runner
retains the original container/volume/network/backup checks and shared
locks, changes the expected signed HEAD to WP2b's starting point,
and verifies the new backend source and both asset revisions. It
does not recreate containers or reset volumes. The maintainer subsequently
confirmed that both existing instances were successfully updated.

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp2b.sh"
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/restart-wp2b-test-instances.sh" --check
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/restart-wp2b-test-instances.sh"
```

If Docker Desktop requires the known alternate bind path, set
`BOLT12_PAY_BIND_ROOT="/host_mnt$HOME/Documents/Codex/2026-12-20/new-chat-3/work/v046-wp1a"`
for the verification command. The restart preflight recognizes the
existing native and /host_mnt mount paths.

Manual WP2b acceptance: select LND and Receive > BOLT11. Verify
ordinary default, enable AMP, create a fixed invoice and a variable
invoice, check description, selected expiry, raw invoice copy and
QR/zoom, and verify the feature bits using the receiving LND's own
decode operation or a compatible wallet without sending. Confirm
no false history/payment notification, and switch to Phoenixd to
check that AMP is hidden. Test short and long selectable durations,
including 30-day default. Reserve real incoming repeat payments and
individual history/Fiat/CSV acceptance for WP2c.

Repository files: `app/backend/amp_invoices.py`, `app/backend/app.py`,
`app/backend/wallet.py`, `app/assets/wallet.js`, generated
`app/assets/i18n/pay.js`, five `app/i18n/pay/*.json` files, Admin
index and relay HTML, public index HTML, new
`app/tests/test_amp_invoice_creation.py`, existing
`app/tests/test_rc13_wallet.py`, `app/tests/wallet_ui.cjs`,
`tests/test_pwa_handoff_assets.py` and this report. Operational
scripts and logs are outside the Git worktree.

No NWC, LNURL, Zap, public receiving or LNDK functionality
expanded. No changes to outgoing AMP journal logic, no new dependencies,
actual payments, data deletion, migration, full regression, builds,
commit, push or release. WP2c, WP2d and NIP-39 remain unstarted.

## WP2b.1 – Consistent amountless invoice creation (2026-12-28)

The original WP2b release verification was confirmed successful in
`../wp2b-release.GEBV2F.log` (16 Python tests, five UI scenarios,
five-language catalog and four PWA tests). The maintainer confirmed
that both acceptance instances were updated. Practical testing found
the prior ordinary amount restriction and the visible empty AMP amount
field.

### Native semantics and implementation

The signed starting commit b7b58d4bc989d3c26a3a758ff3b56e276ca7ea08
already used `CreateInvoiceRequest.amount_sat: int = Field(ge=1)`;
the original Receive field also required a positive amount. This was
not introduced by AMP. Both native backends support ordinary amountless
invoices:

- LND local upstream 2e6e61d30803408f4116209bc872cf61d4a0521c,
  `lnrpc/invoicesrpc/addinvoice.go` (AddInvoice): the amount is only
  encoded if the millisatoshi value is positive. REST sends
  `value: "0"` for amountless invoices. Reference:
  https://lightning.engineering/api-docs/api/lnd/lightning/add-invoice/
- Phoenixd local upstream 75ae285dd41833f58f409990635e84f2607c1a6e,
  `src/commonMain/kotlin/fr/acinq/phoenixd/Api.kt` (createinvoice):
  optional amountSat is converted to a nullable millisatoshi amount
  passed to peer.createInvoice. Omit the form field rather than
  passing a numeric zero or empty string.

The existing API now requires explicit JSON null or an integer zero
for amountless creation, or a positive integer no greater than
MAX_MONEY. Missing values, booleans, numeric strings, fractional
numbers, negatives and out-of-range values are rejected before
dispatch. This intentionally tightens the old ordinary API's implicit
numeric coercion. Empty text is normalized only in the Receive form.
Existing backend selection, authorization and CSRF checks are reused.
Returned ordinary amountless invoices are decoded, signature-checked
and matched against the native payment hash; fixed or AMP responses
are refused in that path. Native backend-specific amount limits still
apply (including LND's upstream invoice cap). AMP verification and
expiry behavior remain unchanged; no alternative backend or invoice
type is selected on failure.

The shared Variable amount checkbox works with both invoice types;
it hides the whole amount field including its label. An empty field
or explicit zero also selects amountless creation and shows a hint
before submission. The amount control is now a text field with numeric
keyboard input, preserving malformed text instead of browser number
input sanitization into an empty value. Non-integer or invalid forms
are rejected rather than sent as null. The legacy fixed-only public
compatibility form keeps its scope, with an explicit positive safe
integer check to prevent non-finite numeric values becoming JSON null.
The existing expiry, QR, copy, backend isolation and busy guards remain.
Wallet JS revision 63 and generated Pay catalog revision 97 are
referenced consistently, with all five languages updated.

Ordinary newly created invoices have the existing unpaid pending
history row, with zero nominal amount for amountless creation, since
the SQLite column is non-nullable. AMP parents still produce no
history row. **Existing LND accounting limitation**: the unchanged
`_invoice_to_tx_history` currently reads the invoice face value
(`value`), even for a settled ordinary amountless invoice. Consequently
a real incoming amountless BOLT11 payment can still show zero in
history until that path is addressed. Phoenixd's existing history
projection already uses `receivedSat` for settled incoming invoices.
No settlement, payment notification, fiat or CSV logic has been
modified here; include the LND face-value regression in WP2c alongside
native AMP settlement accounting. No actual payments were performed by
the implementation or automated tests; see the later maintainer-reported
real-payment acceptance.

### Verification and acceptance

Local log `../wp2b-local.VYQWhL.log`: 22/22 targeted Python tests
with signed synthetic invoices, mock native transports and isolated
SQLite; all five Receive UI scenarios, four PWA checks, 1,339 keys
in all five languages, JS syntax and Git whitespace checks passed.
The expanded UI test exercises fixed, empty, zero and explicit variable
selection, changing between ordinary/AMP and LND/Phoenixd, invalid
inputs, before-submit amountless hint, hidden label/field, native
payload, QR/copy, expiry and duplicate submission. The initial local
fixture reused the same synthetic hash for a fixed and variable
Phoenixd invoice; separate test cases now avoid that impossible
native hash reuse. No production workaround was introduced.

Additional WP2b.1 files: `app/backend/phoenixd.py`,
`app/backend/lightning_backends.py`, `app/backend/bolt11_signatures.py`.
All WP2b changes retained. Existing release and restart scripts
updated in place. Docker Desktop access was denied during implementation;
the maintainer subsequently confirmed the release and practical acceptance
(see below). The planned checks covered the six invoice combinations
(LND ordinary and AMP, Phoenixd ordinary; fixed and variable), then
zero/blank/invalid values and the variable field visibility. No
builds, commits, pushes, data migration or WP2c implementation.


## Final WP2b / WP2b.1 acceptance – 2026-12-28

The maintainer confirms complete technical and practical acceptance of
WP2b (7/7 practical checks) and WP2b.1 (8/8 final practical checks).
Both existing isolated acceptance instances were successfully updated.

The existing release verification logs were inspected read-only at
checkpoint preparation:

- `../wp2b-release.GEBV2F.log`: original WP2b, 16/16 release-runtime
  Python tests, successful host UI checks, 4/4 PWA tests and 1,338
  translation keys in five languages; final success marker present.
- `../wp2b-release.RzsPk8.log`: final WP2b.1, 22/22 release-runtime
  Python tests, successful host UI checks, 4/4 PWA tests and 1,339
  translation keys in five languages; final success marker present.
- Both logs contain only non-fatal DSA deprecation warnings from the
  DNS/cryptography dependency at startup. No test failures are recorded.

The practical real-payment outcome is reported by the maintainer:
a natively created reusable AMP invoice was successfully paid with
ZEUS. The same invoice type could not be paid using Phoenix Wallet
Android; the precise cause is unverified. Do not infer a general
Phoenix Wallet or Phoenixd incompatibility from this single result.
Incoming AMP payments currently produce neither an in-app payment
notification nor an Android Companion notification. This missing
accounting/notification support is the known WP2c boundary, not a
claim that the underlying LND settlement failed. The checkpoint
review did not initiate or independently replay any real payment.

### Binding WP2c requirements (not implemented in WP2b)

- Reliably ingest individual **settled AMP sets** using native LND
  Set-ID and verified settlement evidence. Scope identity to the
  originating backend/node and Set-ID; never identify individual
  payments using only the reusable parent invoice hash.
- Record actual received amounts and individual settlement times,
  not the invoice face value or cumulative parent amount. Support
  multiple independent settlements of the same invoice.
- Correctly associate historical Fiat values and represent individual
  settlements, amounts and Fiat information in CSV exports.
- Integrate in-app and Android Companion payment notifications,
  reusing the existing notification architecture wherever possible.
- Prevent duplicate history entries and duplicate notifications
  across replay, repeated sync, restarts and overlapping processing.
  Preserve existing history and authoritative recovery evidence.
- Independently backfill AMP settlements that arose before WP2c,
  including parents skipped by the ordinary history cursor. The real
  ZEUS payment of the already-created AMP invoice is a mandatory
  practical backfill test case, without paying it again merely to
  reconstruct the original settlement. Verify the received amount,
  Set-ID identity, history, Fiat/CSV and notification deduplication
  under the established notification catch-up policy.
- Correct the existing LND ordinary amountless BOLT11 history defect:
  a settled invoice with face value zero must reflect the actual
  received amount, while an unpaid invoice must not be interpreted
  as a settled payment.
- Retain the older unresolved Pending entries from WP2a as an open
  diagnostic item. Preserve their original backend identity and
  recovery/deduplication evidence; no blind retry, status change,
  deletion or reservation release based on newer successful payments.
  Consult the outstanding diagnostic item in
  `docs/wp2a-amp-foundation-outgoing-payments.md`.

All WP2b and WP2b.1 work is ready for the shared signed checkpoint.
WP2c requirements are recorded only; no implementation, migration,
new payment, test rerun, build, commit, push, tag or release was
performed during checkpoint preparation.
