# WP1f.2 – NWC relay reassignment UI

Baseline: signed `e7a7aa59f1c744906b71db0110c1fdfb80cf9944`, branch `feat/v0.4.6-wp1a`; initially clean worktree. WP1f.1, WP1f.1a and WP1f.1b are accepted. No change to their security backend is authorized.

## API contract finding – maintainer review

Historical WP1f.2 finding. The maintainer subsequently approved the implementation in WP1f.2a; see the addendum below for the current contract and pending release-runtime verification.

`GET /api/admin/nwc/connections` (`app/backend/app.py:16266`) returns stored records, URI, generation/replay cutoff and session expiry, but no per-pair activation/recovery status. The reassignment POST (`:16613`, `:16694–16709`) returns `changed`, `unchanged`, `store_failed`, `store_unconfirmed`, `store_unknown` or `runtime_pending` with `stored_state` and the actual stored connection when readable. Runtime uncertainty is process-local (`app/backend/nwc_runtime.py:39,2172–2181,2219–2240,2265–2267`). A GET cannot prove the last POST succeeded, especially after an interrupted response or page reload. A same-target POST with current revision is the explicit recovery path, not an automatic retry. A durable or read-only per-pair activation status would require a separately approved backend contract extension. This limitation has been raised with the maintainer; no backend changes are made here. The UI distinguishes stored configuration from confirmed activation and never treats generic relay diagnosis or a finished replay cutoff as proof of NWC connectivity.

## Implementation

- Existing Edit NWC panel contains a separate relay section outside the ordinary settings form. Current stored address, selected target source/address, public verification gate and existing diagnostic widget are independent of the settings draft. The integrated choice uses the currently advertised address, not the historical URI's capability path.
- All four directions go through the accepted POST endpoint with the current settings revision (the API names the request field `revision`). Only the selected connection's relay assignment and the revision returned from the server are merged into the UI cache; ordinary draft fields are untouched. Normal settings save still uses PATCH, with the updated revision.
- Explicit confirmation describes the unchanged identity, wallet backend, budget and payment history, the required client URI replacement, temporary downtime and the prohibition on blindly repeating uncertain payments. An in-flight operation rejects duplicate clicks. A stale revision requires an explicit reload; if ordinary settings have changed elsewhere, the existing draft stays visible but cannot be submitted until reopening the editor.
- The existing shared relay diagnosis is mounted for the chosen target. Public integrated targets require the existing public verification; private external targets stay configurable independently of their diagnosis.
- URI/QR use the authenticated response, with stale QR renders rejected by generation. Known uncertain results or conflicts suppress copy/QR for the affected pair, including list actions. No secret is written to browser storage or logs. Auto-lock clears the editor, URI, QR, and countdown; a late response cannot restore these contents.
- On successful change, the per-connection replay cutoff is presented using server HTTP Date when supplied, with monotonic elapsed time (local time fallback). Because the backend rejects events with timestamps <= cutoff, display waits until the next second. No hardcoded 61-second period. The timer stops on editor closure, wallet section collapse, expiry and lock; opening again reconstructs it from the stored cutoff. Neither expiry nor the generic diagnostic is a claim of NWC client connection.
- `changed` and `unchanged` are confirmed only for a valid successful matching API response. `store_failed` with confirmed previous assignment preserves that stored result. `store_unconfirmed`, `runtime_pending`, `store_unknown` and transport uncertainty are distinguished from success; a readable stored assignment is shown as such. Unknown outcomes require explicit reload before an explicit same-target recovery POST. No automatic replay, rollback, or payment action.
- After page reload, GET exposes the stored URI and cutoff, not a proof of activation. A changed-generation record without a confirmed response in the current page is explicitly marked as stored-only; a user may explicitly confirm the stored relay. In-session uncertain assignments remain unavailable for copying until confirmed. The existing GET cannot reconstruct prior uncertainty (including an interruption before the first generation change). Durable cross-reload activation confirmation is the open API-contract issue above, not silently implemented here.
- Five Pay translations are maintained in the canonical catalogs and deterministic generated asset. The existing admin HTML structure, responsive rows and QR helper are reused. No new dependencies, backend changes or persistent data structures.

## Targeted automated verification – 2026-12-27

Executed in the existing development worktree:

- `node app/tests/nwc_reassignment_ui.cjs` – passed. Deterministic isolated controller harness with synthetic responses, fake DOM and timer: four directions, independent POST/PATCH, revision propagation, unsaved draft, no-op, public verification gate, private target, changed/unchanged, store failure, unconfirmed/pending/unknown outcomes, explicit recovery, conflict and changed draft, cancellation, double click, QR and copy, server-date countdown and expiry, reopening, auto-lock during an in-flight response. No network or real payments.
- `python3 -m unittest app.tests.test_backend_ui.BackendUiTests.test_nwc_relay_reassignment_controller app.tests.test_backend_ui.BackendUiTests.test_nwc_backend_picker_and_submission_are_independent app.tests.test_pay_i18n` – 4/4 passed (includes the above controller test).
- `node app/tests/relay_diagnostics.cjs` – passed.
- `python3 scripts/build_i18n.py --check` – passed; Pay catalog 1289 keys in all five languages.
- `node --check app/assets/shared-tools.js` and `git diff --check` – passed.

Prior WP1f.1 backend tests were not repeated. The controller harness is not a native browser rendering test; the real UI layout, actual clipboard/camera/QR scan, live API and client reconnection remain manual acceptance items. No live NWC connection, payment, data volume or tunnel was modified.

## Manual acceptance

The existing 18049/18050 and 18051/18052 instances use the release image with the source worktree mounted read-only. The local operator script `../restart-wp1f2-test-instances.sh` is prepared from the already used guarded restart script with the signed WP1f.2 starting checkpoint. It validates both existing containers, image, ports, mount paths (including Docker Desktop /host_mnt), volumes and networks before restarting either; it does not recreate or reset anything. It has been syntax checked but not executed.

1. With an authorized, non-production NWC test pair, open Edit NWC and verify current vs target relay, diagnosis, confirmation and cancellation; set but do not save a changed name or limit.
2. Exercise each of the four relay directions; confirm that identity, backend, settings and history are retained. The draft must remain in the editor; save it separately and inspect the new revision behavior. Test a disabled pair and a same-target assignment.
3. Copy and scan only the updated URI. Replace the client configuration. Verify countdown, reopen and reload; other pairs remain available. Confirm that completed replay protection does not itself claim client connectivity. Do not retry an uncertain payment.
4. Cancel a confirmation, simulate revision conflict with a second authorized tab, verify explicit reload and draft handling. For a known uncertain operation, confirm the stored relay only after inspecting its actual state. No deliberately destructive production failure injection.
5. Exercise the public integrated verification requirement and external diagnosis, including a private external target with neutral diagnosis; review desktop and narrow viewport and all five languages. Trigger auto-lock, confirm QR/URI and editor are cleared, and unlock again.

Status: UI implemented and targeted automated tests passed; the API activation-status limitation is pending maintainer agreement and the practical acceptance is open. WP1f.3, AMP, NIP-39 and all subsequent work remain out of scope. No builds, commits, pushes or releases.

## WP1f.2a – NWC relay activation status (2026-12-27)

The maintainer approved the targeted API extension on top of the original
signed checkpoint and the eleven existing uncommitted WP1f.2 files. This
addendum supersedes the earlier "stored-only after reload" limitation and
describes the new state contract. The original implementation and test
history above is retained.

### Read-only contract

`GET /api/admin/nwc/connections` adds `relay_activation_status` to each
authorized connection record. The same field is added to the existing
reassignment POST's connection object, separate from the POST operation
outcome (`changed`, `unchanged`, `store_*`, `runtime_pending`).

| Value | Meaning | Presentation URI |
| --- | --- | --- |
| `configured` | Current stored binding is installed in a live, non-cancelling runtime task; any applicable integrated grants are confirmed. | Available |
| `pending` | Current runtime adoption or revocation is incomplete, not proven, or a concurrent transition prevents reliable confirmation. | Withheld |
| `recovery_required` | The pair is fenced by the existing unconfirmed-reassignment state; explicit recovery is required. | Withheld |
| `disabled` | Connection or its bound backend is intentionally unavailable, with no outstanding integrated capability grant for the pair. No active worker is required. | Available as stored configuration, not active connectivity |

The field is a point-in-time runtime configuration projection, **not**
a WebSocket/NWC client connection, remote relay reachability, payment
availability, or successful replay-window expiry. Generation zero is
treated identically to later generations. The existing POST outcome and
authorized stored-record contract are preserved; the GET's generated URI
is empty for uncertain states. The UI also blocks URI/QR presentation of
a POST result when its activation status is uncertain, irrespective of
whether that authorized response contains its historical URI field. No
additional secrets, policy frames, digests or access tokens are exposed.

### Evidence and concurrency

- `app/backend/nwc_runtime.py:relay_activation_statuses` reads the existing
  unconfirmed set, task group and exact binding (pair ID, both public keys,
  backend, relay generation, replay cutoff and complete relay assignment).
  It rejects missing, done or cancelling tasks, wrong relay-owner binding,
  and live stale worker bindings for the same pair. Backend eligibility
  uses the existing bound-backend resolver, independent of the selected
  wallet. A signer mismatch cannot be confirmed as configured.
- `app/backend/local_nwc_relay.py:confirmed_pair_grants` reads only already
  acknowledged policy evidence, bound to the current child process.
  It requires readiness, a matching process, no current policy exchange,
  and no unfinished revoked ingress session. The exact current pair
  digest is checked internally with the existing capability derivation.
  External assignments and disabled pairs require the absence of old
  integrated grants for that client. A shared-domain pair additionally
  requires matching configured ingress, bridge readiness and the
  acknowledged digest. No public probe, policy refresh, or child start is
  invoked by the projection. A fully stopped, drained child has no grants.
- A specific edge case was identified: on a cancelled pipe exchange, a
  subsequent unread ACK is not sufficient evidence for the UI, including
  on a separate-port relay without shared ingress. One **process-local,
  status-only** marker records this ambiguity until the next generation;
  it does not change policy exchange, dispatch, child restart or access
  behavior. If triggered, projection remains pending; the existing
  manual relay lifecycle controls are the recovery path if a same-target
  confirmation alone cannot remove that ambiguity. No new persistent
  state, security protocol, or automatic restart is introduced.
- GET reads the store and computes the projection synchronously on the
  application event loop, with no await or acquisition of the relay
  control, runtime, dispatch or policy locks. If a control/runtime/policy
  transition is observed, it fails conservatively to pending (this can
  temporarily include other pairs during a shared transition). A payment
  holding only the dispatch lock does not prevent status confirmation
  or delay the query. A concurrent transition may of course occur after
  the snapshot; this is not a continuous liveness guarantee.
- The existing GET used the budget summary's lazy ledger initialization,
  which could write an account or import legacy records. To make the
  entire successful listing read-only, `BudgetStore.read_summary` opens
  a SQLite query-only read transaction and reuses the established summary
  calculation. Existing account/binding validation and totals, including
  unresolved reservations and edited periods, remain intact. Newly
  created pairs without a ledger account receive their initial read-only
  view; no ledger row is created by GET. Existing startup initialization
  and payment/edit write paths remain unchanged. If the startup import
  marker is absent or stored ledger binding is invalid, report unavailable
  rather than silently initialize/reset data from GET. No new migration.
- Both existing Pay and NWC authorization checks remain; successful GET
  explicitly returns the existing no-store headers. The POST still uses
  its existing CSRF/authorization and lock order. No changes to the
  replay cutoff, subscriptions, key store, payment dispatch, reservation
  mutation, DNS/network behavior or persistent schemas.

### Frontend

The server result is authoritative on each GET (including reload, unlock,
normal refresh and manual recovery read). Local transport uncertainty is
not projected as success, nor can a previous local success override a
new pending server status. Missing/unrecognized status fails closed.
Known pending/recovery rows have no copy/QR actions; a selected pending
pair's global QR is cleared instead of silently substituting another
pair. Other cards retain their own actions. Disabled pairs have a neutral
status and a stored, not active, URI. The controller presents the status
in both the connection card and the existing edit panel. Explicit
same-target recovery and manual reload remain available; no automatic
POST retry or additional polling loop. A concurrent revision conflict
preserves the visible draft and requires a fresh read/reopen. Replay
countdown still derives solely from the persistent cutoff. All five Pay
catalogs and both admin/manager asset revision references are updated.

### WP1f.2a verification

Performed locally in the existing UI test environment:

- `python3 -m unittest app.tests.test_backend_ui.BackendUiTests.test_nwc_relay_reassignment_controller app.tests.test_backend_ui.BackendUiTests.test_nwc_backend_picker_and_submission_are_independent app.tests.test_pay_i18n`: **4/4 passed**. Updated controller harness executes the actual GET handling with synthetic responses; additionally checks generation-zero recovery, fresh server status superseding local success, pending successful POST, disabled pairing, reload/unlock, draft retention, existing other pair remains available, QR invalidation, no retry and missing status.
- `node app/tests/relay_diagnostics.cjs`: passed (unchanged diagnosis).
- `python3 scripts/build_i18n.py --check`: passed (1,293 Pay keys in all five languages).
- JavaScript syntax, Python AST syntax for modified backend and test modules, Bash syntax of the release verification script, and `git diff --check`: passed.

Prepared, **not yet executed** in the release runtime:

- Eleven new synthetic API/runtime tests in
  `app/tests/test_nwc_relay_activation.py` (current/old worker bindings,
  current child policy, interrupted ACK, shared ingress and undrained
  revocation, actual reassignment POST/GET, unconfirmed storage and
  runtime failure/recovery, disabled state, concurrent lock observation,
  auth/no-store, no ledger or activation side effects).
- Two new read-only ledger snapshot tests in `app/tests/test_nwc_budget.py`
  for matching existing totals with unresolved synthetic reservations and
  no lazy import/account materialization.
- One directly affected existing GET regression in
  `test_relay_manager.RelayManagerTests.test_auto_activation_serializes_first_and_later_pairs`.
- One extended actual child-process/pipe lifecycle regression in
  `test_local_nwc_relay.LocalRelayTests.test_child_restarts_and_stops_with_application` verifies acknowledged grants at readiness, restart and full stop using the existing synthetic child fixture, not a live relay.

The isolated verification command uses the unchanged v0.4.5.1 image ID,
network none, read-only worktree mounts and temporary /data and /tmp,
with no existing volume or container access:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1f2a.sh"
```

Docker image inspection was blocked by the local Docker socket permission
in this session. The script is syntax-checked; its 15 release tests still
require an operator run. No claim is made that the release-runtime tests
or practical NWC UI acceptance have passed. Both existing acceptance
instances and tunnel settings have been preserved. The already prepared
`../restart-wp1f2-test-instances.sh` remains suitable after successful
release verification. Add manual checks for reload/unlock while a pair
is configured, pending/recoverable, or disabled; verify the neutral
status, copy/QR protection and retained draft. No actual payments are
required by the automated tests.

WP1f.2a status: implemented; local targeted frontend checks passed;
release-runtime verification and practical acceptance pending.
No builds, commits, pushes, releases, data migrations, or changes to
WP1f.3, AMP, NIP-39 and subsequent work.

## WP1f.2c – Unified Save and hidden Auto-Lock countdown (2026-12-27)

Status: implemented; targeted local UI checks passed. Manual acceptance
and restart of the existing acceptance containers remain pending.

### Storage strategy

The existing PATCH settings endpoint and POST relay reassignment endpoint
have independent persistence boundaries and revision checks. No new backend
transaction, endpoint, dependency or rollback was introduced.

- Ordinary settings only: existing PATCH path; no relay POST.
- Relay only: existing confirmed POST path; no redundant PATCH.
- Neither changed: close the editor without a write.
- Both changed: validate the draft, explicitly confirm before either write,
  then POST the relay reassignment. Only after a confirmed target assignment
  and configured/disabled activation state, PATCH the settings with the
  revision returned by the POST. Read the resulting authoritative GET
  state before announcing combined success. The form remains open to
  expose the updated pairing and replay countdown.
- Cancel confirmation: no write, no discarded draft.
- Existing integrated addresses are explicitly retained by default; choosing
  the integrated target is deliberate, including when its advertised address
  has changed. Existing external URLs are editable directly.
- While saving, the normal fields, relay selectors and save/cancel actions
  are disabled. The same browser cannot start a second connection mutation
  during this operation. Server-side CAS remains authoritative across
  browsers. No uncertain request is automatically repeated.

This is **not atomic across both API calls**. If the relay is not confirmed,
the general settings are not written. Existing runtime-pending and unknown
relay outcome handling and explicit recovery remain in place. If the relay
is confirmed but PATCH fails, or the final read cannot establish the exact
stored state, the editor reports the partially confirmed outcome and
requires a reload of stored settings. The draft is retained. The read
distinguishes unchanged settings at the expected revision, the exact
requested settings at the next revision, and conflicting changes.
No older revision is blindly replayed, and no committed relay is rolled
back. An explicit subsequent Save only writes the still-different settings
when their stored state is known. A concurrent edit with a different revision
or settings requires reopening the editor. On unlock/reload the server
projection remains authoritative. URI/QR output is conservatively suppressed
while storage or activation remains uncertain.

A partial failure can leave the new relay in place with the previous
permissions/limits; this is surfaced instead of claiming combined success.
The connection-specific replay cutoff and payment safety backend remain
unchanged. The user must review the stored settings before proceeding.

### UX and Auto-Lock

The relay panel belongs to the existing edit form and has no separate
Change relay submit button. There is one Save button and Cancel at the
bottom; the existing diagnosis, explicit recovery, copy and QR controls
remain. The combined confirmation explains the sequential persistence and
client URI replacement, including the warning about uncertain payments.
All five Pay catalogs and generated translations were updated. The visible
Auto-Lock countdown and its display-only interval have been removed;
the existing deadline, expiration timeout, manual lock/unlock, lock icon
and sensitive-content clearing are unchanged. Replay countdown remains.

### WP1f.2c files

- app/assets/shared-tools.js
- app/frontend/admin/index.html
- app/frontend/public/index.html (asset cache revision)
- app/i18n/pay/{en,de,es,fr,pl}.json and app/assets/i18n/pay.js
- app/tests/nwc_reassignment_ui.cjs
- docs/wp1f2-nwc-relay-reassignment-ui.md

All previous uncommitted WP1f.2/2a work is retained; no backend changes
were made for WP1f.2c. The prior WP1f.2a release log
`../wp1f2a-release.Qe5oTa.log` records 15/15 passed.

### Targeted checks

- Actual controller in synthetic DOM/API harness: passed (four relay
  directions, general-only/relay-only/combined/no-op Save, confirmation
  cancellation, revision propagation, conflicting and lost PATCH responses,
  explicit read/recovery, replay, URI/QR, disabled/pending state, duplicate
  Save and Auto-Lock expiration with no display interval).
- Python targeted UI/i18n suite: 4/4 passed; includes the same controller
  harness (not four additional independent controller tests).
- Existing relay diagnostics JS check: passed.
- Generated translations: 1,298 Pay keys in each of five languages; check
  passed. JavaScript syntax, restart script Bash syntax and Git diff check
  passed. No backend regression, live payment, build, commit or push.

### Existing acceptance instances

Docker Desktop socket access in the coding session was denied. No container
was restarted here. Existing guarded restart script remains valid and checks
HEAD, branch, original release image, existing volume, network, ports and
read-only source mounts (including /host_mnt) before restarting either
container. It does not create containers or reset data.

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/restart-wp1f2-test-instances.sh"
```

Manual acceptance (no real payments required):

1. Open Wallet Manager on both existing environments (18049 and 18051),
   unlock NWC, open Edit. Verify one Save at the bottom, diagnosis and
   current/target distinction. Verify no visible Auto-Lock countdown.
2. Change only a name/limit and save; verify relay and URI unchanged.
   Open and save without changes. For an older integrated address verify
   the current address is retained unless explicitly selecting a new target.
3. On a suitable test connection, change relay and general settings together.
   Cancel confirmation once; no write, draft unchanged. Confirm and check
   the stored settings, updated URI/QR, client update notice and per-pair
   replay countdown. Do not retry any payment of uncertain status.
4. Verify a second Save during the operation is not possible. Test a stale
   draft from two browser tabs (no payment required); confirm no silent
   overwrite. If a partial outcome occurs, reload actual settings and
   explicitly save only the remaining draft; do not retry an uncertain POST.
5. Verify the lock icon and manual lock; let the existing auto-lock timeout
   expire without activity and verify that pairing data and open editor are
   cleared. Unlock again and verify the authoritative stored state.
6. Verify narrow layout and language switching. Keep both data volumes,
   public tunnels, DNS and release image unchanged.

No WP1f.3 or subsequent work was started.

## WP1f.2c.1 – Unified Save and inline public verification (2026-12-27)

Status: implemented; targeted local frontend tests passed. One synthetic
API/store test is prepared for the original release runtime; Docker Desktop
socket access was denied in the coding session. Manual acceptance pending.

### Combined Save diagnosis and correction

A successful relay POST can return HTTP 200, `status: changed/unchanged`,
`stored_state: target`, the new revision, and a still-pending
`relay_activation_status`. Previously `changeNwcRelay()` returned
`!relayUncertain(updated)`; the Save caller interpreted pending activation
as an unconfirmed storage operation and returned before issuing PATCH.
Once runtime status recovered, a second Save could store the retained
general-settings draft. This is a concrete reproducer of the reported
symptom; no browser network trace from the original manual incident was
available. No recreation of the form is needed or performed.

The stateful UI regression deliberately starts with a GET fixture containing
only the committed relay change and derives later GET data from the PATCH.
Restoring the old return condition in memory (without changing files)
reproduces the failure: actual calls `[POST]`, expected `[POST, PATCH]`.
With the correction, one Save invocation executes both calls and the draft's
name, permissions and limits are present at revision +2 in the synthetic
store. Both runtime-ready and runtime-pending final reads are exercised.

The independent settings PATCH is now gated by confirmed target persistence
(HTTP 200, changed/unchanged, matching target, exact expected revision and
known activation projection), not by runtime readiness. The immutable
form payload survives the POST; only its revision is replaced. An
authoritative GET checks the exact resulting settings and target. Pending
runtime still suppresses URI/QR and all combined-success feedback; a
localized message explicitly states both settings are stored but activation
remains pending. Non-success POST responses (including HTTP 503 runtime
failure, unknown or unconfirmed storage) still stop the procedure.
PATCH conflicts and partial failures still require explicit reconciliation.
No automatic retry, rollback, or cross-endpoint atomicity is claimed.

### Inline public access proof

The edit panel now exposes the existing localized "Check public connection"
button for the selected integrated public relay, including a retained
current integrated address. The latter is verified only if it matches the
saved public URL; otherwise the user is prompted to select the integrated
target explicitly. A legacy/different endpoint is never silently verified
as the retained address.

The button reuses `Bolt12RelayAccess.verifySaved` and its saved-address
revision check, existing WebSocket challenge, and authenticated probe/confirm
endpoints. A fresh server status read is required after proof, not an
optimistic browser flag. No alternate proof, server-directed network
diagnosis, NWC configuration write, or DNS operation is introduced.
Only the editor's public diagnostic link is suppressed; other screens
retain their existing behaviour. Public mode and a running relay are
required, as in Relay Manager. Failure is visible inline and retryable.

Save and target switching are blocked during proof; the draft remains in
the form. Manual lock, expiry or dialog destruction invalidate the proof
operation before any subsequent request, notably confirmation. An already
sent request cannot be recalled, but its result cannot repopulate a locked
editor. The shared bounded WebSocket helper still closes its socket on
completion or timeout; HTTP requests are bounded as well. No modification
to replay cutoff, Auto-Lock timeout, TLS or server proof checks.

### Targeted checks

- NWC controller harness: passed, including stateful one-click persistence,
  pending and configured final projection, exact revision, cancellation,
  partial failure, preserved fields, inline success/failure, retained
  endpoint mismatch and actual Auto-Lock callback during challenge.
- Shared relay diagnostics and RelayAccess JS checks: passed.
- Targeted Python UI/i18n tests: 4/4 passed (includes the controller harness).
- Five catalogs: 1,300 Pay keys per language; generated content, JS and
  Python syntax, preparation script syntax and Git diff check passed.
- New API/store regression calls the real POST and PATCH in the existing
  temporary encrypted-store fixture, defers worker attestation, checks
  persisted settings, revision and unaffected pair, then restores worker
  attestation. Not yet executed in the original image because Docker
  access is denied. No claim of actual release-runtime success.

Run just the new API regression in the unchanged release image:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1f2c1.sh"
```

For Docker Desktop, if needed, set
`BOLT12_PAY_BIND_ROOT=/host_mnt$HOME/Documents/Codex/2026-12-20/new-chat-3/work/v046-wp1a`
for this invocation. The script uses private temporary data, no network,
no existing test volumes, no image pull or build.

After the test, restart existing bind-mounted acceptance instances:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/restart-wp1f2-test-instances.sh"
```

Manual acceptance on both instances: edit name/limits and target relay,
click Save once, confirm once, verify all values after reopening. Do not
retry if the UI reports an uncertain state; inspect stored state first.
With unsaved general settings select an unverified integrated public
relay, click Check public connection in the editor, verify the result
and unchanged draft; Save only when intentionally ready. Repeat after
a failed proof and check lock/expiry behaviour. No new test instance or
volume reset is necessary.

Files added to the existing WP1f.2c change scope: shared diagnostic
component, its targeted JS test and the synthetic API/store regression in
`app/tests/test_nwc_relay_activation.py`. Existing controller, both HTML
asset references, five Pay catalogs, generated catalog and this report
updated. No production backend changes, commits, pushes or builds.

## Final WP1f.2 acceptance – 2026-12-27

Status: TECHNICALLY AND PRACTICALLY ACCEPTED by the maintainer.
This final acceptance supersedes the pending implementation/acceptance
statuses in the chronological reports; their original findings are retained.

- Relay reassignment UI and read-only runtime activation status accepted.
- External relay diagnosis investigation completed.
- Unified Save and inline public relay verification accepted. The initial
  sequential combined-save implementation was superseded by Atomic Unified
  Save (WP1f.2e), following the security review in WP1f.2d.
- Early Read Access, restart test correction and frontend cache
  invalidation accepted.
- Configurable NWC Auto-Lock accepted.
- NWC QR code correction accepted, including all four manual Amethyst
  acceptance checks reported by the maintainer.

Previously recorded local/UI results and existing release logs were
reviewed without rerunning tests. Selected confirmed release results:
WP1f.2a 15/15; WP1f.2c.1 API/store regression 1/1; WP1f.2e 26/26
(also 25/25 local and 5/5 manual acceptance reported by the maintainer);
WP1f.2f corrected restart-inclusive run 21/21; WP1f.2g 41/41 release
runtime cases plus both Node UI harnesses and 4/4 targeted PWA tests.
These are per-run results, not a count of mutually exclusive test cases.

Outstanding release notes and limitations remain explicitly open:
- Document retirement of the old NWC_SESSION_TTL environment override
  in release-facing documentation; the persisted inactivity preference
  replaces it, and PAY_UI_SESSION_TTL is unchanged.
- Align the pre-existing app/VERSION versus pwa-install.js version
  discrepancy as part of release preparation/WP6. The existing failing
  version-alignment assertion has not been weakened.
- Preserve the documented QR resolution limit for near-capacity URIs:
  24/25 independent decodes succeeded, with the single stress miss at
  280 physical pixels for the synthetic 2,028-byte URI. Larger and
  higher-density views passed; use the enlarged view as needed.
- WP1f.3 remains a separate, targeted real NWC payment acceptance step,
  not a new comprehensive NWC test campaign. Prior release gates and
  outstanding acceptance tasks remain unchanged.

No further feature implementation or test rerun is required for this
development checkpoint. No build, commit, push, tag or release was performed
as part of this final checkpoint review.

## Final WP1f.3 real-payment acceptance – 2026-12-27

Status: ACCEPTED (6/6), as reported by the maintainer.

- Integrated relay with LND.
- Relay reassignment from integrated to external.
- Relay reassignment from external to integrated.
- Phoenixd with the correct backend binding.
- Revocation of payment permission.
- Enforcement of the NWC budget.

WP1, including WP1f.3, is complete. These actual payments were performed
by the maintainer during acceptance, not rerun by this review. The
previously documented independent release tasks and limitations remain
open as recorded; no further NWC optimizations are planned in WP2a.
