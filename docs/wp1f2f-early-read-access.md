# WP1f.2f — Early read access after NWC relay reassignment

Date: 2026-12-27
Status: **Implemented; targeted host tests passed; original-release runtime
and practical client acceptance pending.**

## Scope and baseline

Worktree: `work/v046-wp1a`, branch `feat/v0.4.6-wp1a`.
Signed HEAD: `e7a7aa59f1c744906b71db0110c1fdfb80cf9944`.
The signature was verified before changes and again at completion.
The existing uncommitted WP1f.2 implementation and the other worktree were
preserved. WP1f.2e was accepted by the maintainer (25/25 host, 26/26
release-runtime and 5/5 practical checks); those results were not repeated.
The design decision in `wp1f2d-security-architecture-review.md` governs
this narrowly scoped read exception.

## Timestamp and authorization rules

Let C be the connection's existing persisted `relay_accept_after`. The
reassignment code still stores at least T+60, where T is the integer server
time at the atomic write, and retains the greatest existing cutoff. There
is no change to atomic storage, relay generation, or other persistence.

| Request | Admission after a switch |
| --- | --- |
| `get_info`, `get_balance` (exact authenticated method, absent or empty object parameters, no additional top-level fields) | `created_at > max(0, C - NWC_REQUEST_CLOCK_SKEW_SECONDS)` with active confirmed binding, current permission, and all existing checks |
| `pay_invoice`, `make_invoice`, `lookup_invoice`, `list_transactions`, malformed, unknown or future methods | Existing `created_at > C` only |
| Unswitched connection | Original behavior |

The 60-second allowance and 24-hour freshness window are unchanged. Only a
connection with a positive stored relay generation can use the exception.
The normal authenticated wire verification remains mandatory: an NIP-47
kind 23194 event, correct signed event ID, valid Schnorr signature,
matching client/wallet pair and a fresh integer timestamp. The method is
read exclusively from the existing decrypted NIP-04 payload, never inferred
from relay metadata or a permission category. In the reduced timestamp
band, unapproved or malformed requests are ignored before claiming, replying
or executing any method. Only the exact classified method reaches the
dedicated two-method dispatch branch. No new method can inherit the exception
implicitly; for example `make_invoice` remains fenced even though it shares
the `get_info` permission. Ordinary dispatch beyond C retains the original
parser and handler behavior.

For synchronized clocks, the first eligible read timestamp is normally T+1,
and all other methods first qualify at T+61. With a previously inherited
higher C, the effective read floor remains conservative. This is a timestamp
fence, not an absolute wall-clock block. A request timestamp above C can be
admissible sooner in wall-clock time if the client clock is ahead within the
existing skew bound. A slow clock can delay reads and payments. No change to
freshness/skew semantics, subscription filters, cursors or queueing is
introduced.

**Intentionally accepted limitation:** a correctly signed, previously unseen
read event that was pre-signed with a future timestamp greater than the read
floor can be accepted following reassignment. The existing protocol does not
attest actual signing time or bind a request signature to the transport or
relay generation. This does not qualify as equivalent replay protection for
reads. The encrypted response is addressed only to the same currently
authorized client key. It may disclose current wallet capability information
and the current permitted NWC allowance (`get_balance` is the virtual
connection budget/max-payment balance, not the underlying wallet's complete
balance). The relay may observe response metadata. No payment, invoice
creation, history read or lookup is exempted. Exact empty/no-parameter reads
are intentionally required; a nonstandard client payload may have to wait for
the normal fence.

## Runtime confirmation and responses

The implementation is concentrated in `app/backend/nwc_runtime.py`:

- Lines 794–875: explicit read classification, binding/authorization policy
  and dedicated read dispatcher. The existing `relay_activation_statuses`
  projection (2249 ff.) must return `configured` for the *current* stored
  record. That includes active connection and backend, valid signer,
  current non-cancelling worker and its exact binding/generation, absence of
  old grants, confirmed Khatru process policy and appropriate shared-domain
  ingress. Unknown/unconfirmed storage or control/runtime transitions fail
  closed. No activation, additional policy update or recovery is initiated
  by this check.
- Lines 877–953: the existing dispatch lock, persistent binding comparison,
  SQLite FULL durable request claim, anti-duplicate handling and LND operation
  gate remain in place. The read policy is rechecked after the asynchronous
  claim and before dispatch. The existing LND reactivation timestamp fence
  and maintenance gate also apply to early reads and cached early responses.
  A claim is not removed if the current policy becomes uncertain after it
  has been committed; the same request is not executed again.
- Lines 379–573 and 1483–1547: existing response transport plus a strictly
  in-memory early-read policy marker (current relay binding, settings
  revision, exact method, request timestamp). A first publication or retry
  of such a response must still match the active authorized policy. If the
  connection is disabled, permission/revision changes, a grant/worker is
  missing, an old process owns the evidence, or runtime is uncertain, the
  early cached reply is suppressed; a stale duplicate cannot dispatch again.
  Previously submitted replies cannot be retracted. Existing non-early
  pending/history/payment response handling remains as before.
- The ordinary reassignment function (2389 ff.) and its cancellation of
  affected workers and clearing of that pair's pending responses are
  unchanged by WP1f.2f. A–B–A with the same keys cannot reuse an old worker
  binding or early reply marker. No global waiting lock or sleep is added;
  temporary control/runtime transitions may conservatively suppress a read,
  but other connections retain their previous dispatch behavior.

No new persistent state, storage migration or API field was needed. Startup
continues to read the actual saved generation and cutoff, recover the ledger,
start the worker and confirm integrated policy. Thus the same read floor is
reconstructed after restart. Request claims and payment reservations survive;
in-memory early responses do not. An already claimed request whose response
was lost may require a *new read request* from the client, not a resubmitted
payment. The protection of payment submission, uncertain reservations,
history and durable request/payment deduplication remains unchanged.

Resource bounds: no new connection, subscription, timer on the server,
persistent request cache or dependency. Only events in the reduced timestamp
band incur one extra authenticated decrypt/parse before the claim; events at
or below the read floor incur none, as do invalid wire events. Classification
uses the existing serialized dispatch, message-size and 32-event inbox bounds.
The existing pending-response limits remain. A targeted host fixture with 32
signed fenced requests each measured 9.5 ms outside and 13.7 ms inside the read
floor (4.2 ms incremental for this batch). No requests were claimed or
answered. This is a small local synthetic comparison including verification,
not a production throughput or network benchmark.

## UI

`app/assets/shared-tools.js` retains existing authoritative activation,
URI/QR protection, server-clock estimation, expiry and timer cleanup. The
visible second-by-second countdown is removed. During the phase an active
confirmed pairing shows a calm note that permitted wallet information and
balance may be accessible earlier while payments/other operations remain
restricted. Pending/unconfirmed and disabled connections have distinct
neutral messages. Existing URI/QR withholding for an uncertain assignment
remains; a confirmed active assignment can be copied/scanned immediately.
The timer updates the message automatically at expiry (with language noting
the synchronized-clock assumption); no new polling or network verification
is introduced. No proof of payment readiness or client connectivity is
claimed. Other connections are not marked restricted. The Auto-Lock timer,
activity detection, unlock and sensitive-data cleanup are unchanged.

All five pay-language source files and the generated pay bundle were updated
together (1,298 keys x 5 languages). Existing general/relay save, diagnostics,
inline public verification and layout are unchanged.

## Tests executed

Final host run with the existing Python virtual environment and temporary
isolated data root: **20/20 passed**, log
`../wp1f2f-local.QRINDO.log` (relative to worktree). Additional directly
affected history-response retry regression: **1/1 passed**, log
`../wp1f2f-history.ttS8Mm.log`. Total **21/21 distinct targeted host tests**.
No real wallet operations or live relay requests were made. Fixtures use
synthetic keys, real encryption/signature verification, the actual scheduler,
encrypted JSON store, SQLite request claims and budget store; backend
availability and websocket transport are simulated. Payment/invoice/history
handlers are spies in fence tests, not real wallet calls.

| Test coverage | Result |
| --- | --- |
| Nine new early-read runtime cases in `test_nwc_early_read.py` | 9/9; exact encrypted info/balance, retained consumption/reservation, all other methods fenced at C and normal dispatch above C, timestamp/skew/signature and payload boundaries, one decrypt in eligible band, current revocation/retry policy, missing binding/recovery/control/disabled backend and pair, actual process-generation projection and shared ingress/stale grants, A–B–A and unaffected pair, LND reactivation/maintenance, post-claim policy change |
| `test_nwc_early_read_restart.py` | 1/1; actual abrupt process exit after a successful early read, separate process reopens real stores; no early reply before worker scheduling, duplicate claim remains, new permitted read works in same phase, existing payment claim/reservation preserved and old payment event still fenced |
| Existing focused regressions | 10/10; pending responses and durable claims, shared cursor and stale ACK, signed/fresh wire events, duplicate response retry, claim-storage failure, current permission and signer behavior, unconfirmed rename recovery and bounded history retry |
| Existing controller UI harness extended for active/disabled/pending replay messages, URI availability, expiry, reopen and timer cleanup including Auto-Lock | 1/1 |
| Generated translations, JavaScript and Python syntax, shell syntax and `git diff --check` | Passed |

The real-process host test uses an inert external worker after actual runtime
scheduling; it is not evidence of live Khatru transport. A second new test in
`test_nwc_reassignment_restart.py`,
`test_early_read_restart_after_policy_ack_before_worker_activation`, is
prepared for the original release image. It uses real Khatru, shared/direct
capability admission and actual process interruption/restart around policy
ACK, then sends synthetic signed/encrypted events through the actual
dispatch during the restored fence. It checks read replies, unchanged
payment/history reservations and journal, revoked old capability and
blocked non-read methods. The existing earlier restart cases were not
changed by this work package. The new release-only case has been syntax
checked but could not be executed here.

**Release runtime pending (21 targeted cases planned):** access to the
Docker Desktop API at its local socket was denied in this environment.
No container or image was created, restarted or modified. The release
runner uses the existing unchanged v0.4.5.1 image ID
`sha256:1e2810c8951b25f24fa0f9e1211d294789df7578a3c977cb84ce7ee56d7b01b9`,
read-only development source mounts, isolated tmpfs data, no network,
no image pull or build. Host/UI checks were performed separately; no
release-runtime success is claimed.

## Files changed for WP1f.2f only

- `app/backend/nwc_runtime.py`
- `app/assets/shared-tools.js`, `app/assets/i18n/pay.js`
- `app/i18n/pay/{de,en,es,fr,pl}.json`
- `app/tests/nwc_reassignment_ui.cjs`
- `app/tests/test_nwc_early_read.py` (new)
- `app/tests/test_nwc_early_read_restart.py` (new)
- `app/tests/test_nwc_reassignment_restart.py` (one new release test case)
- `docs/wp1f2f-early-read-access.md` (this report)
- `../verify-wp1f2f.sh` (operator-local test runner, outside Git worktree)

All other WP1f.2 files and pre-existing untracked reports/tests stay in place.
No changes to the common packaging, atomic unified save implementation,
persistent NWC store, budgets, configuration, replay timestamp generation,
Khatru, shared relay, DNS or signer.

## Targeted release and manual acceptance

Run the prepared runner on the Ubuntu host (no new environment or build):

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1f2f.sh"
```

If Docker Desktop requires the known `/host_mnt` variant, explicitly set
`BOLT12_PAY_BIND_ROOT` to
`/host_mnt$HOME/Documents/Codex/2026-12-20/new-chat-3/work/v046-wp1a`
when invoking the same command. The runner validates branch, checkpoint,
signature, diff and image ID; the created test log is outside the worktree.

After the release tests pass, reuse the existing guarded instance restart
script that only restarts the two accepted bind-mounted containers:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/restart-wp1f2-test-instances.sh"
```

Existing data and public domains remain; no reset, recreation, additional
instance, ports or tunnel changes. Bestandsinstallation: localhost:18049
(relay 18050), Fresh: localhost:18051 (relay 18052).

1. In either isolated instance choose a test NWC connection with permitted
   `get_info` and `get_balance` (prefer a read-only test connection). Save
   a relay change, verify the confirmed runtime status, then immediately
   copy/scan the new URI. Check that the quiet limited-operation hint appears
   without a ticking countdown.
2. In Amethyst replace the old pairing with the new URI. Check wallet
   information and available NWC allowance as soon as the client sends new
   read requests. A client with a slow clock or unusual request shape may
   need to wait/retry a read. Repeat with Alby Extension if available.
3. Check that the hint changes automatically after the timestamp phase
   passes, including after closing/reopening or reloading the dialog.
   The expiry state is not a successful client connection indicator.
4. Verify a disabled/test pair and a read-permission-restricted pairing:
   neither should be advertised as fully active. Check another existing
   connection is unaffected. Verify auto-lock still removes sensitive
   material; reload/unlock restores only the authorized current pairing.
5. Where appropriate, restart the existing acceptance instance during the
   phase using the same guarded script and verify the persisted cutoff and
   subsequent newly authorized reads. The targeted synthetic runtime tests,
   not real payments, are the proof of unchanged payment/invoice/history
   fencing. Do not retry an uncertain payment or make a real payment for
   this work package.

The application must still pass the original-release focused suite and
practical client acceptance before WP1f.2f is recorded as fully accepted.
WP1f.3, AMP, NIP-39 and all subsequent work remain untouched.
No build, commit, push or release performed.

## WP1f.2f.2 — Frontend cache invalidation (2026-12-27)

Status: **Implemented; targeted reference/PWA checks passed; new tunnel
asset bytes verified; direct local HTTP comparison and browser acceptance
pending.**

The maintainer observed that the local UI already displayed the new quiet
replay hint, but the tunnel still displayed the old countdown. The old
actually embedded URLs `/assets/shared-tools.js?rev=16` and
`/assets/i18n/pay.js?v=0.4.5&rev=91` were served from Cloudflare cache
(HIT, Age 5172, max-age=14400), while the unversioned paths served current
files. This is a stale HTTP cache key, not a replay/runtime failure.
Asset revisions are explicit HTML values; the shared JS edits and
deterministic i18n generator do not update these numbers. Earlier WP1f.2
changes had already advanced revisions but the subsequent in-place
WP1f.2f changes reused the same keys. The Relay Manager also still loaded
the older Pay catalog revision 87.

Corrections, without changing application version or asset content:

| Asset | Old revision | New revision | Consumers |
| --- | --- | --- | --- |
| `shared-tools.js` | 16 | 17 | Admin/Pay, Public/Console |
| `i18n/pay.js?v=0.4.5` | 91; Relay Manager 87 | 92 | Admin/Pay, Public/Console, Relay Manager |

The only application source changes in this correction are the five
script-reference replacements in `app/frontend/admin/index.html`,
`app/frontend/public/index.html`, and `app/frontend/admin/relay.html`.
The original runtime, replay, payment, Auto-Lock and asset bytes remain
unchanged. No PWA service worker or registration code has been modified.

### Targeted verification

Four focused tests passed: shared wallet asset reference consistency,
network-only service worker, selective legacy CacheStorage cleanup and
query preservation, and service-worker registration/route cache headers.
The JS sources and worker/controller passed `node --check`; the generated
Pay catalog check passed (1298 keys x five languages); shell syntax and
`git diff --check` passed. The added consistency test guards all consumers
against divergent revisions and the known stale URLs; it does not pretend
to detect every future unchanged revision when all consumers agree.

One additional existing PWA test,
`test_both_install_buttons_use_the_shared_state_controller`, fails at the
pre-existing version comparison: `app/VERSION` is 0.4.5.1, while the
HTML references to `pwa-install.js` use `v=0.4.5`. Verified that both
values are already present at signed HEAD
`e7a7aa59f1c744906b71db0110c1fdfb80cf9944`. This is not a regression
introduced by the correction; the test was not weakened and the
unrelated application-version alignment remains for the release
preparation/WP6. The four targeted tests above pass independently.

The public service worker is already network-only, deletes only
historical application caches at activation, and is registered with
`updateViaCache: "none"`. No cache namespace or cache storage strategy
needed changing.

Direct read-only HTTP queries against the existing tunnel on 2026-12-27
returned the following results at the exact new URLs, without a new
cache-buster or purge:

| Exact URL | HTTP / Cloudflare status | SHA256 matches worktree |
| --- | --- | --- |
| `/assets/shared-tools.js?rev=17` | 200 / MISS | `4ccf111b5492d949c1a77685df482c86b2b3e3d287761b5aa30f1588052e6fff` |
| `/assets/i18n/pay.js?v=0.4.5&rev=92` | 200 / MISS | `9143f696bcd223eb261360e3229fca2edd167f7716b18346ea23ea14f6150426` |
| `/service-worker.js` | 200 / BYPASS; no-store, no-cache, must-revalidate, max-age=0 | `fd5f41f543fbd323bc6c3cb41372afabb7860dbb04e8a7c71f0eae78a5654c31` |

Both new JS responses retained the existing max-age=14400; the new cache
keys were sufficient. Direct localhost HTTP access on port 18049 failed
from this execution environment (connection refused), so the complete
local-origin-to-tunnel comparison and interactive authenticated browser
check remain pending. The tunnel-to-worktree byte equality is directly
verified; no claim of manual UI acceptance is made.

The operator-local `../verify-wp1f2f2-cache.sh` reads the actual
consistent URLs from the HTML and compares the SHA256 of each HTTP
response (200 required) with the corresponding Worktree-file SHA256.
It reports relevant cache headers and exits nonzero for any missing or
different response. Run on the operator's Ubuntu host:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1f2f2-cache.sh"
```

The existing frontend/asset directory bind mounts should expose these
HTML-only changes on the next normal page load; no container restart is
needed for this correction. Open the tunnel's authenticated /app or /pay,
reload normally and confirm the new quiet replay hint and script URLs.
Relay Manager should use the same Pay catalog revision. Do not manually
clear Cloudflare cache. The operator can optionally pass the existing
Fresh localhost and tunnel origins to the same script.

The durable future-release checklist is documented in
`docs/i18n-architecture.md` (compare with the last actually served
state, increment every changed asset's revision consistently, verify
exact versioned HTTP bytes before acceptance). No new cache architecture,
container build, commit, push or Cloudflare configuration change.
