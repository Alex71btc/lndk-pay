# WP1f.1 – Safe NWC relay reassignment

Status: implemented; targeted local and original-release runtime tests passed.
**33/33 release-runtime tests and all four same-wallet Alby protocol variants
passed on 2026-12-22.** Maintainer final approval and signed checkpoint remain
pending. No release claimed.

Baseline: signed commit `ca06591bf3f54b95071a21d185d681120e547ed1`
(branch `feat/v0.4.6-wp1a`). The existing two acceptance instances and their
volumes have not been changed.

## API and compatibility

`POST /api/admin/nwc/connections/{connection_id}/relay` is separate from the
existing settings PATCH. It requires the Pay session, NWC unlock and valid CSRF
token. The JSON body is strict and contains:

- `revision`: current integer `settings_revision` (0 on old records);
- `relay_source`: `external` or `integrated`;
- `relay_url`: exact target WS/WSS client base URL. For an integrated target,
  use the currently advertised address, not the pair capability path or the
  internal runtime port. Stale or unverified public targets are rejected.

All four requested directions are supported. External WS/LAN and WSS/Tailscale
targets remain configurable; basic URI syntax is validated without a network
probe. Userinfo, fragments, whitespace and known integrated endpoint authorities
are rejected as external targets. No change to public diagnostics, DNS
normalization, TLS, NWC subscription filter structure or the Khatru engine.
The existing public proof, shared-ingress issuance and integrated pair limit
apply. Legacy loopback remains supported within its original private scope;
a changed integrated-to-integrated legacy address is refused because that
mode cannot revoke individual capabilities. A disabled pairing stays disabled.
An enabled pairing explicitly moved to a disabled secured integrated relay uses
the existing start/readiness and enable-persistence mechanisms. A no-op does
not enable a disabled relay merely because its address is unchanged.

A successful response has HTTP 200, `ok: true`, `status: changed|unchanged`,
`stored_state: target`, and the authorized connection ID, revision, enabled
flag, relay metadata, generation, replay fence and updated URI. No-store
headers are set. These are configuration/runtime-scheduling results, **not**
proof that an external relay or its clients support NWC. No secrets or
capability tokens are printed by the new code. The returned URI includes the
original client secret by the existing authenticated pairing contract; it
must not be copied into logs, screenshots or public diagnostics.

## Lock ordering and atomicity

- Relay configuration/lifecycle and NWC create, edit, toggle, delete and
  reassignment serialize through the existing relay-control lock. Running
  maintenance that could rewrap the shared Nostr secret store excludes
  reassignment through the existing LND operation/maintenance gate; the latter
  does not require an active LND backend and does not change Phoenix ownership.
- Reassignment takes runtime then dispatch lock, matching the existing
  runtime scheduling order. This waits for active durable request handling,
  including any already-submitted wallet operation and response, to leave its
  critical section. No payment is cancelled or automatically resubmitted.
- Both affected transport groups are stopped under those locks, including their
  readers, inbox tasks and signed-reply retry tasks. The cancellation helper
  distinguishes child cancellation from cancellation of its caller; otherwise
  a worker being retired could continue into the held dispatch lock. Workers
  on unrelated relay URLs are not stopped. Where other pairs share an affected
  group, that group reconnects; queued event timestamps seed the existing
  subscription cursor so the reconnect can retrieve still-fresh queued
  requests if retained by that relay. This cannot guarantee retention or
  delivery by an external relay.
- Revalidate revision, authorization, signer and client key, current advertised
  address and proof after waiting. Replace only the selected record's relay
  fields under the raw JSON atomic writer (same-directory temporary file,
  flush/fsync, rename, directory fsync). No decryption/reencryption as part of
  the write, no new ID or key, no mutation of any budget or history tables.
  The existing toggle operation now also advances its settings revision and
  preserves the raw envelope so an intervening toggle invalidates a stale
  reassignment request. Existing NWC edit and creation semantics are preserved.
- Old integrated grants are withdrawn and new grants applied through the
  existing acknowledged relay policy refresh before scheduling the moved
  connection. Shared-domain eligibility is derived from the exact selected
  endpoint. Existing receipt and notification projections are unchanged.
  An already running relay is not restarted on a successful normal move.
  Failure to acknowledge access may require stopping that relay generation;
  the affected connection remains fenced when revocation is unconfirmed.
- The API transaction is shielded from HTTP requester cancellation. Session
  validity is rechecked before the store write and before returning the URI.

### Old requests, old credentials, and restart

The optional per-pair `relay_generation` defaults to 0 for existing
connections. A successful changed assignment increments it and the existing
settings revision. A stale worker snapshot must match the current persisted
pair binding (including generation) before any request claim or retry.
Stale group acknowledgements cannot acknowledge the new group's response.

The new pair also has a persisted `relay_accept_after` timestamp, set to the
cutover time plus the existing accepted clock skew (60 seconds) and never
reduced. An event must have a signed creation timestamp strictly after this
fence. This intentionally creates a conservative delay of up to about 61
seconds for an accurately synchronized client before it can form new usable
NIP-47 requests. This decision prevents replay of unclaimed requests that
could already have been valid, including future-skewed requests, at cutover.
It does not prove a signed event's actual creation time. The existing durable
request claims, payment hashes, budget reservations (including uncertain
payments) and history are retained. The timestamp is returned to the caller
for a future UI to communicate the wait; no UI is implemented here.

Pending signed replies for the moved pair are discarded only after a changed
assignment is observed or the outcome is uncertain; they are never transferred
to the new relay. Other pairs' pending replies remain. Wallet settlement and
history are not deleted by discarding a transport reply. A client should
reconnect with the updated URI and use fresh read requests for reconciliation,
not resubmit uncertain payments.

For secured integrated endpoints, the token derivation is generation-bound
only after a move. Unchanged generation-0 pairs retain their exact URI and
access digest. Both Nostr public keys, the client secret and the AES envelope
remain unchanged. A moved pair receives a new derived access token, so the
old capability is removed even when the new address points to the same
physical Khatru listener. The existing Go and shared-bridge policy revocation
mechanisms close sessions for the removed digest. A new integrated URI must
be installed manually in the NWC client; an external relay cannot be made
to delete its historical events.

### Failures

Revision conflict / invalid or unavailable target: reject before replacing
metadata (409 or 422; unavailable relay startup can return 503). If a
transient start was necessary and activation was not saved, restore the actual
persisted enable setting. A pre-rename write failure reports HTTP 503 with
`status: store_failed` and the previous stored assignment. If rename may have
occurred but acknowledgement/read-back fails, report `store_unconfirmed`
or `store_unknown`; never blindly restore, recreate or delete the pair.
Unconfirmed pairs are excluded from dispatch, scheduling and access projection
in the running process; retry first re-establishes directory durability and,
when necessary, relay-policy acknowledgement. An interrupted process recovers
the actual atomically persisted record and fence on startup, not a second
configuration or migration journal.

A post-store runtime error reports HTTP 503 `runtime_pending` and the
*actual* readable assignment (or an unknown stored state if it is unreadable).
Do not use the reported URI as a successful switch until the operation is
confirmed. Unaffected workers can be reconciled without the moved pair.
Retry the same target using the freshly read revision after restoring relay
readiness/proof; a retry of the stored target does not rotate the capability
or advance the fence again. If global relay activation failed after the pair
was durably assigned, the pair stays assigned and parked until the operator
enables the relay. Existing access policy and notification settings are not
silently rewritten. No rollback of payment submission or budget reservations.

## Targeted tests

New coverage: `app/tests/test_nwc_reassignment.py` (18 tests: three raw-store
tests and 15 API/runtime tests). Tests include all directions, encrypted
envelope/identity preservation, no-op/disabled behavior, revision conflicts,
Pay/NWC/CSRF gates, URI validation including loopback aliases, public proof,
private autoactivation, active dispatch drainage, requester cancellation,
child-task cancellation, permanent request claims, pending replies, stale
acknowledgements, uncertain write acknowledgement, budget reservations and
history across reopening the store, and unchanged worker/cursor preservation.

Updated targeted fixtures: `test_nwc_runtime.py` (matching reply groups) and
`test_nwc_key_bootstrap.py` (signed-request pair fields in the LND lifecycle
fixture). Existing targeted tests for NWC dispatch, replay, relay policy,
settings edit and runtime grouping are included. Added exactly one opt-in real
release Khatru/Uvicorn test in `test_shared_relay_runtime.py` for revocation of
the old digest at both direct and shared ingress while another device and
receipt/notification access views remain unaffected. No full resource/load
regression is repeated.

Actual local results (2026-12-22):

- Three raw-store tests, unmodified existing test Python: **3/3 passed**.
- Targeted local suite: **32/32 passed**. The first run exposed a synthetic
  shared-domain fixture using a deliberately non-public suffix; corrected
  the fixture to a public-shaped example.com name (no network access).
  The local venv lacks `argon2-cffi`; for this network-free, synthetic test
  suite only, a temporary in-process import shim made *all* password
  hashing/verification calls fail if invoked. Pay/NWC session validity was
  mocked by the existing fixture style, while CSRF and endpoint logic ran
  normally. This is not a native authentication/KDF test or an original
  release-image result. No shim or dependency change is included in the
  worktree. The subsequent changed URL-validation and failure-path tests
  also passed (1 and 3 targeted reruns, respectively, not extra unique tests).
- Python syntax and `git diff --check`: passed.
- Original release runtime: **33/33 passed** in 0.941 s, executed by the
  maintainer on 2026-12-22 using `../verify-wp1f1.sh` and the unchanged original
  v0.4.5.1 image (SHA-256
  `1e2810c8951b25f24fa0f9e1211d294789df7578a3c977cb84ce7ee56d7b01b9`).
  Log: `../wp1f1-release.3xw2Iq.log`. This includes the real Khatru/Uvicorn
  capability revocation test on both ingresses, as well as dispatch,
  persistence, budget, identity and access-policy tests. No Argon2 shim
  was used in the release-runtime run. The existing DSA and Uvicorn
  WebSocket deprecation warnings were non-failing; no dependency changes
  are introduced here.

Run locally:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1f1.sh"
```

If Docker Desktop reports the normal bind path missing, repeat only with:

```bash
BOLT12_PAY_BIND_ROOT="/host_mnt$HOME/Documents/Codex/2026-12-20/new-chat-3/work/v046-wp1a" \
  bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1f1.sh"
```

## Alby multiple-client protocol follow-up

WP1e.3a proved the combined filter with two different service keys was closed;
that is not yet a result for the application's normal single wallet-service
key. Added a bounded, opt-in anonymous probe
`app/tests/wp1f_alby_multi_filter_probe.py`: valid freshly generated synthetic
Nostr public keys, one common wallet public key, one client vs two clients in
a combined filter, two filters in one REQ, and two subscriptions. Only REQ,
no AUTH replies, no EVENT publication, no real identity or payment. Existing
public DNS validation, IP pinning, certificate verification and no-redirect
connection helper are used. It records EOSE, CLOSED, NOTICE, AUTH, timeouts
and terminal counts without remote event content, keys or tokens.

The initial agent-side attempt was blocked by DNS resolution. The maintainer
successfully executed the complete same-wallet probe on 2026-12-22
(log: `../wp1f1-alby.lIfMvf.log`):

| Variant | Observed frames | Terminal responses |
| --- | --- | --- |
| Single client | EOSE | 1/1 |
| Two clients, one wallet, combined filter | EOSE | 1/1 |
| Two filters in one REQ | EOSE | 1/1 |
| Two separate subscriptions | EOSE, EOSE | 2/2 |

The combined filter with multiple client authors and exactly one common wallet
service public key was accepted, unlike the previously tested combined filter
with two distinct wallet service keys in WP1e.3a. This establishes that Alby
accepted the application's ordinary same-wallet subscription shape in this
anonymous read-only test. EOSE is not end-to-end NWC payment or response
delivery verification; it neither proves the cause of the earlier Amethyst
behavior nor guarantees general client compatibility. No subscription
architecture change is justified by these findings.

Operator command using the existing local Python environment (no app startup):

```bash
(
set -euo pipefail
cd "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/v046-wp1a"
test "$(git rev-parse HEAD)" = ca06591bf3f54b95071a21d185d681120e547ed1
log="$(mktemp ../wp1f1-alby.XXXXXX.log)"
PYTHONPATH=app "$HOME/.venvs/bolt12-pay-tests/bin/python" \
  app/tests/wp1f_alby_multi_filter_probe.py 2>&1 | tee "$log"
printf 'Log: %s\n' "$log"
)
```

## WP1f.1a final review / WP1f.1b shared cursor and process restart

The maintainer accepted the original 33 release-runtime and four Alby probe
tests. The final source review verified the persistent generation, per-pair
replay fence, durable request and payment claims, and lock ordering. It also
found a distinct shared-subscription availability issue: the existing relay
loop advanced the shared `since` cursor using each received event's timestamp,
including events that the new persisted fence rejected. Even accepted events
may be up to 60 seconds ahead of the other pairs' clocks. A reconnect could
therefore omit a valid request from an unrelated pair on the same relay.

WP1f.1b keeps the original subscription start (including an existing queued
event resume cursor) across reconnects in the same worker. The actual `since`
is the greater of that start and `now - NWC_REQUEST_DEDUP_TTL_SECONDS` (24 h).
No event, accepted or rejected, is treated as a watermark for every pair.
The existing initial lookback of 30 seconds for a fresh worker and the
reassignment resume logic are unchanged. This is intentionally conservative:
a long-lived worker may receive more previously seen events after a reconnect,
but its replay window is bounded by the existing freshness horizon. The
persistent SQLite request claims and budget/payment deduplication are
unchanged. No independent per-pair subscriptions, relay-specific exceptions,
polling, new locks or new persistent settings are required. The kinds, authors,
wallet `#p`, and `since` fields in the Alby-tested combined REQ remain intact.

### Targeted regression and restart verification

- `test_nwc_reassignment.ReassignmentTests.test_shared_cursor_reconnect_preserves_other_pair_requests`:
  two actual persisted synthetic NWC pairs on one simulated relay; A moves
  away and back and is still fenced. The relay honors the application's real
  `since` filter. Tests the inclusive +60-second clock-skew boundary, rejects
  +61 seconds, reconnects after both a fenced event and an accepted future
  event, verifies normal B requests are delivered, and checks duplicate
  events against the actual SQLite claim journal.
- `test_nwc_runtime.NwcRuntimeTests.test_long_lived_group_reconnect_bounds_original_cursor_by_freshness`:
  advances the test clock across a long-lived worker's freshness horizon,
  verifying that reconnect does not request events older than that horizon.
- `test_nwc_reassignment_restart.ReassignmentRestartTests`: two opt-in
  isolated release-runtime cases. Each executes the real reassignment in a
  separate Python process with a synthetic encrypted NWC store, SQLite,
  real Khatru policy and loopback Uvicorn shared ingress. The first process
  exits via `os._exit` immediately after the durable store replacement
  (private-to-shared) or after the acknowledged policy update and before
  new worker activation (shared-to-private). A fresh interpreter reopens
  the same temporary store, recovers reservations, initializes the actual
  relay/access policy and calls the real runtime scheduler. Tests compare
  the saved binding, generation, replay fence, unchanged encrypted envelope,
  other connection, and budget/history/claim rows. They verify old tokens
  are denied at both ingress types and the new token is admitted exactly
  according to the stored assignment. The real request gate and budget
  reservation duplicate check are exercised after restart, with a stub
  wallet handler/transport and synthetic backend availability: no real
  backend calls or payment submission. The managed child must release its
  loopback ports before restart. This is a process-crash test, not a
  simulation of power loss, filesystem corruption, or an entire production
  application startup with unrelated network workers.

### Results (2026-12-22)

- Reproduced the cursor defect in the newly added test before changing
  production code: the expected original `now - 30` cursor instead moved
  to `now + 55` (+85 seconds); two ordinary requests for B were filtered out.
- After the correction: **9/9 targeted local tests passed**, including both
  cursor regressions and seven directly related existing tests. The same
  pre-existing local fail-closed Argon2 import shim described above was used
  for synthetic tests only; neither an authentication/KDF test nor an
  original-release result. No shim/dependency added to the repository.
- Python syntax, shell syntax and `git diff --check`: passed.
- The two actual process-crash/restart tests and the eleven-test release
  selection remain **pending execution in the original v0.4.5.1 image**.
  Docker daemon access in the agent session was denied; no substitute image,
  build, public network test or persistent test-instance changes were made.
  The original 33/33 and four Alby results remain accepted; no repetitions of
  the live protocol probes are required because the filter shape is unchanged.

Run the new focused release verification (11 tests, no live payments):

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1f1b.sh"
```

Only if Docker Desktop reports the normal bind path missing:

```bash
BOLT12_PAY_BIND_ROOT="/host_mnt$HOME/Documents/Codex/2026-12-20/new-chat-3/work/v046-wp1a" \
  bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1f1b.sh"
```

The script checks the exact original image ID and checkpoint, mounts the
development sources read-only, uses only temporary data, disables external
networking, and records the result in `../wp1f1b-release.*.log`. Both existing
acceptance instances and all their volumes are untouched. Final WP1f.1
acceptance and the signed checkpoint await these targeted release results.

## Scope and next steps

No UI, translations, Khatru/bridge redesign, legacy migration, changes to
existing live NWC connections or other work packages. No payments, builds,
commits or pushes. The public test tunnels and the two isolated data volumes
remain untouched. The release-runtime and same-wallet protocol logs have been
reviewed successfully. Final maintainer approval and a signed development
checkpoint are pending; practical client-facing relay reassignment is still
to be accepted with the subsequent UI work. WP1f.2 and WP1f.3 have not started.

## Final WP1f.1 acceptance – 2026-12-22

WP1f.1, WP1f.1a and WP1f.1b have been fully
technically accepted by the maintainer.

- WP1f.1 release runtime tests: 33/33 passed.
- WP1f.1b release runtime tests: 11/11 passed.
- Alby live protocol verification: 4/4 passed.
- Both actual process interruption and restart tests passed.
- Subscription cursor regression resolved and verified.
- Persistent relay generation and replay cutoff verified.
- Old integrated relay capabilities remain revoked after restart.
- Payment reservations and durable request deduplication preserved.
- No repeated payment submission.
- The connection-specific replay cutoff of approximately
  61 seconds has been accepted.
- Existing Alby-compatible subscription structure preserved.
- No UI changes, dependency changes or global data migration.
- Existing acceptance instances and data volumes preserved.

Acceptance logs:
- wp1f1-release.3xw2Iq.log
- wp1f1-alby.lIfMvf.log
- wp1f1b-release.yiPf4Y.log

Technical acceptance complete.
Ready for the signed WP1f.1 development checkpoint.
WP1f.2 and subsequent work packages remain out of scope.
