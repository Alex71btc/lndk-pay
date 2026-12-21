# WP1e.1a – Shared domain relay prototype

Date: 2026-12-21. Status: implemented for isolated technical evaluation, **not accepted for production or WP1e.1b**. Base: signed development checkpoint `16c8e27f03a18eef6a240e25cb62af8775330c42`. WP1d.3's historical DNS decision is unchanged.

## Implementation and scope

Use the explicit, approved WebSocket base `/relay/ws` on the existing FastAPI/Uvicorn HTTP listener. The existing authenticated HTTP GET `/relay` remains the Relay Manager; `/relay/ws` is a protocol base, not an unrestricted relay or administration endpoint. Existing NWC URI construction appends `/nwc/<per-pair-capability>`; this **exact** WebSocket route is forwarded to `/nwc/<per-pair-capability>` on the existing secured Khatru client listener. The existing proof algorithm is reused at `/relay/ws/.well-known/bolt12-pay-relay-check`. The existing independent `/zap-receipts` and `/zap-notifications` view URLs retain their origin-root paths and require separate explicit prototype opt-ins. NIP-11 GET is allowed only on canonical authorized NWC and notification endpoints (bounded response); no generic HTTP forwarding, wildcard paths, administrative proxy, runtime port, bearer header, redirect, query or ambiguous encoded path. `/relay/ws` itself denies upgrades.

No new proxy process, Go changes, dependencies, packaging changes, UI, automatic WSS derivation, database migration, or synchronization. No changes to existing URI construction, pair identity, keys, backend bindings, budgets, payments, history, receipts, notification policy or external identity relay settings. The dedicated client port and private runtime port remain as before.

### Explicit experimental activation (not a user-facing configuration procedure)

- Default off; an existing public domain, public WSS selection, saved pairs, or an active relay does not activate the new ingress. Only isolated synthetic test configuration is authorized in WP1e.1a.
- `BOLT12_PAY_SHARED_RELAY_PROTOTYPE_URL` must be a canonical public DNS WSS address ending exactly in `/relay/ws` (implicit standard TLS port). In addition the existing stored public WSS must match it exactly and the saved public-address selection must explicitly be `true`. No inference from request host/forwarded headers. The existing browser proof remains required for creation with this URL; no TLS verification is weakened. The test harness uses the underlying proof transport over isolated loopback, not a real TLS or tunnel verification.
- The existing entrypoint enables a bounded Uvicorn WebSocket transport only for the experiment: websockets driver, 1 MiB maximum incoming message, queue 1, no compression, no access log. An internal launcher marker (`BOLT12_PAY_SHARED_RELAY_BOUNDED=1`) attests this mode; it is not an independent user option. Unsupported bindings, legacy loopback mode, missing/equal client and runtime ports, wrong/absent origin or uncertain policy refuse the bridge. The normal entrypoint remains unchanged in effect when the experiment is off. One Uvicorn worker is assumed (as in the existing entrypoint).
- A new, explicitly issued public integrated NWC pair receives `shared_relay_ingress: shared-domain-v1` in its existing pair record. The field is absent from pre-existing and newly created ordinary private/external pairs. Existing encrypted client secret storage is unchanged. An unmarked pair is never admitted on the shared ingress, **even if its existing stored URL matches the experimental URL or the caller possesses its valid capability**. There is no implicit promotion/reclassification, no URI change or migration. The old direct listener still receives its existing full policy. If a deployment already has another service/proxy rule on the new protocol path, do not relocate it without a separate conflict analysis; the bridge intentionally will not adopt old pairs.
- The bridge admits only a digest of a new pair capability from the enabled, signer/backend-validated current NWC projection, and only after the existing Go policy acknowledgement for that generation. The extra marker is stripped from the private Go wire frame. The existing Go client listener retains all key, signature, recipient, kind, event and subscription restrictions. Withdrawn grants are removed before a policy exchange; an uncertain exchange invalidates the bridge and, if interrupted while experimental mode is configured, stops the affected Go generation. Mode/address change, disable, restart, or supervisor failure close affected sessions. Existing proof must be obtained again for newly issued shared pairs after invalidation.
- `BOLT12_PAY_SHARED_RELAY_RECEIPTS=1` and `BOLT12_PAY_SHARED_RELAY_NOTIFICATIONS=1` are independent opt-ins, additionally requiring the corresponding acknowledged existing view policy. Neither enables the application-level policy, exposes private pairs nor changes recipient settings. Go still enforces the read-only receipt view and NIP-42 recipient authentication for notifications. Never use these flags on an operator volume before the release gate.

## Resource and security evaluation

The existing Go engine still owns the event store. Each admitted shared session uses two WebSocket connections in total and two asynchronous forwarding tasks in the existing application. No per-client thread, database read or external DNS/HTTP request is needed for NWC admission; only the fixed local address is dialled. Bound added admission to 16 simultaneous NWC sessions, one proof, four receipts and four notifications (25 maximum); Go retains its independent 28-client and four-runtime TCP capacity shared with direct clients. Admission rate is 40/s among eligible paths, with bounded local handshake, writes, response queue and closing timeouts, compression off. Invalid capability values do not dial the Go listener. Cancellation/close removes the reservation and does not replay frames. Go keeps its existing narrower receipt/notification, event, filter and rate caps. The bridge limit does not reserve a fixed number of client slots for direct traffic under every mixed-load condition; the independent Go runtime reservation is unchanged.

Application-level caps are **not** an Internet-scale DDoS guarantee. Uvicorn still accepts HTTP/TCP handshakes before route admission; upstream limits and native reverse-proxy behavior must be assessed separately. A slow or oversized message is bounded at the ASGI/Go protocol layers, but actual memory/latency headroom must be measured. On opt-in, Uvicorn access logging is disabled and Uvicorn/HTTP client log filters suppress protocol paths (including encoded variants); the local WS dial uses a silent logger. A capability URL remains a bearer secret; actual release Uvicorn logging and external proxy/tunnel logs must be independently verified not to record it. The bridge cannot control external operator logging, path rewriting, TLS termination or Cloudflare Access. No native StartOS/Umbrel/public proxy test was performed and no administrative routes are made public by the new forwarding code.

## Tests performed and pending

Local, network-free Python environment (existing venv, FastAPI/Uvicorn installed, websockets 12.0; temporary synthetic config, no real test volume): **13 passed**. Nine new tests cover canonical path/routing and admin separation, disabled/invalid modes, public vs old/unmarked private pair denial, acknowledgement gating, independent views and revocation, capacity, bidirectional mock transport without forwarding caller credentials, size limits/cleanup, log filtering, and persisted marker/unchanged URI and pure Go frame projection. Four existing targeted tests passed: wire policy, browser proof session/URL/lifetime, disabled supervisor, child restart/stop with mocked sockets. Python syntax, shell syntax and `git diff --check` passed. A separate local run also passed the nine new tests but hung at the first pre-existing HTTP management regression and was interrupted; do not count that regression as passed or as a confirmed application defect. The release-image suite includes the corresponding authenticated HTTP tests.

Docker sockets and AF_INET socket creation are denied in the current execution session. Consequently **no real WebSocket, Khatru release-binary, public WSS, real payment/receipt/notification, or resource result is claimed**. The pre-existing test instance and volumes were not stopped, mounted or modified. A reproducible local command is prepared at `../verify-wp1e1a.sh` (outside the worktree) to validate the exact locally available v0.4.5.1 image ID, overlay only the current source, and start an ephemeral read-only isolated container with fresh tmpfs and `--network none`. It does not pull/build or use any operator volume, external backend, host port, credentials, tunnel, or real funds. Run from the host with Docker access:

```sh
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1e1a.sh"
```

The opt-in integration test exercises actual signed synthetic NWC request/response transport (including wrong-pair signing key), independent direct client access, browser proof, authenticated admin route separation, NIP-11, stored own Zap receipts, foreign NIP-42 rejection and own encrypted notification replay, oversized messages, access revocation and child restart using the existing release Go binary and an actual loopback Uvicorn instance. Separate selected prior HTTP/policy/lifecycle regressions run in the same container. It prints Python + Go RSS (sampled peak and per-series change), aggregate CPU seconds and elapsed time for direct vs bridged 1/5/10/16 parallel sessions with repeated bounded REQ/EOSE/CLOSE traffic. The Python process includes the test clients; RSS deltas depend on warm-up and allocation reuse. These are comparative prototype measurements, not isolated production-server-only benchmarks or a sustained mixed-load capacity guarantee. The script has not run in this session; it may require test-harness correction if the actual release runtime differs.

## Acceptance gates before WP1e.1b

1. Run the above isolated release-image suites, analyse any discrepancies, and obtain actual resource data. Do not equate protocol-level synthetic events with live wallet spending or actual end-to-end NWC/Zap delivery.
2. Evaluate mixed direct+shared load/availability, hostile handshake/slow-client load, abrupt network loss, restart and sustained resource use; evaluate ARM64/low-memory devices if needed. Confirm there is no persistence mutation beyond explicit new-pair marking and no effect on existing private/legacy connections or external destination preferences.
3. Native controlled validation of actual WSS, browser proof, NIP-11 client behavior, NIP-42 and receipt/notification delivery, full log confidentiality and existing HTTP/auth routing on the intended platforms. A single existing public ingress should carry the selected routes without an additional tunnel rule if the actual platform permits it. Do not open a public path or use operator data without explicit authorization. A proxy that cannot preserve a safe route or suppress capability logs is not a supported shared-ingress mode.
4. Review the measured security/resource trade-off and decide whether to proceed with shared-domain UX, automatic WSS derivation and setup integration in WP1e.1b. Thresholds for acceptable resource overhead remain subject to that joint evaluation; no invented numeric performance claims.

## Files

- `app/backend/shared_relay.py`, `app/backend/local_nwc_relay.py`, `app/backend/nwc_runtime.py`, `app/backend/nwc.py`, `app/backend/app.py`, `app/entrypoint.sh`: bridge, admission, lifecycle and opt-in launcher.
- `app/tests/test_shared_relay.py`, `app/tests/test_shared_relay_runtime.py`: isolated network-free and prepared real release runtime tests.
- `docs/wp1e1-relay-integration-design.md`: approved exact path; this report records the prototype. WP1d.3 remains unmodified.
- Local-only `../verify-wp1e1a.sh`: prepared isolated release runtime and measurement command.

No builds, commits, pushes, public DNS/tunnel changes or actual volume changes. WP1e.2, WP1e.3 and WP1f not started.

## WP1e.1a.1 – Stabilization, 2026-12-21

**Status: targeted stabilization implemented and locally verified; repeat release-runtime acceptance still pending.** The previous report's runtime limitation was the status before the operator's first release run.

### Original release-runtime run

The operator executed `../verify-wp1e1a.sh` in the unchanged v0.4.5.1 image (`sha256:1e2810c8951b25f24fa0f9e1211d294789df7578a3c977cb84ce7ee56d7b01b9`). Original local-only log: `../wp1e1a-release.wMhnF8.log` (preserved unchanged). Result: **14 of 16 tests passed; two failed**. The complete protocol test reached the resource measurements and final lifecycle check: shared NWC request/response transport, private-pair rejection, NIP-42, own receipts, independent direct access, NIP-11, HTTP admin protection, oversized-message and revocation checks preceding that assertion all completed. Its combined test is nevertheless recorded as failed, not as passed. The other failure was the pre-existing subprocess fixture. All five selected HTTP/relay-manager regressions and nine initial new network-free tests passed in the release image.

Measured results (MiB is sampled combined Python test process + Go RSS; CPU is combined consumed CPU seconds over the whole short series):

| Parallel clients | Direct total peak MiB | Shared total peak MiB | Difference MiB | Direct CPU s | Shared CPU s | Direct elapsed s | Shared elapsed s |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 130.50 | 131.48 | 0.98 | 0.030 | 0.040 | 1.023 | 1.043 |
| 5 | 130.50 | 132.36 | 1.86 | 0.070 | 0.200 | 1.061 | 1.157 |
| 10 | 130.87 | 134.11 | 3.24 | 0.120 | 0.390 | 1.104 | 1.331 |
| 16 | 131.75 | 135.48 | **3.73** | 0.160 | 0.560 | 1.156 | 1.472 |

At 16 clients the combined sampled peak was about 2.8% higher (3.73 MiB absolute); CPU time was 0.40 seconds higher (3.5 times direct in this synthetic short workload). This is an encouraging small absolute memory difference, but not proof of a universal 3.73 MiB bridge overhead: the Python process also runs the test clients, series run sequentially, and RSS depends on allocation reuse. The CPU cost of two WebSocket legs is real and must be considered under sustained load; the short benchmark is not an idle-load measurement or a low-power-device capacity guarantee. The original measurements precede stabilization; the repeat test reports fresh measurements rather than inventing post-fix values.

### WebSocket lifecycle finding and correction

The original assertion found one cancelling Uvicorn `run_asgi` owner waiting on a shielded future, after the replacement Go child had already reported `Ready`. Client closure and Go readiness do not establish that the Python ASGI close handshake and reservation cleanup are complete. This demonstrates a real missing synchronization barrier; the single snapshot does **not** show whether the task would have stayed permanently. Inspection of the installed websockets 12 implementation also confirms that it shields its TCP-close task and can consume an initial cancellation during the close handshake. Merely increasing the test's sleep or timeout would not provide the required guarantee.

- Use a per-session stop event for policy/lifecycle changes, rather than cancelling Uvicorn's ASGI owner. A separately owned forwarding worker is stopped, all pumps are cancelled and joined, and both protocol legs are closed. Admission and forwarding recheck current authorization and stop state; the stop signal cannot reclassify any existing private NWC pair.
- Retain the reservation until completion of cleanup. A stalled local upstream close explicitly fails and aborts its transport. A stalled downstream ASGI send is cancelled, including the case where the websockets implementation consumes the first cancellation; Uvicorn owns and closes the downstream transport when the ASGI callable returns. Existing main close deadlines are not extended; the short post-cancellation check is for terminating the remaining close send, not a longer ordinary handshake deadline.
- `restrict`/`invalidate` return the affected owners, and `wait_drained` joins precisely those owners without propagating a cancelled supervisor's cancellation to them. The policy refresh waits after the Go acknowledgement, before reporting success or admitting new grants; the supervisor waits for old-generation session completion before a replacement becomes ready; disable/close joins its withdrawn sessions. Admission is also refused while the supervisor is closing/restarting, even if a concurrent policy acknowledgement occurs. Independent authorized sessions are not withdrawn by an unrelated pair revocation.
- The failing real test checks the actual completion barrier, and waits only for genuine asynchronous normal-disconnect cleanup when appropriate. New runtime test performs three repeated batches including clean/abrupt disconnect, selective revocation with direct private pair surviving, restart with live pairs and views, and disable/re-enable. Checks: zero bridge reservations/closing/stops, no surviving Uvicorn connections/ASGI tasks or WebSocket protocol tasks, zero Go active/receipt/notification connections, closed prior processes and no increase above warmed Python/Go FD baselines. Rate-limit timing is respected. This is a targeted repeated lifecycle test, not a long-duration leak benchmark.

### Existing subprocess fixture PermissionError

`git show 16c8e27f...:app/tests/test_local_nwc_relay.py` confirms the unchanged checkpoint writes an executable Python script into `TemporaryDirectory()` and starts it directly; `git show` also confirms the production subprocess call is identical in the checkpoint. The original test passed from an exact, temporary `git archive` of the checkpoint using the local existing venv and executable `/tmp`. The operator's prior container had a tmpfs `/tmp`; non-executable tmpfs is the likely reason for the `PermissionError` before the child can return readiness. The current agent cannot access the Docker socket, so the baseline failure under the exact container mount conditions is **not yet independently confirmed**. The repeat script exports the exact checkpoint into a disposable local directory, runs only the original failing subprocess test in the identical original image and tmpfs configuration, and prints the actual `/tmp` mount options plus baseline result.

The fixture alone now invokes the synthetic script through the already installed Python interpreter, preserving the actual subprocess arguments, inherited descriptors, environment and working directory. No production binary permission, launcher behavior, filesystem mount options, or container security settings were weakened. The genuine Go binary test continues to launch the unchanged executable from `/usr/local/bin` normally.

### Repeat verification

Local stabilization checks: the initial eleven new bridge tests and two existing supervisor tests passed, followed by a final targeted rerun of eight affected bridge tests (including the new stalled-close/abort test) and two supervisor tests: **10 passed**. Original-checkpoint local baseline: **1 passed** (executable `/tmp`). The final targeted tests cover withholding revoked admission while cleanup is in progress, joining only affected sessions, invalidation during an upstream handshake, stalled transport teardown, capacity, forward/disconnect, and isolated child lifecycle. Python/shell syntax and `git diff --check` passed.

Run on the operator host:

```sh
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1e1a1.sh"
```

This new local-only script preserves the original script/log, runs the unchanged-checkpoint baseline separately, then only twelve affected release-image tests (eight ingress tests, the previously failing real protocol/resource test, the new repeated lifecycle test, and two supervisor tests). It creates fresh isolated tmpfs, no host port, no external network, no operator-data mounts, no pull or build. It prints separate baseline and stabilized log paths. The actual repeat release run, baseline noexec confirmation, FD plateau, and real resource measurements are still pending. Do not mark the prototype accepted or start WP1e.1b before obtaining and evaluating them. The observed Uvicorn `websockets` implementation deprecation is a future compatibility check; the DSA deprecation warning comes from an existing dependency. No SDK, transport driver, dependency or unrelated behavior was changed here.

WP1e.1a.1 changes: `app/backend/shared_relay.py`, `app/backend/local_nwc_relay.py`, `app/tests/test_shared_relay.py`, `app/tests/test_shared_relay_runtime.py`, `app/tests/test_local_nwc_relay.py`, this report, and local-only `../verify-wp1e1a1.sh`. Earlier prototype changes are preserved. No UI, builds, commits, pushes, public tunnels, DNS or operator data changes. WP1d.3 unchanged; WP1e.1b and later packages not started.

## Stabilization acceptance – 2026-12-21

Status: PROTOTYPE STABILIZED; approved for WP1e.1b integration by the operator.

The original v0.4.5.1 image (unchanged SHA-256
`1e2810c8951b25f24fa0f9e1211d294789df7578a3c977cb84ce7ee56d7b01b9`)
completed all **12** targeted stabilized tests successfully (20.076 s).
The isolated unchanged-checkpoint baseline reproduced the fixture's
PermissionError with `/tmp` mounted `rw,nosuid,nodev,noexec`; the
fixture-only interpreter invocation resolved it.

At 16 parallel synthetic clients the final measured peak was 132.39 MiB
direct and 135.83 MiB shared (3.44 MiB difference); CPU time was 0.180 s
and 0.580 s respectively. The three repeated disconnect/revocation/restart/
disable cycles returned to the same baseline counts: Python 13 FDs,
Go 8 FDs, no active bridge sessions. These are isolated short-run
measurements, not a sustained-load or hardware capacity guarantee.
The separate relay listener and internal authorization remained tested.
WP1e.1b is now authorized; native public ingress is not yet accepted.
