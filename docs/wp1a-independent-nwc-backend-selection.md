# WP1a — Independent NWC backend selection

**Release target:** BOLT12 Pay v0.4.6
**Base:** published v0.4.5.1 source commit `f4ad53002bee04090acc509954fedf5d60207a90`, followed by README commit `9f79e4e4349e94cdacede0607217a0e1e7907130`.
**Branch:** `feat/v0.4.6-wp1a`
**Manual acceptance:** 2026-12-20, confirmed by the maintainer.

## Scope and implementation

- The existing NWC creation UI offers configured, enabled LND and Phoenixd backends independently of the active Wallet Manager backend. The active wallet is preselected when the creation section opens; a single available backend requires no extra selection.
- The explicit backend ID is validated before signer initialization and again before persistence. A wallet-selector change during asynchronous initialization does not change the selected owner. An unavailable or invalid explicit owner is rejected rather than redirected.
- Legacy creation requests without a backend ID retain the prior implicit LND behavior only when LND is the active configured backend.
- Existing NWC identities, URIs and backend ownership use the unchanged NWC persistence and runtime paths. No database or NWC store migration is introduced.
- The integrated relay activation procedure, budget accounting/reservations, permissions, payment-history implementation and authentication remain unchanged.
- Complete English, German, French, Spanish and Polish UI translations. Shared application code for Umbrel, StartOS and Docker.

## Manual acceptance

The maintainer reported complete successful practical acceptance:

| Scenario | Result |
| --- | --- |
| Phoenixd active in Wallet Manager; create a connection bound to LND | PASS |
| LND active in Wallet Manager; create a connection bound to Phoenixd | PASS |
| Real cross-backend payment via LND, 25 sats | PASS |
| Real cross-backend payment via Phoenixd, 25 sats | PASS |
| Switch the active Wallet Manager backend; preserve both NWC bindings | PASS |
| Budget accounting and payment history | PASS |
| NWC communication through the private Umbrel relay | PASS |

The pre-existing stopped v0.4.5 test deployment was reused via a separate copy of its data volume in the WP1a test instance. The original source container and volume were not modified by the WP1a implementation. No production deployment or release was performed.

## Targeted automated evidence

- Initial WP1a targeted run: 53 tests and 25 additional subtests passed (6 API/relay tests, 13 backend/security/budget tests, 23 backend-UI tests and 11 translation/catalog tests).
- Completion recheck of the independent creation, persistence, asynchronous backend switch and edit-preservation scenarios: 3 tests and 2 subtests passed. These are reruns, not additional unique test cases.
- Python/JavaScript syntax and translation catalogue generation/checks passed.
- The local Python environment contained older versions of some Lightning/crypto packages than the published release image. Some earlier Payment-Lifecycle/History tests timed out. The unchanged base commit exhibited the same local timeouts for the zero-period-budget and real request-shape history tests; the cancellation timeout was not separately compared on the base in that run.
- A focused host verification runner has been prepared for the exact published v0.4.5.1 Docker image. It executes only the seven outstanding Payment-Lifecycle/History cases, with no network or production data. Any failed or timed-out case is repeated on an export of the exact base commit with the same runtime.
- The runner also compares all original NWC connections by ID with the WP1a copy, using the release's own decryption and URI builder. Original and copied volumes are mounted read-only; any required key-permission operations are confined to temporary copies. It checks client and service identities, reconstructed URIs, effective backend IDs and relay bindings without outputting credentials. A synthetic encrypted-store check passed with two preserved original pairs plus one new pair, and correctly rejected a deliberately changed owner.

**Final technical verification status:** pending execution of the host verification runner. Docker daemon access is denied in the coding session, so no release-runtime test result or actual-volume identity audit is claimed here. The successful production-equivalent manual acceptance above is independent of this outstanding automated verification. Complete the technical checks and record the results before declaring the checkpoint fully verified.

## Explicitly deferred

- Alby connection problems and a relay connectivity check: WP1e.
- Editing the relay of an existing NWC connection: WP1f.
- Core Lightning integration: later work packages.

No further functional changes, full regression suite, builds, commits, pushes or releases are part of this acceptance closure.

## Final acceptance – 2026-12-20

Status: ACCEPTED

- Independent NWC backend selection verified in both directions.
- Real cross-backend payments of 25 sats each succeeded
  using LND and Phoenixd.
- Backend bindings remained unchanged when switching
  the active Wallet Manager backend.
- Budget accounting and payment history verified.
- NWC communication through the private Umbrel relay verified.
- All seven outstanding release-runtime tests passed.
- Final read-only NWC migration diagnostics completed.
- All retained original NWC identities, URIs and backend
  bindings remained unchanged.
- Missing original connections are explained by intentional
  deletion during manual acceptance, confirmed by the maintainer.
- No unexpected migration discrepancies remain.

WP1a is technically and manually accepted.

Alby connectivity issues and the Relay Connectivity Check
are deferred to WP1e. Changing the relay of an existing
NWC connection remains deferred to WP1f.

No further functional changes or additional tests required.
