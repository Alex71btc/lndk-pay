# WP1e.2 – Intelligent Relay Connectivity Check

Baseline: signed `0cbfe3ecbca2c219c4d79c98753f0b38b5fdefbf`.
Status (2026-12-21): implemented; targeted local checks passed. Original release-image run and practical acceptance on the two existing isolated instances remain pending.

## Implementation and safety

- The existing public client challenge/HMAC verification, pairing admission and automatic Setup check are retained. The private integrated check uses the same dedicated client-probe protocol with its own session-, URL-, runtime- and expiry-bound challenge. It does not update public verification, change configuration or grant public access.
- `backend/relay_diagnostics.py` adds a read-only public WSS diagnostic. It accepts only eligible public WSS targets on port 443 with a bounded recognizable public path. No URL credentials, opaque paths, queries, fragments, redirects, proxy or plaintext server probes. All DNS answers are validated using the existing relay security helpers; mapped IPv6 and known NAT64 prefixes are additionally excluded. The selected numeric IP is pinned while retaining original TLS hostname and certificate validation. Unusual network routing remains subject to deployment egress controls.
- New authenticated, CSRF-protected POST routes: `/api/admin/relay/diagnose`, `/api/admin/relay/private-probe` and `/api/admin/relay/private-probe/confirm`. The latter two use the saved private endpoint only. No private server-side dial, NWC secret, key, signed AUTH, real wallet subscription, EVENT publication, configuration mutation or persistence. Only a random exact-ID Nostr REQ is sent; response content is not returned or logged.
- Three admitted server checks globally, one per session, three-second cooldown, bounded cooldown state, 2.5 s DNS and WebSocket open budgets, 7 s overall deadline (plus bounded protocol cleanup), 1.5 s response window, four messages, 4096-byte receive limit, one-message queue and no compression. DNS resolution can outlive a cancelled request; its admission remains reserved until the resolver finishes. No polling, persistent diagnostics or queue of waiting checks.
- DNS failures/timeouts, certificate failures, typed TLS errors, network errors, unsuccessful upgrades, bounded response timeout and protocol outcomes are distinguished when evidence permits. A matching EOSE is a Nostr response; AUTH/CLOSED is reported as restricted, other responses as inconclusive. NWC compatibility remains unknown. Remote exception strings are not returned.
- Private browser checks never expand CSP to arbitrary relay targets. Only the exact saved eligible private origin is allowed on authenticated management documents; an administration hostname match (even with another port) is disallowed to avoid forwarding eligible admin cookies. HTTPS-to-WS mixed content, local-network restrictions, unsupported legacy endpoints and unavailable probes are not bypassed. Same-host private configurations remain functional; only their diagnostic may be unavailable. Browser proof only establishes accessibility from that browser/network, not from elsewhere.
- Private external relays, WS, nonstandard ports and unsupported public paths remain configurable and usable exactly as before. They receive a neutral unavailable-diagnostic outcome, not a connection failure. No browser sandbox or external browser WebSocket is added.

## UX

Setup and Relay Manager retain the existing public check and compact status presentation, plus explicit private checks where applicable. Wallet Manager NWC relay selection and the Nostr identity dialog have inline check actions for external targets; a saved private integrated target can use its dedicated check. Public integrated proof remains available through Relay Manager. Multiple external identity relays can be selected individually for diagnosis. Stale results are discarded if the target changes. Status dots, scoped result and check time do not imply NWC compatibility or permanent availability. All 21 additional strings are provided in English, German, Spanish, French and Polish. The generated Pay language bundle is shared with the existing console/i18n implementation.

## Targeted test evidence

- 31 distinct local Python unittest cases ultimately passed: nine new diagnostic/security/API tests; eleven existing Zap relay-security tests; five Relay Manager tests (public proof, authenticated controls, existing URIs, private WSS and shared-domain consent); three Unified Setup tests (status/selection/One-Click); three i18n/UI tests.
- New diagnostic tests cover rejected targets without network access, mixed DNS answers, mapped-address policy isolation, pinned TLS/no redirects or protocol writes, typed failures, bounded Nostr responses, unauthenticated/CSRF/origin rejection, exact private selection, independent proof state, process/session/expiry invalidation, and resolver admission on timeout/cancellation. Automated external network interactions are mocked.
- Existing `node app/tests/relay_access.cjs` and new `node app/tests/relay_diagnostics.cjs` passed (public proof, scoped display, unavailable private/external diagnostics, stale target, same-host and mixed-content guards). Language-switch tests passed after adding the synthetic CSRF cookie and classList method to the old test fixture. The missing cookie failure was also reproduced on the unchanged signed baseline; no production auth change was made to accommodate the test.
- Local environment limitation: even a minimal AnyIO to-thread call stalled. The local ASGI checks were run with an ephemeral inline thread-dispatch test shim (not committed, not used by the release test script). Therefore the unmodified release-runtime check remains necessary. The final focused 12-case rerun passed, including nine new cases and three existing configuration regressions.
- JavaScript syntax, generated i18n consistency and Git whitespace checks passed. No full regression, build, real public remote probe or live-container update was performed here. Docker Desktop socket access was denied in the execution environment.

## Release-runtime verification and manual acceptance

Run the prepared sibling work-directory script `verify-wp1e2.sh` with the original v0.4.5.1 image ID (no pull/build, read-only source mounts, no network, temporary data). It exercises 28 targeted non-Node Python checks without the local AnyIO shim. After success, run `restart-wp1e2-test-instances.sh`; guarded in-place restarts of the existing containers, retaining IDs, image, ports, network, environment and volumes. No new instance, reset, DNS, tunnel or relay URI change.

1. Existing test instance (18049/18050, test.alex71btc.com): confirm saved modes/URLs, old NWC connections, zaps and identities survive. Existing public verification and automatic retry on Setup open continue as before.
2. Fresh acceptance instance (18051/18052, fresh.alex71btc.com): retain its current data. Check the existing shared-domain public proof and one-click state. Neither generic diagnostics nor private proof may enable public pairing.
3. In Setup/Relay Manager, check the selected private integrated address from a suitable browser/network (LAN/Tailscale, distinct admin hostname and no mixed-content bypass). Verify the scope and independent private success. If browser restrictions or same-host cookie scope prevent proof, the result must be neutral and private configuration/NWC still usable.
4. In Wallet Manager and Nostr identity settings, explicitly check a chosen public WSS relay (root or supported public path); confirm the displayed server scope, timestamp and unknown NWC compatibility. Try an unavailable public endpoint and a private/excluded address; expect classified failure or neutral not-checkable respectively. The private external address must remain configurable. Change selection during a check: old results must not attach to the new target.
5. Check compact presentation, manual retry, all five languages and the unchanged save/cancel workflows. Do not edit public tunnels or DNS for this test. Any real NWC functionality evidence is separate from connectivity.
6. Native StartOS acceptance and the practical LNDK BOLT12 test remain open release gates from earlier packages.

The accepted WP1d.3 decision and previous signed documentation are unchanged. No migration, payment/relay engine redesign, Alby-specific changes (WP1e.3), NWC relay reassignment (WP1f), builds, commits or pushes.

## WP1e.2.1 – Docker DNS compatibility (2026-12-22)

Previous WP1e.2 release-runtime verification: all 28 cases passed in the unchanged v0.4.5.1 image (operator run, `wp1e2-release.a0HxwP.log`). Practical checks of three public WSS relays returned `not_checkable` despite successful TLS context initialization; Docker DNS supplied public IPv4-mapped IPv6 records in addition to ordinary A/AAAA addresses.

Root cause: the diagnostic-only `reject_mapped=True` option in the shared resolver rejected such records before its existing canonicalization. Remove that option and reuse the receipt resolver's established normalization/deduplication. No changes to the common public-address predicate or direct URL validation. All canonical addresses are still checked, and one unapproved answer rejects the entire set before connection. TLS authority, numeric pinning, redirect prohibition, deadlines, cancellation admission and resource limits are unchanged.

Regression tests replay recorded mixed Docker DNS responses for Damus and Alby, mapped-only/duplicate public results, and mixed answers containing private, reserved, multicast, CGNAT, link-local, scoped or translation addresses. Verify canonical pinning and original TLS hostname; direct mapped URL literals still fail before DNS. Mock network only; a real remote Nostr response is still subject to the relay's actual behavior.

Relay Manager: borderless seven-pixel status dot with the same color/tone rules as Setup, including neutral pending and warning failure. A direct visit and post-save reload now share a single automatic check, guarded by saved public consent, enabled runtime, unchanged endpoint/revision and absence of a valid proof. The existing `verifySaved` helper re-reads the proof/state and skips the challenge when already verified. Local UI tests cover direct entry, pending storage unavailable, existing and newly obtained proof, duplicate clicks during a check, private/disabled/unsaved selection, stale revision, failure and retry availability. Existing public proof admission and private diagnostic behavior are unchanged.

Targeted local verification: 18 Python tests (8 diagnostic cases and 10 independent Zap relay-security cases), 3 JavaScript suites (`relay_manager_auto_verify.cjs`, `relay_access.cjs`, `relay_diagnostics.cjs`) passed without an ASGI shim. Application-dependent tests remain for the release image because the existing local environments lack argon2; Docker socket access is denied here. Test-only imports of the full application were moved to the cases that need it so the independent tests can run without those dependencies.

Prepared `verify-wp1e2.1.sh` (20 selected release Python tests: eight diagnostic cases, eleven Zap relay-security cases and the existing Relay Manager read-only page/status test). Run before restarting the two existing data-preserving test containers with `restart-wp1e2-test-instances.sh`. Verify the three originally affected public external URLs again; a classified reachable/restricted/network/TLS result is meaningful, rather than a blanket `not_checkable` caused by benign mapped public answers. Verify a direct Relay Manager visit after runtime restart obtains the HMAC proof once and that revisiting with valid proof does not initiate another challenge. Private external configuration remains usable and neutrally not checkable. No image builds, container/data resets, commits, pushes, WP1e.3 or WP1f changes.

Status: correction implemented and targeted local tests passed; targeted release and manual retest pending.

## WP1e.2.2 – Final UX polish and acceptance (2026-12-22)

- WP1e.2 release-runtime tests: 28/28 passed.
- WP1e.2.1 release-runtime tests: 20/20 passed.
- Automatic public verification in Setup and Relay Manager accepted.
- Shared base domain and separate public integrated relay verified.
- Positive external relay diagnostics with Primal and nos.lol.
- Differentiated diagnostic results for Alby, Damus and the operator's public relay.
- Private external relays correctly reported as not checkable.
- Private integrated relay without an advertised private address correctly reported as not checkable, not offline.
- Existing NWC functionality and a newly created NWC connection over the integrated relay successfully tested.
- Khatru public tunnel temporarily directed to the existing acceptance instance on port 18050.
- Runtime status styling aligned with the compact borderless relay verification indicator. Existing state logic and translations unchanged.

Remaining acceptance and follow-up items:

- Positive native LAN/Tailscale verification on Umbrel or StartOS.
- Alby compatibility investigation in WP1e.3.
- Later targeted cleanup of render-tx timer console warnings.
- Separate practical LNDK BOLT12 acceptance.

Final visual acceptance of the runtime status passed on 2026-12-22.
No builds, commits, pushes or data resets.
