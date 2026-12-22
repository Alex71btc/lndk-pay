# WP1e.2 – Intelligent Relay Connectivity Check (decision proposal)

Baseline: signed checkpoint 9636f33dad556d94bbcb3176b2038d9f0b8278af.
Status: architecture only; implementation requires maintainer approval and acceptance of WP1e.1d.5.

## Existing mechanisms to retain

- `assets/relay-access.js` starts the authenticated public probe, opens a browser WebSocket to the saved endpoint's dedicated check suffix, and confirms a random challenge. `backend/local_nwc_relay.py` binds the HMAC response to the pending challenge, URL, relay session and expiry; `backend/shared_relay.py` supports the isolated shared route. `relay/probe.go` responds on the client listener, not the privileged runtime interface. This is stronger than an ordinary WebSocket upgrade: it proves the expected running relay is reachable from that browser. It remains the only evidence authorizing new public integrated NWC pairings. A proof is not a permanent or universal availability guarantee.
- Setup already automatically checks a running, saved but unverified public relay once as appropriate. Retain the current bounded readiness wait, retries by explicit action and invalidation on a changed session/configuration.
- Separate local process readiness, configured listener/address and browser-confirmed public connectivity. The fixed internal health/metrics interfaces are not user-provided probe targets.
- `backend/zap_relay_security.py` already validates public DNS answers, pins the selected numeric address while maintaining the original TLS hostname, and forbids redirects. Reuse these primitives for a distinct, read-only diagnostic; do not modify Zap receipt or actual NWC transport policy.
- Existing authenticated UI and CSRF controls, narrow CSP connect-src (saved public relay origin on the relevant administration pages), private LAN/Tailscale support, pair isolation and secrets remain intact.

## Recommended incremental implementation

| Target | Primary check | Meaning |
|---|---|---|
| Shared or separate public integrated relay | Existing browser challenge/HMAC | Correct running relay via configured public path from browser |
| Saved private LAN/Tailscale relay | Explicit browser check of the dedicated client probe, using same bounded protocol and separate non-authorizing proof | Reachable from that browser/network only; private mode remains valid without a public proof |
| External relay | Explicit, strict server-side public WSS diagnostic; optional isolated browser diagnostic | DNS/TCP/TLS/upgrade and Nostr protocol response from the indicated network only |
| External private or nonstandard-port relay | Explicit restricted browser diagnostic where the browser permits it | No server-side dialing of private targets; browser restrictions may prevent a conclusion |

Public integrated failure may offer an explicit server-side diagnostic of its saved, validated public address, without changing verification/admission state. Do not send NWC URI capabilities, secrets or keys. Generic Nostr check: a bounded read-only NIP-01 REQ with random subscription ID and exact random event ID, then matching EOSE/CLOSED; accept only bounded protocol messages, report AUTH challenge/restriction/unknown appropriately. Do not send EVENT, sign AUTH, read actual wallet events or infer NWC support solely from upgrade/EOSE. A functioning NWC session is a separate manual proof.

Distinguish DNS resolution failure/timeout, TCP failure, typed TLS certificate/handshake failure, HTTP/WebSocket upgrade rejection, relay response/restriction and ambiguous timeout. Avoid false attribution when an exception or browser API does not expose the stage. An ordinary browser WebSocket error does not identify DNS vs TLS vs HTTP failures. Label network origin (“from this browser” / “from the BOLT12 Pay server”) and timestamp. Never infer worldwide availability. No added persistent reachability schema.

## Security gates before implementation

- Server probe only authenticated/CSRF-protected POST, explicit action, validated selected URL. Public WSS port 443 in first iteration; public custom ports/plaintext and private targets remain configurable but browser-only for diagnostics. No userinfo, query, fragment, capability-like paths, arbitrary protocols; strict URL parsing and bounded length. Resolve A/AAAA, reject all mixed/public-private answers, reserved/mapped/link-local/loopback/non-global ranges, pin approved numeric address with original SNI/Host and certificate verification. Explicitly prohibit redirects and proxies. No second diagnostic TLS connection. No raw target response, credentials or capabilities in logs. Reject ambiguous/unsupported targets rather than weaken controls. Network egress policy remains additional defense (including unusual routing/NAT64).
- No widening main CSP to arbitrary ws:/wss: origins. If required for private/external browser probes, use a small dedicated, authenticated one-shot diagnostic document with exact allowed origin, sandbox without same-origin privilege, nonce scripts, no other network access or admin DOM/storage access. Short-lived session-bound ticket issued via CSRF POST, no arbitrary URL in GET/referrer, validate postMessage source, nonce, schema. Keep admin frame protection unchanged; only diagnostic document permits same-origin framing. Browser cannot pin DNS/observe actual resolved IP, sends eligible ambient cookies and may refuse mixed content or local-network access. Do not bypass these protections or connect to sensitive/same-host alternate services; require explicit selected target. Opaque-origin WebSocket may be refused: mark not checkable rather than relay offline. Verify practical browser feasibility before enabling; if not safe, omit browser diagnostics for arbitrary external targets and explain scope.
- Strict time and concurrency bounds (proposal: 2–3 s DNS stage, 6–8 s total, max 1 active per session and small global cap 2–4, cooldown, no queued backlog). DNS worker cancellation must not release admission while underlying resolver still runs. Close connections, limit messages/bytes and duration, no polling, no permanent workers. No automatic public activation, DNS/tunnel changes, NWC pairing rewrite, or policy relaxation.
- Retain all integrated relay, receipt and notification security boundaries. Private probe never grants public verification, queries an NWC pair or touches runtime/admin ports.

## UX and tests

Reuse the existing compact status points and check action in Setup/Relay Manager; add inline check near selected relay in NWC creation and Identity Relay configuration. Show process status separately from scoped connectivity, details on demand; five languages. No new settings layer or additional mandatory steps. Existing automatic Setup check unchanged.

Targeted mocked non-network tests: public/IPv4/IPv6/mixed/rebinding and URL edge cases, no redirection/proxy or TLS downgrade, DNS cancellation/admission, typed failure classification, time/size bounds, NIP-01 EOSE/CLOSED/AUTH and invalid frames, no secrets/events, authentication/CSRF and isolated CSP, legacy public-proof/One-Click and private pairing unchanged. Reuse existing relay security/manager and relay-access tests only for affected areas. Manual checks on existing two instances: shared/separate public WSS, LAN/Tailscale from allowed browser, external reachable/unreachable, wrong cert, browser restrictions; no extra test instance, builds, DNS or tunnel edits. Native StartOS acceptance and LNDK practical acceptance remain separate release gates.

References: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html ; https://websockets.spec.whatwg.org/ ; https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/connect-src ; https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content ; https://github.com/nostr-protocol/nips/blob/master/01.md ; https://github.com/nostr-protocol/nips/blob/master/42.md .

Decision requested: retain the existing public proof; add bounded, scoped diagnostics rather than generic server-side URL testing. Browser isolation feasibility is a specific implementation gate. Alby compatibility, NWC reassignment and subsequent work packages are excluded.

## Approved implementation decision – 2026-12-21

WP1e.1d.5 was accepted and committed separately. Implementation baseline:
`0cbfe3ecbca2c219c4d79c98753f0b38b5fdefbf`.

The maintainer approved the incremental architecture with these binding refinements:

- Retain the existing public integrated-relay HMAC proof and Setup auto-check.
- Use the existing client-probe protocol for saved private integrated addresses where a browser can safely reach them. The private proof is independent of public admission.
- Use bounded server-side diagnosis only for public external WSS targets that pass the existing SSRF primitives and the additional diagnostic URL/address restrictions.
- Defer the arbitrary-target browser sandbox. Private external, plaintext, custom-port and unsupported URL paths remain configurable without diagnosis; an unavailable diagnostic is not evidence that the relay is offline.
- Do not infer NWC compatibility or universal accessibility from any generic connectivity result.

Implementation narrows the allowed external paths to root or recognizably public relay path segments (relay, nostr, ws, v1/v2/etc.), with no capability-like path or query. All resolved addresses must be public, with mapped and known NAT64 translation ranges rejected for diagnostics. TCP is pinned to one validated address, original TLS authority retained, and redirects prohibited. No extra TLS connection or stored diagnostic history is needed. The server check is an explicit action, with three global slots, one per authenticated session, three-second cooldown, 2.5-second DNS and open stages, seven-second outer deadline, and bounded message lengths/count. A timed-out resolver retains its admission slot until it actually finishes.

The saved private client-probe origin is permitted only on authenticated management pages, and only if it differs from the administration hostname (including different ports on the same host, because cookies are not port-scoped). Mixed content and browser local-network restrictions are not bypassed. The private check uses the exact saved endpoint, a separate short-lived HMAC challenge, and never authorizes public pairings. No arbitrary private server egress, additional browser sandbox, or arbitrary-origin CSP is introduced. If these conditions cannot be satisfied, display the neutral not-checkable state. The public integrated check in Wallet Manager refers to the established Relay Manager proof rather than introducing a second verification path.

The optional generic server fallback for a failed public integrated proof is deferred: the existing proof and retry are sufficient, and a generic connection result must never authorize pairing. The implemented design and test evidence are recorded in `docs/wp1e2-relay-connectivity-implementation.md`. WP1e.3 and WP1f remain excluded.

## Docker DNS compatibility correction – WP1e.2.1 (2026-12-22)

Practical acceptance showed that Docker's resolver may return ordinary public IPv4/IPv6 addresses together with IPv4-mapped IPv6 representations of the same public IPv4 addresses. Rejecting mapped resolver records before canonicalization (the initial WP1e.2 decision above) blocked valid public diagnostics. That specific decision is superseded.

Use the existing shared resolver's canonicalization and deduplication for both diagnostics and Zap receipts. Validate every normalized address before selecting the pinned destination. A mapped public DNS answer is equivalent to its ordinary IPv4 answer, not an exception to address validation. Mapped private, reserved, link-local, multicast, CGNAT and other unapproved addresses still reject the complete answer set. IPv6 scope identifiers, direct mapped URL literals, translation ranges and other disallowed URL forms remain rejected. No change to TLS, redirect, resource or egress policies.

The Relay Manager now runs the established public browser proof once on entry for an already saved, enabled public selection with no valid proof. The same path handles post-save reloads; it re-reads the saved revision/URL and proof before requesting a challenge, skips an existing valid proof and does not probe unsaved drafts or private selections. Failure leaves explicit retry available. The public verification indicator uses the existing Setup-style borderless status dot.
