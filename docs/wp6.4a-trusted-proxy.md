# WP6.4a – Client identity and rate limits

## Trust contract

The production entrypoint runs Uvicorn with `--no-proxy-headers`. Custom
launchers must do likewise; `request.client` must be the actual transport peer,
not an address reconstructed by an earlier middleware. Do not combine this
contract with Uvicorn's `FORWARDED_ALLOW_IPS` or proxy-header rewriting.

By default no forwarded client headers are trusted, including on loopback or
private networks. Direct LAN requests use their normalized transport IP. If
requests arrive through an unconfigured proxy, they share its limit bucket.
This deliberately prioritizes protection against spoofing over per-visitor
fairness. It does not change application authentication or public endpoint
access policy.

For a controlled deployment, an operator may explicitly set the container's
`BOLT12_PAY_TRUSTED_PROXIES` environment variable to a comma-separated list of
exact IP addresses (IPv4 or IPv6). Do this only after verifying that each hop
appends the observed upstream peer in wire order, or replaces XFF with a
verified client address, and that untrusted clients cannot reach the application
from any listed transport address. For example, a dedicated reverse proxy
at 192.0.2.10 could use `BOLT12_PAY_TRUSTED_PROXIES=192.0.2.10` if it satisfies
these conditions (documentation address only). The service must be restarted
after changing the variable. Wildcards, network ranges, hostnames and invalid
addresses are rejected. No Docker subnet, bridge gateway, localhost or platform
proxy is trusted implicitly. A bridge/gateway address shared by direct clients
must never be added just because it is the observed peer.

The resolver walks the combined XFF list from right to left, skipping only
explicitly trusted addresses. It stops at the first untrusted IP. Missing,
invalid or oversized trusted suffixes, and all-trusted chains, fall back to the
transport peer. IPv4-mapped IPv6 addresses share the IPv4 key. Neither
`CF-Connecting-IP` nor `X-Real-IP` nor `Forwarded` is used as an alternative
identity. Duplicate fields are interpreted in their wire order. The trusted
proxy must preserve that order. Forwarded bytes and hop count are bounded.

Cloudflare Tunnel, Umbrel and StartOS are not automatically trusted: the
actual transport path and sanitizing behaviour need to be verified for each
platform before assigning proxy identities. A changing proxy IP reverts to
transport-only limiting rather than trusting a replacement implicitly. Keep
existing Cloudflare HTTPS origin/certificate instructions unchanged. This
patch does not yet reconstruct the external HTTPS scheme or change cookie
flags; that is the separate WP6.4b task.

## State and concurrency

Login, current-password confirmation and NWC unlock share a single lockout
state. Check, cheap existing password verification, and failure recording
are serialized; login failure delay occurs outside the lock. A successful
login clears its own failure state as before. Cloudflare and alias fallback
invoice check-and-record operations are serialized as well. Expired entries
are pruned using monotonic time; rejected requests do not grow the lists.
Maximum active keys: 4096 for login, 4096 for Cloudflare, 8192 for alias fallback.
At capacity new keys are rejected until space expires; no active entry is
removed to accommodate an untrusted key. The existing per-client and per-alias
quotas are retained; broader LNURL limits remain WP6.7.

Limits are per process, in memory, and reset at restart. Distributed rate
limiting and the future password-KDF admission mechanism are separate concerns.
IPv6 addresses are canonicalized, not grouped by prefix; limits are not a
complete defense against distributed clients. A shared proxy or NAT can share
lockout state, so upstream rate limiting/access protection remains valuable.

## Release acceptance

- Unit tests for IPv4/IPv6 normalization, exact trust, malformed and duplicate
  XFF fields and bounded state.
- Local Uvicorn/HTTP proxy socket test, direct socket login regression,
  shared authentication limit and concurrent attempts.
- Verify actual Docker, Umbrel app-proxy/Cloudflare and StartOS ingress paths
  with the release packages; no broad trusted proxy default to compensate.
- Verify HTTPS session/cookie and redirect behaviour after WP6.4b.

References: https://uvicorn.dev/settings/ and
https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For
