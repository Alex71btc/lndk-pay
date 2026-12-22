# WP1e.3 – Alby Relay Compatibility: diagnostic report

Date: 2026-12-22. Baseline: signed, clean `66122b80032c3fba5ed9c75b180c522b5c216a06`, branch `feat/v0.4.6-wp1a`. Analysis only; no implementation or release authorization.

## Finding and evidence

**A concrete diagnostic-filter incompatibility is established by source and Alby's published relay policy; the exact live response still needs confirmation. No NWC transport defect has been established.**

WP1e.2 final acceptance reports positive protocol diagnostics for Primal and nos.lol, differentiated outcomes for Alby, Damus and the operator's relay, successful shared/separate public integrated proofs, and working existing and new integrated NWC connections. Both release-runtime runs passed (28/28 and 20/20). Those tests and acceptance are not repeated. The earlier Docker mapped-DNS defect is already fixed. The report does not record the exact Alby frame or reason from practical acceptance.

The current `app/backend/relay_diagnostics.py` sends one anonymous NIP-01 REQ with a fresh random exact event ID and limit 1:

    ["REQ", "<random-sub>", {"ids":["<random-64hex>"],"limit":1}]

Alby's official NWC relay guide documents that a query must include an author constraint or a `#p` or `#e` tag constraint. It also documents restricted filter/kind counts, rate limits on its public service, and no authentication prerequisite for its advertised NWC endpoint. The current query has none of the required constraints. It is valid generic Nostr syntax but is outside the advertised Alby service policy. This is a diagnostic probe mismatch, not proof of a fault in Alby or incompatibility with NIP-47. [1]

A fresh read-only attempt using the actual signed baseline diagnostic and its existing pinned DNS/TLS implementation (Python 3.12, websockets 12) was made on 2026-12-22. All four targets timed out at the DNS stage in the restricted execution environment:

| Target | Live result here | Independent prior evidence |
|---|---|---|
| Alby /v1 | dns_timeout (2503 ms) | WP1e.2 differentiated result; exact response undocumented; published filter restriction |
| Primal | dns_timeout (2502 ms) | Positive operator diagnostic |
| nos.lol | dns_timeout (2502 ms) | Positive operator diagnostic |
| test.alex71btc.com/relay/ws | dns_timeout (2502 ms) | Integrated public proofs and NWC accepted previously |

No handshake, TLS session, AUTH, CLOSED or EOSE was observed in this run. The standalone probe was stopped after recording the results because the abandoned OS resolver was still keeping its event-loop shutdown pending. These local DNS timeouts are not claims about remote availability. No alternate DNS, direct IP, proxy or security bypass was attempted. A small isolated protocol model of the documented filter rule, exercised through the existing _protocol method, reproduced the distinction: ids+limit -> modeled relay_restricted; adding a fresh synthetic #e tag -> modeled relay_reachable. This is a deterministic model, **not an observed Alby response**.

## Reachability, protocol and NWC are separate

- DNS/TCP/TLS/HTTP upgrade are transport evidence only. A matching EOSE confirms the anonymous subscription was served; matching CLOSED shows the relay answered but rejected/ended that query. A NOTICE alone is inconclusive; an AUTH challenge alone is not proof authentication is compulsory for every operation. NIP-42 explicitly distinguishes a challenge from a correlated auth-required rejection. [2,3]
- Existing 1.5 s response window, four-frame cap, 4096-byte receive cap and seven-second overall budget may also produce inconclusive outcomes on slow or restrictive relays. There is no measured Alby-specific timing evidence to justify increasing them. No justification to add signing AUTH, credentials or retry loops.
- The diagnostic status already says NWC not tested and never grants public pairing. Keep that distinction. The isolated Khatru server's `app/relay/relay.go` requires explicit supported NWC kinds and pair-scoped admission. It may legitimately reject generic ID-only probes; its dedicated HMAC browser check and real accepted NWC evidence are separate and must remain unchanged.
- The actual NWC transport in `app/backend/nwc_runtime.py` groups enabled external connections by relay URL and subscribes using kind 23194, a set of client authors, a set of wallet #p tags and a since cursor. This already satisfies Alby's documented author/tag rule. Incoming signed requests are matched to the specific client/wallet pair; the worker uses a shared socket, serial durable dispatch, ACK handling and reconnect/backoff. The generic diagnostic filter is not used by this transport.
- README records earlier Amethyst balance loading stalls with multiple connections on Alby while payments worked. A common cause with this anonymous probe cannot be inferred. Possible lines of investigation, only if reproducible: shared subscription rejection (including multiple author/tag values), relay rate limits, delivery/ACK correlation, or client subscription/cache behavior. There is no observed raw frame, timing or worker trace establishing any of them. Do not edit NWC worker behavior or existing connections based on this diagnosis.

## Minimal recommendation (requires implementation approval)

After the operator's controlled A/B verification, prefer a single generic, more selective diagnostic query: retain the fresh exact ID and limit 1 and add a fresh random 64-hex `#e` tag value. The constraints are conjunctive (NIP-01), so this can only narrow the search and does not reference a real account or wallet. This is supported by Alby's documented filter policy and avoids generating signing keys or exposing identity. Do not add host-specific exceptions, automatic fallbacks, authentication, new HTTP APIs or longer timeouts. Keep `nwc_compatibility: unknown` and all existing security/admission limits. If Alby still rejects this probe, retain the neutral outcome and use the exact observed reason before proposing any further change.

## Targeted acceptance, not full regression

1. Read-only A/B on Alby: unchanged exact-ID filter versus same safe filter plus random #e. Record whether strict TLS/upgrade succeeded, frame type, matching subscription, known rejection prefix and elapsed time. If EOSE follows the adjusted filter, confirm the filter mismatch as live cause. If rate-limited, AUTH requested, or timeout, record separately; do not retry automatically.
2. Compare the adjusted filter against Primal and nos.lol, plus generic behavior at the **confirmed acceptance** Khatru public endpoint if available. Khatru generic rejection is valid; no repeat of the already accepted HMAC checks. Optionally compare Alby NWC-shaped synthetic kind-23194 subscriptions for one and two author/#p pairs; never send EVENT/AUTH or use real wallet/client identifiers.
3. If correction approved: targeted unit assertion for the generated exact-ID+tag REQ, matching EOSE/CLOSED and AUTH/ambiguous results, no real identifiers/write frames. Recheck one allowed and one denied DNS target and unchanged pinning/TLS/limits; targeted release runtime only. Existing translations/status display can remain as-is.
4. Only if the earlier multiple-link issue requires investigation, authorize a separate isolated practical test: new test NWC pair(s), only get_info/get_balance, one and two connections on the same relay, compare response delivery/correlation and timestamps with the integrated relay. Do not alter existing pairings, send payments or disclose wallet keys/URIs. Successful anonymous subscriptions alone are not end-to-end NWC acceptance.

## Operator reproduction (optional, no application writes)

Use the existing test runtime image, read-only source mount, no app startup or volume, no builds. No key material required; only bounded anonymous REQ messages with synthetic filters, no arbitrary response content logged. The two NWC-shaped probes retain the exact ID plus random synthetic author/tag constraints. If testing an integrated public endpoint, first confirm that the specified host/path still points to an isolated acceptance instance; otherwise omit that endpoint. The command below uses the same diagnostic implementation and budgets; the wrapper only traces the protocol and changes the outgoing filter for comparison. Run once; if the initial Alby handshake fails, stop its variants. A second live session is needed only if the network is unavailable here, not a full release-test repetition.

```bash
(
set -e
cd ~/Documents/Codex/2026-12-20/new-chat-3/work/v046-wp1a
test "$(git rev-parse HEAD)" = 66122b80032c3fba5ed9c75b180c522b5c216a06
image=sha256:1e2810c8951b25f24fa0f9e1211d294789df7578a3c977cb84ce7ee56d7b01b9
docker image inspect "$image" >/dev/null
docker run --rm -i --pull never --read-only --network bridge \
  --mount "type=bind,source=$PWD/app/backend,target=/app/backend,readonly" \
  --env PYTHONPATH=/app --env PYTHONDONTWRITEBYTECODE=1 \
  --workdir /app --entrypoint /usr/bin/timeout "$image" 90s python - <<'PY'
import asyncio, json, secrets, time
from backend import relay_diagnostics as d
class Trace(d.RelayDiagnostics):
    async def _protocol(self, ws):
        self.upgrade = True
        started = time.monotonic()
        outer = self
        class View:
            async def send(self, raw):
                req = json.loads(raw)
                self.sub = req[1]
                if outer.mode == "tag":
                    req[2]["#e"] = [secrets.token_hex(32)]
                elif outer.mode in ("nwc1", "nwc2"):
                    n = 1 if outer.mode == "nwc1" else 2
                    req[2].update(kinds=[23194], authors=[secrets.token_hex(32) for _ in range(n)],
                        since=int(time.time())-60)
                    req[2]["#p"] = [secrets.token_hex(32) for _ in range(n)]
                await ws.send(json.dumps(req))
            async def recv(self):
                raw = await ws.recv()
                f = {"ms": round(1000*(time.monotonic()-started))}
                try:
                    msg = json.loads(raw)
                    kind = msg[0] if isinstance(msg,list) and msg else None
                    f["frame"] = kind if kind in ("EOSE","CLOSED","NOTICE","AUTH","EVENT","OK") else "other"
                    if kind in ("EOSE","CLOSED","EVENT"):
                        f["matching"] = len(msg)>1 and msg[1]==self.sub
                    if kind in ("CLOSED","NOTICE"):
                        v = msg[2 if kind=="CLOSED" else 1]
                        if isinstance(v,str):
                            v = v.lower()
                            f["prefix"] = next((p for p in ("auth-required","restricted","blocked","invalid","rate-limited","error") if v.startswith(p+":")), "other")
                            f["mentions_filter"] = any(x in v for x in ("author","#p","#e","filter","tag"))
                            f["mentions_rate"] = "rate" in v and "limit" in v
                except (ValueError,TypeError,IndexError):
                    f["frame"] = "malformed"
                outer.frames.append(f)
                return raw
        return await super()._protocol(View())
async def main():
    checker = Trace()
    async def probe(url, mode):
        checker.mode, checker.frames, checker.upgrade = mode, [], False
        t = time.monotonic()
        result = await checker.check("wp1e3-operator", url)
        print(json.dumps(dict(url=url, mode=mode, status=result["status"],
            upgrade=checker.upgrade, elapsed_ms=round(1000*(time.monotonic()-t)),
            frames=checker.frames)), flush=True)
        await asyncio.sleep(d.COOLDOWN + 0.1)
        return checker.upgrade
    alby = "wss://relay.getalby.com/v1"
    if await probe(alby, "exact-id"):
        for mode in ("tag","nwc1","nwc2"):
            await probe(alby, mode)
    for url in ("wss://relay.primal.net","wss://nos.lol"):
        await probe(url,"tag")
    # Optional: after confirming routing to the isolated acceptance instance:
    # await probe("wss://test.alex71btc.com/relay/ws","tag")
asyncio.run(main())
PY
)
```

Sources (official documentation consulted 2026-12-22):
1. Alby NWC Relay, technical requirements and rate limiting: https://guides.getalby.com/developer-guide/developer-guide/nostr-wallet-connect-api/building-nwc-wallet-services/alby-nwc-relay
2. NIP-01, filter and relay-message semantics: https://github.com/nostr-protocol/nips/blob/master/01.md
3. NIP-42, authentication and correlated rejection: https://github.com/nostr-protocol/nips/blob/master/42.md
4. NIP-47, wallet-service/client communication: https://github.com/nostr-protocol/nips/blob/master/47.md

WP1f, native LAN/Tailscale, LNDK BOLT12 and render-tx remain untouched. No code change, build, commit, push, existing instance or connection change, payment or data operation.


## WP1e.3a – Live protocol verification (2026-12-22)

All eight WebSocket handshakes succeeded. No TLS errors,
timeouts or unexpected disconnects were reported.

| Probe | Response | Duration |
| --- | --- | ---: |
| Alby original filter | CLOSED | 236 ms |
| Alby extended filter | EOSE | 205 ms |
| Primal extended filter | EOSE | 242 ms |
| nos.lol extended filter | AUTH + EOSE | 164 ms |
| Alby single NWC pair | EOSE | 233 ms |
| Alby two pairs in one filter | CLOSED | 185 ms |
| Alby separate filters in one REQ | EOSE | 233 ms |
| Alby separate subscriptions | EOSE + EOSE | 186 ms |

Both rejected subscriptions returned:
`blocked: Request rejected`.

The additional random #e filter resolves the observed Alby
diagnostic incompatibility without relay-specific handling.

The combined multi-pair filter rejection may explain earlier
Amethyst issues. This remains an unconfirmed client-side
hypothesis. Actual Amethyst filter construction and full
NWC event delivery were not verified.

## WP1e.3b – Generic diagnostic compatibility

- Add an independently generated random 32-byte #e tag.
- Preserve the existing random event ID and limit of one.
- Existing AUTH handling already accepts subsequent EOSE.
- Add deterministic random-filter, AUTH + EOSE and protocol
  timeout regression coverage.
- No changes to NWC runtime, Khatru, UI, translations,
  SSRF protections, TLS, resource limits or private relay policy.

### Final acceptance (2026-12-22)

- Relay diagnostics: 12/12 tests passed.
- Relay security regression: 11/11 tests passed.
- Both existing acceptance containers restarted using
  the updated bind-mounted backend; no image rebuild.
- Practical Wallet Manager verification on port 18049:
  - Alby: positive Nostr response.
  - Primal: positive Nostr response.
  - nos.lol: positive Nostr response.
- All three display the green status:
  "Server: Nostr relay responded; NWC not tested."
- Full NWC compatibility and payments were not tested.
- No changes to existing NWC connections.
- No full regression or unrelated component builds.

WP1e.3b accepted.
