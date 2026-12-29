# WP3b.3 — Reliable Nostr publication

Date: 2026-12-28. Base: signed `3700bd55bc3a30e27f6b7fe74b517ea8a0f3b948`,
branch `feat/v0.4.6-wp1a`. All previous uncommitted WP3 work is retained.
Status: relay policy, persistence and UI implemented and verified locally.
**The public NIP-05 HTTPS transport diagnosis and release-runtime/native
acceptance remain open. WP3 must not be described as fully accepted yet.**

## Reproduced evidence from WP3b.2

Reviewed `../wp3b2-diagnosis.k5W1H6.log`. Existing container: Primal,
Offchain, Damus and nos.lol answer with EOSE; Alby's NWC relay rejects
the combined and both single-kind filters. Fresh container: Primal,
Offchain and nos.lol answer with EOSE; Damus returns intermittent HTTP
503 at the WebSocket handshake. IPv4 TCP and verified TLS to Damus
work; the tested IPv6 route fails with errno 101. Neither a successful
TLS connection nor EOSE implies write permission or external client
display. AUTH followed by EOSE is a valid read; the diagnostic sends
neither AUTH nor a signed event.

The existing installation's zap and new local public-name resolver
returns HTTP 200 with the exact associated public key. neu has no
enabled NIP-05 association. The public pinned HTTPS request for both
configured names returns ConnectError / ConnectError. The cause beyond
that exception chain is not established by this log. No identity,
domain, DNS, Cloudflare or key change is justified by this finding.

## Explicit public relay scope

A single installation-wide, authenticated, explicit publication scope
(`nip39_publication_relays` in the existing atomic config) is shared
by all public-key identities. Defaults:

- wss://relay.primal.net
- wss://relay.damus.io
- wss://nos.lol
- wss://offchain.pub

The choice is editable under Details in the address publication dialog
and in the existing identity-proof editor. `POST /api/admin/nip39/relays`
requires Pay authentication, CSRF, explicit confirmation and the previous
scope. It has no publication side effects. Two to eight distinct public
WSS hostnames are required; credentials, queries, arbitrary ports,
local-name schemes and IP literals are rejected. All resolved addresses
are still checked by the existing pinned, no-redirect, verified TLS
transport on each connection. No NWC, Zap, Khatru or default receipt
relay setting is read as the publication scope or changed. Unresolved
pending intents protect their original scope against incompatible
selection changes. No alternative relays are selected automatically.

## Read and conflict handling

`app/backend/nip39.py`: single-kind-10011 REQ; read kind 0 separately
only when no kind-10011 evidence is known or observed. Preserve valid
signed events even if EOSE is missing. Verify event author, kind, ID,
signature, timestamps and size limits; retain canonical signed fields
including all tags, not unsigned relay metadata. AUTH challenge alone
does not invalidate a subsequent EOSE. HTTP 503, other handshake
rejections, CLOSED, invalid response, missing EOSE and unreachability
are distinguished without returning raw exceptions or relay notices.

Use the newest verified event, not the union of historic claims.
Older copies are not a conflict; different newest IDs at the same
timestamp are ambiguous and blocked. At least two complete responses
from distinct configured hostnames are necessary. If a newest event is
known, it must be freshly seen: in a full scope read, in two complete
replies, or matching the previously confirmed local head in at least
one complete reply with quorum. A newly seen version before missing
EOSE can pin the newer head but cannot authorize a replacement alone.
Known invalid/conflicting evidence blocks. No empty or older response
can downgrade a local head. For an initial publication, require at
least two complete paired kind-10011/kind-0 reads. Incomplete scope with
no known head and no inconsistent/observed legacy claims requires an
additional explicit first-publication risk confirmation. Legacy
claims are copied only from a consistent complete baseline; unknown
tags on the kind-10011 head are preserved. Edits and removal require
a complete scope read, a writable known head and the same revision.
Unknown legacy proofs are preserved by the prior WP3a copy mechanism.

Immediately before signing, the POST repeats the bounded read, checks
revision, rechecks identity and authorization, and compares the
persisted evidence. The atomic config mutation also checks context and
evidence under the existing config lock; no lock is held across
network awaits. This detects a stale dialog or a separate config
writer. It cannot provide distributed compare-and-swap against another
Nostr client publishing in the short interval after the final read.
Distinct DNS hostnames and two replies are an operational confidence
threshold, not global Nostr consensus.

## Persistent evidence and delivery

`nip39_publication_evidence` is a private-config, per-pubkey dictionary.
It stores only the most recent validated signed head, its confirmation
state, an optional same-timestamp conflict cutoff, and the exact
pending signed event plus original destination scope. ACK evidence
identifies the exact event, accepted destinations, scope and count.
No signing key, wallet secret or NWC URI is introduced. Generic
setup/config saves preserve the dedicated fields; the existing
owner-only atomic JSON transaction is reused. No database migration or
background task. Evidence is verified when loaded, so malformed
evidence blocks instead of appearing empty. A new process reloads
the same evidence from disk. Shared aliases refer to the same pubkey.
No historical event union or resurrection of removed claims.

Before any network send, durably store the exact signed intent. Send
the same event once per explicitly selected relay using the existing
correlated OK/ID mechanism, bounded in parallel. At least one positive
ACK is a confirmed publication, with the full or partial count and
individual ACK states. Partial ACKs are positive, not an error; zero
ACKs remain unconfirmed. A crash or lost response retains the intent
and blocks a different replacement. A complete valid readback of that
event or a newer confirmed head can reconcile the intent. If no such
readback exists, the conservative pending state remains; the only
current recovery action is explicit re-read. There is deliberately no
automatic retry, re-sign, force-clear, or same-event manual resend in
this implementation. An indefinitely unobservable event may therefore
require a separately approved exact-event repair flow; two empty
responses are never proof that it was not delivered. ACKs do not imply
permanent retention or global synchronization.

Existing backend-scoped Privacy Cleanup intentionally retains shared
Nostr identity configuration, because the public key and its proofs
are not owned by a particular wallet/backend. The publication fields
follow the same scope: they do not contain wallet/history data. The
existing explicit identity-removal transaction drops the local
evidence only when the last resolved identity for that pubkey is
removed, and preserves evidence for other identities. Local removal
does not remove events from Nostr or delete backup copies; a
subsequently reintroduced key must be read from its selected relays
again. No public deletion event is sent.

## Public NIP-05 HTTPS: unresolved, targeted diagnosis prepared

`verify_nip05` still demands a verified public HTTPS response with the
exact name-to-pubkey mapping. It invokes the existing LNURL egress
primitive for the server-derived URL, validates all canonical DNS
answers, pins the preferred public IP, sends the original Host and
TLS SNI, checks certificates/hostname, forbids redirects for this
proof, and bounds response size and total time. The shared LNURL and
Zap transport code is unchanged. The real HTTPCore transport contract
test demonstrates pinned TCP with original verified hostname in the
local test environment (HTTPX 0.28.1, HTTPCore 1.0.9, websockets 12.0).
This does not establish HTTPX 0.29.0 behavior in the live container.

Docker API access was refused in this working session. Hence no
conclusive reproduction or speculative production HTTPS change was
made. `../diagnose-wp3b3-nip05.sh` uses the existing signed checkpoint,
container, original image, mount, port and volume preflight in
check-only mode. It runs only in the two existing containers and
compares the unchanged production request with bounded, individually
pinned, fully certificate/hostname-verified TLS and HTTPX requests
for the fixed test/fresh domains. It validates every DNS answer before
any diagnostic connection, normalizes mapped IPv4 addresses,
distinguishes IPv4/IPv6 candidates, records HTTP status and chained
exception types/numeric error codes (not response bodies, literal IPs,
keys, config or credentials). Redirects are not followed. No secret
or real publication is involved. Obtain this result before deciding
whether the failure is a TCP route, CA/SNI, IP selection, HTTPX or
Cloudflare issue. No fallback to a local endpoint; no TLS downgrade.

## UI, validation and assets

The existing cyan dialog remains. A viewport-bounded border box,
explicit inset, vertical internal scrolling, wrapped controls and
sticky controls on adequate-height displays address the observed
clipping. The dialog displays actual NIP-05 association, public proof,
known claim, relay read/ACK status, and a compact scope selection
under Details. A partial initial read has an additional confirmation.
Read-only states and incomplete edits remain protected. The
existing one-shot check and confetti animate only after at least
one correlated positive ACK on add; a zero-ACK or lost response
never celebrates. No new library, public API exposure or automatic
publication on ordinary identity save. Kind 0, lud16 and kind 1
remain unmodified. The proposed nip05 claim format under PR #2577
remains explicitly identified; client support may vary.

Asset URLs: shared-tools rev 22, nostr-publication rev 2, pay i18n
rev 102 (all admin/public references and PWA regression updated).
1,441 pay keys across English, German, Spanish, French and Polish.

## Local verification and remaining acceptance

Final local log: `../wp3b3-local.y6350X.log`.

- 54/54 targeted Python tests, including 40 NIP-39 tests: signed
  wire fixtures, latest/equal versions, incomplete newer evidence,
  quorum, partial first consent, partial and zero ACK, real fresh
  interpreter reading pending evidence, deliberate claim removal,
  generation/revision conflict, stale config writes, shared-key
  removal, scope isolation and HTTP 503.
- 10 publication UI scenario groups and 7 identity-proof editor
  groups; relevant existing Zap dialog regression passed.
- Three targeted translation/PWA Python tests passed, including
  consistent cache revisions and legacy-cache-only invalidation.
- JavaScript, inline JavaScript, translation generator, shell syntax,
  Python syntax and Git whitespace checks passed.
- Original pinned TLS host and public/mixed DNS egress regressions
  retained. New synthetic tests do not contact any real relay.
- A real viewport/browser layout test remains manual: the installed
  Chromium snap cannot create its runtime directory in this sandbox.

Both WP3b.3 scripts preserve the earlier original-image and container
identity, port, mount, backup, volume, network, environment and
signed-checkpoint guards. No image or container rebuild, new
instance or modified volume is involved.

From Ubuntu, execute:
```bash
cd "$HOME/Documents/Codex/2026-12-20/new-chat-3/work"
bash diagnose-wp3b3-nip05.sh
bash verify-wp3b3.sh
bash restart-wp3b3-test-instances.sh --check
```
Only after reviewing the HTTPS diagnosis (and any necessary approved
minimal fix) and successful release checks, the operator may run
`bash restart-wp3b3-test-instances.sh` without `--check`.

Manual acceptance, with explicit authorization before publication:
verify both instances over local and tunnel access, including zap/new
(correct mapping) and neu (no enabled identity); verify four default
publication relays independent from NWC/Zap; open Details on short
and narrow displays; exercise partial initial consent and a successful
full/partial ACK; reopen/reload and confirm the same signed head;
check existing/unknown claims and strict removal behavior. Verify
actual relay write compatibility and client display separately. Do
not publish with real identities until the maintainer authorizes it.

Files changed in WP3b.3: app/backend/nip39.py, app/backend/app.py,
app/backend/config.py, app/assets/nostr-publication.js,
app/assets/shared-tools.js, app/frontend/{admin/index,admin/relay,
public/index}.html, app/i18n/pay/{en,de,es,fr,pl}.json, generated
app/assets/i18n/pay.js, app/tests/{test_nip39.py,test_zap_activation.py,
nip39_ui.cjs,nostr_publication_ui.cjs}, tests/test_pwa_handoff_assets.py,
this report; operational scripts outside the worktree
verify-wp3b3.sh, restart-wp3b3-test-instances.sh and
diagnose-wp3b3-nip05.sh.

No real Nostr publication, payment, build, container change, commit,
push, release or change to other work packages was performed.

## Maintainer acceptance – 2026-12-28

Status: technically accepted; actual publication and public NIP-05 verification
confirmed in the two existing acceptance instances.

- Original-release runtime: 54/54 passed (../wp3b3-release.HiDftW.log).
  Both targeted UI harnesses, the identity-dialog regression and all three
  host language/PWA checks also passed in that log.
- Public NIP-05 verification succeeds in both installations. The maintainer
  identified an outdated local Pi-hole DNS entry as the earlier ConnectError
  cause. The subsequent read-only probe (../wp3b3-nip05.qmD7Vx.log) records
  successful production pinned HTTPS and verified IPv4 TLS/HTTP 200 for
  both checked addresses. No HTTPS transport change is required.
- The maintainer successfully published a real claim with three of four
  relays acknowledging; the claim was recognized on reopening and visible
  in Amethyst. This confirms actual partial write/readback and client
  visibility in that case, not global replication or general client support.
- Remaining UX and partial-read removal acceptance is handled in WP3b.4.
