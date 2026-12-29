# WP3b.2 — Nostr publication reliability: diagnosis and architecture

2026-12-28. **Analysis only; implementation requires maintainer approval.**
Branch: `feat/v0.4.6-wp1a`. Signed base:
`3700bd55bc3a30e27f6b7fe74b517ea8a0f3b948`. Branch, HEAD, GPG signature
and working-tree diff checked. All earlier uncommitted WP3 code/reports retained.

The existing WP3b.1 release log (`../wp3b1-release.18NByL.log`) records
45/45 runtime tests, eight address-publication UI groups, seven NIP-39 UI
groups, the identity-dialog regression, language/cache checks and successful
completion. This is not evidence of live relay interoperability. Nothing
was rerun for this analysis.

## 1. Verified practical observations

| Case | Finding | Assessment |
| --- | --- | --- |
| Fresh installation | Public NIP-05 proof passes; Primal/offchain complete, Damus/nos.lol connection errors, Alby subscription closed | Maintainer's observation; strict all-relay policy blocks the operation despite two complete reads |
| Existing installation, zap | Public proof unavailable in BOLT12 Pay | Public JSON is reachable and contains the correct identity from an independent browser |
| Existing installation, neu | Missing identity | Screenshot shows that the distinct alias neu has grey Identity and NIP-05 status indicators; local and public named endpoints both return an empty names map |
| Existing installation, new | Shared profile zap, public proof unavailable in dialog | Screenshot at 11:38 confirms the actual selected name is new, not neu. Both its local and public JSON map to the same pubkey as zap; that pubkey encodes to the npub shown in the screenshot |
| Existing installation, new, expanded details | Primal, Damus, nos.lol and offchain now complete; only Alby closed/rejected | Screenshot evidence. Damus and nos.lol are not demonstrated to be permanently incompatible |

Live read-only browser observations (not from the container's Python network):
each name was requested at both
`http://127.0.0.1:18049/.well-known/nostr.json?name=<name>`
and `https://test.alex71btc.com/.well-known/nostr.json?name=<name>`.
The visible results at both destinations agreed: zap = nonempty map, new =
same pubkey as zap, neu = empty map. The pubkey was encoded to npub locally
and matched against the screenshot. No private key, full public key, API
credential, response body or other configuration is reproduced in this report.
The browser's successful JSON display proves reachability from its network,
not that the server's pinned HTTPX connection succeeded or that a historical
request did not fail. It also cannot prove HTTP redirect/header behaviour
from the actual production request.

**Identity discrepancy:** the latest screenshot distinguishes two different
names. There is no confirmed green-status/missing-identity contradiction
for the same saved alias. No identity alteration is justified. The working
shared-profile resolution for new must be preserved. In addition, the card
indicators are local configuration status, not public HTTPS proof or
publication signer availability. If a freshly loaded card and the same
alias request genuinely disagree, capture the exact alias/error code and
compare config snapshots; do not make a silent key substitution.

## 2. LA Wallet — reverified actual implementation

Re-read the official repository through GitHub. Both current default-branch
file blobs match the previously inspected feature commit
`b8038d1f91151c6f59f17a61f5420cc0686081a2`:
`nostr-publish.ts` d82ee6908323d5bdfc44fb74336918d9a52a5082 and
`profile.ts` 60e10ae45f9af89b561b9a8c8a6ef00b06cdd86a.

- [Default profile relays, profile.ts:1–14](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/lib/nostr/profile.ts#L1-L14):
  Damus, Primal, nos.lol, Snort and relay.lawallet.ar. These are the shared
  public profile relays, not Alby's NWC endpoint or an NWC connection's relay.
  The source comments note possible write rejection of fresh identities on
  nos.lol; this is not evidence about our current read failure.
- [nostr-publish.ts:142–247](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/lib/client/nostr-publish.ts#L142-L247):
  browser-side SimplePool, one kind/author/limit filter per relay, six-second
  read wait, reports missed responses. It retains the newest received event
  by timestamp, including received events before incomplete relay completion.
  If there is no event and no relay supplied EOSE, the read fails; otherwise
  even a single EOSE with no event can be taken as an empty result.
  The kind-10011 path does not require the stricter quorum checks used by
  LA Wallet's separate kind-0 editor and does not explicitly resolve
  equal-timestamp differing event IDs. Older copies are not unioned.
- [nostr-publish.ts:249–279](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/lib/client/nostr-publish.ts#L249-L279):
  immediately re-read existing claims, retain other tags/content, change only
  requested tag; no new signing for an already present claim. Timestamp is
  at least one second later than observed version. One successful relay
  acceptance is sufficient; others finish best-effort before pool cleanup.
- [Official LA Wallet architecture](https://docs.lawallet.io/docs/architecture/nostr-identity-claims)
  describes this explicit kind-10011 flow and the proposed NIP-05 claim
  extension, not a kind-1 post or a change to kind 0.

This design is more available but cannot prove that a silent relay does not
contain a newer event. Its first-publication rule can overwrite unknown claims
on an unavailable relay if a newly signed replacement later propagates there.
One ACK cannot establish global publication. These limitations are not LA
Wallet defects demonstrated in practice; they follow from the protocol.
Do not adopt the singleton-empty/first-event policy blindly.

## 3. Transport and NIP-05 diagnosis

Current BOLT12 Pay (line numbers for this worktree):

- `app/backend/app.py:2680–2747`: publication scope is the union of effective
  configured profile relay lists sharing the same pubkey. The default list
  (1820–1848) includes Alby because it is also used in existing Nostr-related
  workflows. No distinction is made for kind 10011 capability.
- `nip39.py:214–262`: public WSS, one REQ with separate kind-10011 and kind-0
  author filters. DNS, TCP, TLS, upgrade and initial send errors are collapsed
  into the same unreachable outcome; CLOSED and connection termination have
  a single category. A valid signed event received before missing EOSE is
  discarded by the current read return contract. This is unsuitable as an
  authoritative empty read.
- `zap_relay_security.py:23–82`: Docker IPv4-mapped resolver addresses are
  canonicalized and deduplicated as WP1e.2.1 requires, all resolved peers are
  checked, the first IPv4 (or IPv6 if no IPv4) is pinned; original Host and
  TLS server name retained, redirects denied. No alternative peer is tried on
  failed connection. Certificate verification is not intentionally disabled.
  WP1e diagnostic (`relay_diagnostics.py:105–166`) has more specific
  DNS/TLS/certificate/upgrade outcomes. Generic reachability and a successful
  NWC-shaped REQ are not kind-10011 read/write compatibility.
- Alby is a specialized NWC relay. Its [published restrictions](https://guides.getalby.com/developer-guide/developer-guide/nostr-wallet-connect-api/building-nwc-wallet-services/alby-nwc-relay)
  constrain author/tag, filter and kind counts and rate. WP1e.3 verified
  a generic filter mismatch and multi-pair filter limitation; separate filters
  in one REQ worked for the tested NWC kinds. The present combined REQ already
  has an author constraint, but kind 0/10011 are different from NWC.
  Neither the previous tests nor the observed CLOSED establish which rule
  was responsible. Single-kind A/B is needed; no extra random tag constraint
  on a real claim lookup (it would filter out genuine events), no AUTH signing,
  no generic relay validation changes.
- `app.py:2791–2812` checks the saved address via `_zap_activation_target`,
  resolves the existing profile via `identity_recipient`
  (`zap_notifications.py:49–55`), compares name-specific
  `_nostr_well_known_data` (12560–12612) to that key. The green card
  (`_manager_identity_status`, 7293–7308; `zap-activation.js:3–21`)
  uses the same association but no network proof. For the screenshot's
  new mapping, the local resolver already succeeded before attempting HTTPS.
- `nip39.py:101–125` uses `lnurl_egress._request_hop` with the exact
  saved NIP-05 HTTPS domain/name; 8-second total budget. All DNS results
  validated (mapped IPv4 normalized), pinned destination, original Host/SNI,
  verified TLS, no environment proxy, HTTP 200 required, maximum 1 MiB,
  explicit identity encoding/no compression; redirects forbidden.
  Network/HTTP/policy exceptions and non-200 status currently collapse into
  proof_unavailable. The local and public browser responses for zap/new
  do not prove which of these conditions failed inside the container.
  Specific hypotheses include DNS view, first resolved peer failure,
  certificate trust, Cloudflare bot/HTTP policy or unexpected compressed
  response. None is established by the screenshot. Redirects must remain
  rejected per [NIP-05](https://github.com/nostr-protocol/nips/blob/master/05.md#security-constraints).
  Do not substitute local HTTP success for verified public HTTPS or change
  the domain, TLS validation or Cloudflare configuration.

Actual execution boundary: sandbox Python getaddrinfo returned gaierror
errno -2 for all five relay hostnames and test.alex71btc.com. Docker API
access to the existing containers was denied. This is a local environment
restriction, not evidence that these services have no DNS records. The
independent browser could read the NIP-05 JSON as described above; it did
not run the container's HTTPX/WebSocket implementation. Therefore the exact
Damus/nos.lol original transport failure and zap/new in-container HTTPS
exception remain **unverified**. The latest screenshot demonstrates four
complete relay reads, not a new successful publication.

Prepared `../diagnose-wp3b2.sh` (outside repository): validates the existing
signed checkpoint, immutable container IDs, image, ports, mounts, volumes
and stopped backup via the established restart script's check-only mode.
Runs bounded read-only diagnostics in both existing containers, no app
import/startup, no secret store read, bytecode writes, EVENT, AUTH, payment,
config write or restart. Compares v4/v6/mapped DNS counts, validated pinned
TCP/TLS and upgrade stages, two-filter vs single-kind subscriptions when
needed, with random synthetic author; no real Nostr event content printed.
For the existing instance, checks zap/new/neu association categories and
local named endpoint; uses the exact pinned HTTPX proof transport for
the configured test domain, with sanitized response status/exception
classification. If a different configured domain is detected it is not
contacted automatically. Optional argument is the actual Fresh test alias;
without one only relay diagnostics are requested there. Shell and embedded
Python syntax checked; not executed because Docker access is denied here.
No regression test campaign.

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/diagnose-wp3b2.sh"
# Optional: supply the actual fresh test alias as the single argument.
```

The generated log contains only categories, counts, public test hostnames
and sanitized error metadata. Review it before implementing transport fixes.

## 4. Recommended availability and conflict policy (requires approval)

The main design error is coupling **all-relay read completeness** to any
legitimate mutation and **all-relay ACK** to any success. Keep strict
authentication, signer binding, CSRF, NIP-05 proof, private mode, bounded
SSRF/TLS/pinning, validated signatures/limits and explicit confirmation.
Separate evidence from availability; no automatic fallback to arbitrary
public relays.

### Scope and reading

Keep existing configured profile relay URLs and all Zap/NWC settings.
Define a logical identity-publication scope, with existing configured public
general-purpose identity relays as first choice. Specialized/unsupported
NWC endpoints can be optional/read-diagnosed instead of a required write
destination, once the A/B evidence establishes the limitation. No automatic
addition of LA Wallet relays, no silent exclusion of a previously used
identity relay from conflict evidence or expansion of publication targets.
Expose the actual public scope under Details, optional explicit changes
there if necessary. No new manager or mandatory configuration layer.

First look up kind 10011 separately with exactly author/kind/limit; preserve
legacy kind-0 lookup for first publication only (separate bounded subscription,
same connection if practical). Keep a validated event received before EOSE
as evidence of a head; distinguish positive evidence from a complete empty
response. Retry a read only explicitly or as a bounded same-operation
transport failover before sending any EVENT, using already validated
public IP inventory and the same original TLS identity. Only implement
peer failover if measured transport evidence justifies it.

Read state suggestions (not final API names):
- Complete: all relays in the stated read scope supplied valid EOSE.
- Partial: some completed, others unavailable/restricted/timeout.
- Unknown: no complete read, unverifiable/invalid or conflicting evidence,
  or an unresolved local publication; cannot sign on that basis.
- Select unique highest valid timestamp for replaceable kind 10011; an
  older copy on a slow relay is expected propagation lag, not by itself a
  conflict. [NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md#kinds)
  defines ordering by time and lowest ID for equal timestamps. Keep explicit
  conflict blocking for distinct IDs at the newest equal timestamp rather
  than signing through a concurrent edit. Do not union old tags: an absent
  tag may have been intentionally deleted. Never treat invalid signatures,
  malformed event or unresolved newer partial data as absence.
- Bind revision to author, scope, complete/incomplete evidence, observed head
  and selected claim. Re-read immediately before signing and reject stale
  changes; no timestamp escalation to overwrite a newly discovered event.
  Preserve untouched tags, unknown claims and event content exactly.

### Narrow partial-read policy

Proposed explicit policy for **add** only, conservative compared with LA
Wallet: if the full read is complete and consistent, proceed as before
with the newest validated head. In a partially readable scope, require at
least two different configured public relay hostnames with complete EOSE,
no invalid/conflicting evidence, and either the same newest signed
kind-10011 head confirmed by two relays or a fresh complete response matching
the last locally known signed head. A count of hostnames is only a practical
confidence threshold, not a distributed consensus guarantee. A
higher/newer unknown head or loss of the known head blocks until resolved.

For first publication with no kind-10011 event on the two or more completed
reads and no previously known head/pending event/ambiguous legacy evidence,
enable only after a short **explicit initial-publication confirmation**:
some relays could not be checked; unseen external claims may exist. Offer
re-read rather than forcing consent. One empty response is never sufficient
for an incomplete scope. If all selected relays responded, existing full-read
initial creation semantics apply (a deliberately configured single relay is
not the same as a partial read of several). Existing legacy claims retain
the disclosed migration-by-copy behaviour, with a consistent legacy baseline;
incomplete legacy evidence/conflict blocks rather than assuming it is empty.
This partial-empty risk is unavoidable without knowledge of all relays or
provenance of a never-used key; it must be accepted by the maintainer, not
hidden under a generic Publish button.

Keep stricter full-read/revision requirements for edit/remove initially.
If a partial snapshot has valid but differing newest candidates or lacks a
known head, show read-only details and safe refresh; no speculative union,
key change, DNS change or automatic resubmission.

### Local evidence and ACK

For restart-safe protection, recommend a **small additive per-pubkey
publication checkpoint**, not a new general Nostr database or worker.
Store the validated signed head last known at explicit publication,
plus an exact pending signed event and per-relay ACK outcome while uncertain.
These are signed/public event data, not signing keys, credentials or new
wallet identity. Bind to pubkey, event ID, timestamp and scope. Store the
intended event before any relay send to survive response loss/process abort.
A pending event is not evidence of accepted publication. Subsequent
empty/older reads cannot authorize creating a new replacement over known
data. Reconcile against fresh validated reads; when safe and expressly
requested, re-send the identical signed event, not a newly timestamped
event. A newer or conflicting observed event stops that repair. No automatic
retry, re-sign or background synchronization. Protect checkpoint access and
privacy cleanup; clearing local evidence cannot delete public Nostr events.
This persistence is proposed for approval only; no migration or schema work
now. Without it, partial-empty after reload/restart can forget an earlier
confirmed publication. If the maintainer prefers no persistent evidence,
keep partial-empty creation blocked except the explicit initial-publication
risk choice and acknowledge loss of that restart protection.

After safe pre-sign checks send once to eligible explicitly scoped public
relays, with bounded parallel ACK collection. At least one correlated positive
OK for the exact ID is enough for the positive **published on N/M relays**
state (and animation); other failures remain visible. Distinguish:
- all relays ACKed (publication acknowledged by all scoped destinations);
- one or more ACKed, others missing (published on reachable destinations,
  global state unknown);
- no ACK or lost response (unconfirmed; do not claim failure or success);
- all scoped readbacks show the exact ID (fully synchronized *within that
  scope*, not globally). All ACKs alone do not prove subsequent readback or
  permanent retention. Fresh readback of a known ID is positive evidence even
  if its ACK was lost. Keep manual refresh/explicit repair, not endless polling.

### UI

Preserve the accepted cyan dialog; separate public NIP-05 proof, local
signer, per-relay read state and publication state. Display compact
incomplete-scope notice and the explicit confirmation only when necessary.
Technical error categories under Details. For the user's 11:38 screenshot
the title/icon above the address are clipped on expanded details.
The publication dialog CSS (public/index.html:806–839) sets fixed positioning
and max-height/overflow but lacks the explicit viewport inset, box sizing
and sticky controls used by the proven Zap dialog (479–493).
Recommend the same bounded viewport/inset approach with a scrollable internal
body, fixed or sticky headline/footer where height permits, final action
rows wrapping, reset scroll at open and sensible focus/scroll padding.
No change to the overall appearance. Exact browser layout cause to confirm
in a targeted narrow/short viewport test, not a claim that one CSS property
alone resolves it.

## 5. Minimal ordered follow-up after approval

1. Run the provided diagnostic once from the host; fix only confirmed
   NIP-05/relay transport defects with sanitized diagnostics; do not weaken
   TLS/public-address policy or switch global defaults.
2. Agree on the availability thresholds, explicit first-publication risk
   consent, logical relay scope and proposed small persistent head/pending
   record. Implement single-kind reads, NIP-01 latest-event evidence,
   scoped partial-ACK reporting and safe readback/retry only as approved.
3. Fix clipped dialog, five locales and affected asset revisions. Keep the
   existing WP3a editor, payment/identity/NIP-05/Zap/NWC paths unchanged.
4. Targeted synthetic tests: two complete/three unavailable, one complete
   empty, all unavailable, two matching + older copy, newer event before
   missing EOSE, equal-timestamp conflict, partial empty with known head,
   first creation consent, legacy claims, partial ACK/lost ACK, restart,
   exact-event re-send and concurrent update, SSRF/pinning/TLS negative
   cases, alias new/neu separation, proof failures, short viewport.
   Actual publication only in subsequent expressly approved practical tests.

No productive code, test container, DNS, Cloudflare, key or identity changes;
no real Nostr publication, build, commit or push. Added only this report to
the worktree and a diagnostic-only script outside it. Await maintainer
approval of the proposed policy and the in-container diagnostic results.
