# WP3b.0 — LA Wallet UX & Nostr publication research

Date: 2026-12-28. Architecture proposal only; implementation requires maintainer approval.
Branch: `feat/v0.4.6-wp1a`. Signed base: `3700bd55bc3a30e27f6b7fe74b517ea8a0f3b948` (GPG verification successful).
All existing WP3a implementation, tests and reports remain untouched. WP3a release tests passed according to the maintainer; practical acceptance is pending.

## 1. Verified upstream behaviour

Official repository: [lawalletio/lawallet-nwc](https://github.com/lawalletio/lawallet-nwc).
The implementation examined is pinned to commit
[`b8038d1f91151c6f59f17a61f5420cc0686081a2`](https://github.com/lawalletio/lawallet-nwc/tree/b8038d1f91151c6f59f17a61f5420cc0686081a2).
The merged [feature PR #452](https://github.com/lawalletio/lawallet-nwc/pull/452)
and [v2.12.0 changelog](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/docs/changelogs/v2.12.0.md#L25-L29)
identify exactly the feature described by the maintainer.

| Aspect | Actual implementation |
| --- | --- |
| Trigger | Admin shell and wallet home mount the dialog. After authentication, the primary Lightning address comes from /api/users/me. Account transfer suppresses the prompt. After 1.5 s, the app reads the user's claims; if the address is missing, it offers publication. Unreadable state does not trigger a prompt. |
| Presentation | Rounded responsive modal; avatar and address in a tinted identity card, a pending ring, brief plain-language headline and explanation, primary publication action and dismissal. Raw tag preview is optional. Signing and sending have separate busy states. |
| Identity | Authenticated account's public key and primary address; use current client signer or request an unlock. The claim writer derives the author from that signer. |
| Publication | Kind 10011 only for this modal. Re-read claims immediately before signing; preserve content and other tags; use a timestamp newer than the observed event. The existing claim is a no-op. |
| Relays | Browser-side nostr-tools SimplePool; default relays are relay.damus.io, relay.primal.net, nos.lol, relay.snort.social and relay.lawallet.ar, all WSS. Six-second read wait per relay; accepts latest event from available responses. No-answer/no-event is an error. |
| Success | At least one successful relay publication suffices; other sends finish in the background of that operation before sockets close. No independent proof of universal dissemination or public address verification is implied by an ACK. |
| Known address | Per-device localStorage stores claimed/dismissed state keyed by pubkey and lower-case address; existing claims discovered by relay read also mark claimed. Wallet badge uses this cached state, not a fresh HTTPS proof. |
| Re-publication | Edit profile reads claims and allows adding/removing the primary-address claim using a switch. Unchanged claims are not re-signed. No dedicated forced re-publish of an already present claim was found. |
| Animation | One-shot check and ring effect; 28 small theme-coloured CSS confetti particles (no added animation dependency); reduced-motion preference respected. |

Source positions:
- [Dialog, trigger, signer and publication](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/components/wallet/home/nip05-claim-dialog.tsx#L27-L104);
  [identity card and confirmation](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/components/wallet/home/nip05-claim-dialog.tsx#L108-L210);
  [animation](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/components/wallet/home/nip05-claim-dialog.tsx#L214-L285).
- [English copy](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/lib/client/i18n/en/home.ts#L35-L54) (short invitation, publication and success; no technical input).
- [Default relays](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/lib/nostr/profile.ts#L8-L14);
  [ACK and read policy](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/lib/client/nostr-publish.ts#L142-L247);
  [claim mutation](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/lib/client/nostr-publish.ts#L249-L279).
- [Claim-status storage](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/lib/client/nip05-claim-status.ts#L7-L74);
  [profile editing](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/components/admin/edit-profile-dialog.tsx#L337-L359).
- [Admin mount](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/components/admin/admin-layout-shell.tsx#L256-L259),
  [wallet mount](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/components/wallet/home-screen.tsx#L493-L497).
- [Official architecture documentation](https://docs.lawallet.io/docs/architecture/nostr-identity-claims).

The PR describes a local browser demonstration; its description does not supply
a screenshot of the original flow. The precise current design and animations
are verified from source, not a new live publication or a reconstruction of the
user's actual events. The original prompt can disappear exactly as the user
observed because its address has already been claimed.

## 2. What is published — important protocol distinction

The LA Wallet feature uses the following proposed extension to NIP-39:

```json
{"kind":10011,"tags":[["i","nip05:example.com","alice"]]}
```

This illustrative fragment omits the real event's author, timestamp, content,
ID, signature and other preserved tags. The domain is the indexed identity;
the local part is its proof. A client finds members of a domain using a
kind-10011 filter on `#i`, and verifies an individual claim via
`https://<domain>/.well-known/nostr.json?name=<local-part>`.
The returned names mapping must match the signing public key. An i-tag needs
no externally posted message or Gist for this claim type.

Sources: [NIP-39 current draft](https://github.com/nostr-protocol/nips/blob/master/39.md),
[NIP-05](https://github.com/nostr-protocol/nips/blob/master/05.md),
[extension proposal #2577](https://github.com/nostr-protocol/nips/pull/2577)
(GitHub API: open, not merged as checked on 2026-12-28),
[pinned tag helpers](https://github.com/lawalletio/lawallet-nwc/blob/b8038d1f91151c6f59f17a61f5420cc0686081a2/apps/web/lib/nostr/identity-claims.ts#L1-L57).

| Operation | Nostr semantics | In the LA Wallet claim dialog? |
| --- | --- | --- |
| Advertise a NIP-05 address | Kind 10011, proposed nip05 claim | Yes |
| Set primary profile NIP-05 / Lightning address | Kind 0 metadata (`nip05` / `lud16`) | No; independent profile-writing function at nostr-publish.ts:72–140 |
| Announce something in social feeds | Kind 1 text note | No |
| Link GitHub, X and other external accounts | Kind 10011, other i-tag types with platform-specific proofs | Preserved; no additional proofs created by this flow |

This explains why the WP3a screen can show `nip05:` claims. It also explains
why the new feature is not equivalent to changing a client's default zap
address or posting to a timeline. Clients must implement the proposed
extension to present/verify it natively. WP3a established generic kind-10011
support in Amethyst's source, not support for this proposed claim specifically;
Primal display is likewise not verified. Do not promise that every client
shows the claim or that relay publication proves external verification.

## 3. WP3a inspection and practical findings

- Reuse `app/backend/nip39.py` and `app/backend/app.py:2676–2808`:
  authenticated, CSRF-protected no-store read/write, registered profile
  resolution, exact matching existing signing key, bounded DNS-pinned public
  WSS transport, event/signature validation, operation lock, revision-bound
  pre-sign re-read, preserved unknown/legacy claims, bounded ACK collection.
  No new signer, key storage, background process, or provider credentials.
- `Publication relays`: in `app/frontend/admin/index.html:2272–2277` the URL
  list is inside a nested, initially closed details element. The successful
  read populates its text in `shared-tools.js:2300–2301`. The backend rejects
  an empty relay scope rather than returning an empty list (app.py:2680–2723).
  Thus the collapsed label can appear blank even with an effective relay list.
  A genuinely empty expanded list cannot be established from the reported
  observation; a failed/invalidated read clears the displayed value. Show
  scope/count and individual read results with an obvious disclosure control.
- Editing blocked: `nip39.py:141–173,191–221` requires a valid EOSE from
  each configured public relay and authenticated events; any missing/invalid
  response makes the snapshot incomplete. Different observed versions also
  block mutation. The UI hides the editor unless state is ready and the
  signer matches (shared-tools.js:2295–2314). Timeout, TLS/DNS/connect failure,
  CLOSED, malformed or oversized event/frame, conflicting versions and
  exhausted frame budget are all collapsed to a single incomplete result.
  The specific live failure cannot be inferred. The combined two-filter REQ
  also deserves focused protocol coverage (WP1e.3 previously found relay
  filter restrictions); separate bounded reads if proved necessary, not a
  security bypass. Expose sanitized per-relay outcomes; no raw relay
  messages, sensitive URLs/tokens or new arbitrary network targets.
- `nip05:` display: `nip39.py:20,185–189` recognizes only the six standard
  platforms as editable. `shared-tools.js:2272–2287` renders all claims as
  text. The proposed extension is therefore intentionally unknown and
  protected, not accidentally deleted. Display well-formed claims as
  human-readable addresses, preserve original tags and handle unrecognized
  forms read-only. Critically, change_event's existing duplicate rule
  compares tag[1] only (nip39.py:224–245); a domain can have multiple names
  on the same key. The dedicated NIP-05 path must compare the exact
  (domain, local-part) pair, not reject every second claim for that domain.
- LA Wallet's latest-observed/at-least-one-ACK policy is weaker than WP3a's
  complete consistent snapshot/all-ACK policy. Do not copy it silently.
  Keep current protection against unobserved, contradictory or stale claims.
  EOSE and positive ACKs are scoped observations, not a global atomic lock
  or a permanent guarantee. Unknown tags/content must survive without
  modification, including additional proof fields and older kind-0 claims.

## 4. Recommended BOLT12 Pay UX

Use the existing Lightning Address Manager, not another manager. Place a
visible cyan Nostr publication action on each eligible standard/individual
Lightning address card (public/index.html:1549–1551, 2339–2350, 2500–2530).
Use the existing responsive dialog conventions, identity status points,
identity shortcut and five-language infrastructure. Use an original
BOLT12 Pay visual treatment, not a screen-for-screen copy of LA Wallet.

1. Click **Publish on Nostr**. A short progress state reads the relevant
   claims on demand. No automatic publication on load, save or restart.
2. Present one friendly primary view: "Make your address discoverable on
   Nostr", a clear illustration/icon, the selected address prominently,
   the actual NIP-05 identifier and resolved Nostr profile (npub shortened
   visually, full value available), and a concise statement that other
   linked identities remain untouched. **Publish on Nostr** and **Cancel**.
   Optional details show the tag, relay scope and per-relay diagnostics.
   No username, Gist, copy/paste proof, or manual profile selection.
3. Re-read and validate on confirmation. Display pending state without
   duplicate submissions. Only after confirmed publication show the
   original cyan/green success treatment and short confetti animation,
   respecting reduced motion. Update the invoking card. Existing claim
   is a no-op with a distinct already-published status, not another event.
   Partial/no ACK => publication unconfirmed, with a read-only refresh
   action. Conflicts or incomplete reads => explain and retry the read;
   no automatic new signature or change to relay settings.

The new shortcut uses the same server-side target resolution as the Nostr
identity dialog (`_zap_activation_target`, `_zap_activation_view`,
app.py:7225, 7442ff; `_global_nip05_domain`, 7284ff).
Unlike LA Wallet, BOLT12 Pay can use a separate global NIP-05 domain.
Verify the actual saved mapping, not merely the Lightning address text:
`_nostr_well_known_data(cfg, alias)` (app.py:12462ff) must map the actual
identifier to the chosen author, including referenced profiles and
NIP-05-only identities. Do not conflate Lightning address, BIP353 offer
domain and NIP-05 identifier, or the effective Zap key with a different
NIP-05 key. When the domains differ, prominently disclose both and claim
only the real NIP-05 identifier; if not configured or no matching signer,
offer the existing identity settings shortcut rather than silently changing
domains, enabling NIP-05/Zaps, creating keys or claiming an unrelated address.
Keep private-mode publication restrictions. A local configuration mapping is
not proof that the external HTTPS endpoint is accessible; never label it
externally verified based on that alone. The extension's client verification
is sufficient for the first implementation; no arbitrary proof-URL fetch.

Retain the six-platform editor as an advanced external-accounts function
with understandable platform instructions (e.g. GitHub Gist is a public
text snippet proving control of the GitHub account). Render NIP-05 claims
readably there too. No blanket removal of WP3a, no kind-0 rewrite, no
kind-1 post, no automatic public relay expansion. Explicit removal of a
specific address claim can be offered from its publication dialog with
confirmation; distinguish that from removing the Nostr identity or address.
Existing signed claims can remain on relays even when the local mapping
changes; do not silently revoke or claim external authoritatively verified state.

## 5. Proposed WP3b.1 scope and acceptance

Approval requested for a compact per-address publication flow and the
small server-side extension described above, not a new social client.

- Reuse read/publish API and existing transport; a dedicated explicit,
  server-derived nip05 operation or narrow extension to the existing
  contract is preferable to accepting arbitrary new tag strings from the
  browser. Re-check the saved address/domain/mapping, signer and revision
  before signing. Preserve full read/ACK security policies and all other tags.
- Add a readable relay-scope summary, sanitized failure categories and
  read-only retry; do not silently skip an unavailable configured relay.
- Add the visible standard/alias card action and responsive modal, five
  translations, reduced-motion success effect, consistent asset revisions.
  Keep old external identities management available as an advanced function.
- Focused synthetic tests: correct kind/tag, same-domain distinct aliases
  on a shared key, duplicate no-op, selective removal, preserving unknown
  proofs/legacy content, NIP-05 versus Lightning domain, disabled/mismatched
  NIP-05, shared signer binding, auth/CSRF/private mode, stale snapshots,
  invalid/conflicting/incomplete reads and partial ACK, explicit confirmation
  and cancellation, failure states/no misleading success, responsive/
  reduced-motion behaviour, all languages and cache references.
- Subsequent manual acceptance on both existing test instances with
  explicitly authorized test identities; verify actual relay ACK/claims
  and client presentation separately. No assumed support from every Nostr
  client. Actual external verification and feed announcement are separate
  features, not necessary for this work package.

No code, runtime, Nostr event, test data, configuration or container was
changed during this research. No tests repeated, builds, commits or pushes.
Only this architecture report was added. Await the maintainer's decision
before starting WP3b.1.
