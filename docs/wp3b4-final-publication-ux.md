# WP3b.4 – Final publication UX and removal reliability

Date: 2026-12-28. Starting signed checkpoint:
`3700bd55bc3a30e27f6b7fe74b517ea8a0f3b948`,
branch `feat/v0.4.6-wp1a`. All previous uncommitted WP3 work is retained.

## Accepted WP3b.3 baseline

The maintainer confirms all 54 release-runtime tests, public NIP-05 HTTPS
verification on both installations, a real 3/4-relay publication, readback
of published claims and visibility in Amethyst. The old Pi-hole DNS entry
was the operational cause of the earlier public HTTPS error. The subsequent
read-only HTTPS probe succeeded; the pinned transport remains unchanged.
See the WP3b.3 report and its acceptance-log references.

## Removal safety

The read snapshot now exposes `can_remove` separately from `can_edit`.
For a partial read it requires state `ready`, at least two completed
reads of the same latest valid signed kind-10011 event and an actual event.
The existing readiness checks require at least two complete replies and
exclude invalid evidence, unresolved equal-time conflicts and unresolved
pending publications. The candidate selection includes any newer signed
event observed before EOSE and persistently known newer local evidence.
Consequently a local cached match alone, or two complete reads of different
heads, is insufficient for a partial removal. Full-read behavior and strict
edit conditions are retained. The removal permission participates in the
revision, and the fresh snapshot and identity/signer checks immediately
before signing still apply. A degradation in the evidence between preview
and confirmation blocks the operation.

The operation modifies only the explicitly selected claim (including the
unique domain/name pair for address claims), retaining other claims,
unknown extension tags and the original content. It sends one signed
replacement to the selected publication relays, independent of NWC and
Zap configuration. One correlated positive ACK is sufficient to report
confirmed removal on the acknowledging relays; partial confirmation is
shown with the count, never as global removal. Historical copies may
remain. Zero ACKs retain the existing pending protection and require
a readback, not a new automatic signing attempt. NIP-05 proof still
must be verified for addition; an existing claim can be removed without
a currently reachable public NIP-05 endpoint, subject to all mutation
and signing guards.

## Signer mapping: verified source behavior and outstanding live diagnosis

Both NIP-39 and the existing address identity configuration resolve the
same saved source via `zap_notifications.identity_recipient` and normalize
its public key. The only existing authorized local signer candidates are
the notification and app signer. `_get_secret` uses each environment
override, otherwise the existing encrypted secret store; its locked/empty
state can make a stored signer temporarily unavailable. The resolver
derives each candidate's x-only public key and only returns it if it matches
the exact selected identity. The existence of an app signer for Zaps
does not establish control over a different, externally supplied pubkey.

There is no demonstrated source-level discrepancy warranting altered
key mapping. The old Fresh UI report alone does not establish whether
the selected identity is external, the available keys differ or the
store is locked. The actual container cannot be queried here because
Docker socket access is denied. No private keys were read from the
acceptance instances, printed, exported, generated or imported; no
stored assignment was modified.

The authenticated no-store read responses now include only category-level
`signer_diagnostic` information: notification/app each
`match`, `other`, `missing`, or `invalid`, and the boolean store-lock
condition. Both dialogues display it only in Details. The key sources
and priority are unchanged; no new signer or mandatory nsec input.
A user with only a public identity sees a plain-language explanation
that a matching personal signer is required. NIP-46/Amber remains WP4.

For the actual Fresh diagnosis, open the relevant address publication
dialog and expand Details after deploying this change. Report only
the two signer categories and key-store state. No key or identity string
is needed. The pre-update equivalent read-only comparison can be done
with the existing authenticated identity/status endpoints, comparing their
npubs locally without outputting them. If a candidate matches but the
actual publication remains blocked, stop and investigate that discrepancy
before modifying key resolution.

## UX and accessibility

The address and advanced identity controllers share an application-owned
confirmation modal; remove, generic proof updates, partial first publication
consent and publication-relay selection require explicit acknowledgement.
Cancellation (including Escape) issues no write. The controllers guard
against double submission and recheck the selected snapshot after awaiting
confirmation. All relay content and confirmation messages use text nodes.
The dialog has a viewport-constrained internal vertical scroll area,
wraps long content and actions, no sticky footer covering fields, and
a dark relay textarea. Diagnostic messages explain what to check.

The existing address addition celebration appears only for correlated
positive ACKs, including partial success; removal receives explicit
acknowledgement text without a publication celebration. The finite CSS
animation uses 60 particles in two side bursts, six colors (cyan, gold,
green, red, blue and white), three shapes, varying sizes and a large
animated checkmark; no new dependencies or timers. Under reduced-motion
preferences the particles are not generated and the check is static.
All five translations and the canonical generated catalog are updated.
Cache URLs: shared-tools rev 23, nostr-publication rev 3 (now shared by
both admin and public), pay rev 103 (also Relay Manager).

## Verification

The local focused script passed 39 Python tests (NIP-39 API including
three new partial-removal tests, existing relevant relay/identity
regression coverage, shared-pubkey privacy cleanup), 13 address-UI
scenario groups, eight advanced-identity UI groups, one existing
identity-dialog harness, three host language/PWA checks (two PWA),
all JS and inline-script syntax checks, and catalog validation
(1,453 pay keys × five languages). See `../wp3b4-local.qE0JZN.log`.
New tests explicitly verify a 3/4 ACK with preservation of other tags
and content, two completed but only one matching latest head, degraded
evidence between preview and sign, newer cached evidence, no-ACK
pending protection, partial remove versus edit, confirmation cancel,
double click, Escape, reduced motion and multicolor/two-sided animation
properties. UI layout checks are DOM/CSS source assertions, not a rendered
mobile visual acceptance. Actual pixel-level scroll/dark-mode/animation
acceptance remains manual.

The original release image cannot be executed here due to denied Docker
socket access. The prepared release script uses the same fixed image
digest, read-only source mounts, isolated tmpfs and network=none.
Its Node and PWA checks run on the host. The restart script inherits the
previous HEAD/branch/signature, locks, backup, mount, container identity,
image, port, volume, network and configuration guards; it only restarts
the existing instances when explicitly called without --check.

From Ubuntu:
```bash
cd "$HOME/Documents/Codex/2026-12-20/new-chat-3/work"
bash verify-wp3b4.sh
bash restart-wp3b4-test-instances.sh --check
bash restart-wp3b4-test-instances.sh
```

Manual acceptance after successful release verification:
1. Fresh: open the affected address, inspect only anonymized signer
   categories in Details, confirm matching authorized signer or explain
   read-only external identity. No automatic import or rotation.
2. On the existing published claim, with three of four relays answering
   identically, verify Remove is available. Cancel first (no write).
   Explicitly confirm removal only if the maintainer wants the actual
   public claim removed; verify count, preserved other claims and
   subsequent readback. Do not expect historical copies to disappear.
3. If two fresh matching latest heads are unavailable or pending/conflict
   remains, verify the clear refusal and retry action.
4. Check Details and confirmation modal in narrow/short mobile and desktop
   viewports: no covered top or action controls; dark relay input.
5. On an expressly authorized new publication, check colorful side bursts
   and checkmark after ACK only; partial ACK is a success with count.
   Check reduced-motion mode and the five languages.

No real publication, payment, build, modification of acceptance
containers, DNS/tunnel change, commit or push was performed during
implementation. WP4 remains untouched.

## Files

WP3b.4: app/backend/{nip39,app}.py; app/assets/{nostr-publication,shared-tools}.js;
app/assets/i18n/pay.js; app/frontend/{admin/index,admin/relay,public/index}.html;
app/i18n/pay/{en,de,es,fr,pl}.json; app/tests/{test_nip39.py,nip39_ui.cjs,
nostr_publication_ui.cjs}; tests/test_pwa_handoff_assets.py; this document
and append-only WP3b.3 acceptance. Operational scripts outside the Git
worktree: verify-wp3b4.sh and restart-wp3b4-test-instances.sh.

## Maintainer practical follow-up – 2026-12-28

The original WP3b.4 release-runtime log `../wp3b4-release.xsjx1M.log`
records 39/39 Python tests and 3/3 host Python checks passed, together
with the targeted UI and translation checks. The maintainer subsequently
confirmed removal on the relays and in Amethyst. WP3b.4 is **not fully
practically accepted**: repeat publication could fail on a stale-revision
message, Fresh required the personal nsec in Zap Notifications, and the
publication workflow and confetti motion were not accepted. The fixed dark
app theme did not follow Ubuntu's light-mode switch. These observations are
the inputs to WP3b.5 / WP4a. No existing keys, identities, or Nostr
publications were changed by the development review.
