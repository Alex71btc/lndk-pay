# WP1e.1d – Fresh Installation & One-Click Optimization

Baseline: signed checkpoint `16c8e27f03a18eef6a240e25cb62af8775330c42`
plus all accepted, uncommitted WP1e.1a–c changes. WP1d.3 retained.

Status: implemented; local targeted checks performed; original release
image and renewed manual acceptance remain mandatory. No image builds.

## Decisions and implementation

* A first-domain candidate uses the existing conservative first-setup
  checks (lifecycle, absence of saved domains/relay configuration,
  existing identity, legacy mappings, public history and NWC metadata).
  Browser HTTPS origin is a suggestion in the local draft, never
  derived from a request Host/forwarded header. StartOS Primary URL
  and persisted values take priority. Manual HTTPS URL entry is
  normalized to an eligible host; local HTTP, onion and IP addresses
  are not automatic public candidates. A candidate is not a proof.
* Previously the one-time relay-default flag could be consumed before
  a domain existed; it was not offered again on the backend reload.
  Defer automatic draft defaults until the backend is configured; keep
  the defaults reactive until an explicit mode choice. Before backend
  configuration, automatic domain and relay drafts must not block
  the existing backend setup guard. No saved mode is overwritten.
* The three access modes retain the existing explicit server consent.
  New shared mode explains exposure on every public origin forwarding
  to the HTTP service; Save setup is the consent step. Existing mode
  changes retain the confirmation dialogue. Own public receipts are
  a visible, deselectable first-shared-setup default only. Additional
  encrypted DMs default to disabled only in newly created configs;
  legacy and saved policies are untouched.
* Save setup applies the mode and receipt setting atomically and starts
  the existing relay when needed. The existing browser challenge runs
  on the authenticated Setup page after same-page reload, permitting
  only the saved WSS origin in the authenticated CSP. Session storage
  carries URL and revision only. Poll for readiness and require the
  same selection/revision, challenge URL and real proof; failed checks
  leave public pairing gated and offer an explicit retry. The Relay
  Manager indicates progress and hides redundant checks once verified.
  Storage-blocked browsers can retry from Setup after the reload.
* Cloudflare has a single visible zone selector in its optional DNS
  group; Save setup includes zone, ID and new token in one PATCH. The
  token is not saved in browser storage, returned by the API or cleared
  when input is blank. Existing PSL and zone-ID rules remain. No DNS
  publishing or tunnel configuration during save.
* A previously unassociated alias offers Zaps and NIP-05 as draft
  defaults (NIP-05 only with an eligible configured domain). Both
  remain individually deselectable. Previously associated/removed
  aliases keep their stored flags. On a validated Zap save, reuse the
  existing signer or call the original locked encrypted key-store
  bootstrap. NIP-05 alone never creates a signer. A failure leaves
  the association unchanged; if signer creation succeeds but the
  config loses an optimistic revision race, the safely stored signer
  can be reused on retry without rotation. No personal nsec needed.
* Receipt delivery, native notifications and Companion remain
  separate from optional encrypted direct messages. Advanced
  notification settings keep existing modes and copy address, keys,
  external/both delivery and the Primal limitation. No signer
  architecture or NIP-46 changes. No payment/toast changes.

## Checks and acceptance

Nine targeted local Python tests passed: first setup after password/backend,
atomic Cloudflare token/relay receipts, fail-closed signer creation,
NIP-05-only/reuse, draft/language switching and dialog behavior.
Local node draft/proof/dialog tests and five-language catalogue validation passed.
The ASGI transport tests cannot run to completion in this agent's
restricted environment; no success claimed for those. The original
Docker release runtime must verify them on the operator host. Docker
Desktop socket permission denied for this agent; no container was changed.

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1e1d.sh"
```

### Targeted release test follow-up – 2026-12-21

Operator log `wp1e1d-release.7KpqdO.log`: 12 of 13 original-release
runtime tests passed. The sole failure was
`test_nip05_does_not_require_signer_or_enable_zaps`: expected 409,
observed 200 on an explicit request for **both** Zaps and NIP-05
with no currently available signer.

At checkpoint `16c8e27f` this request unconditionally returned 409
when the signer was absent. The accepted WP1e.1d implementation
instead calls the existing signer provisioning helper on an explicitly
requested, otherwise valid Zap activation before committing the
identity. HTTP 200 therefore means the request was accepted through
the new intended path; absence of a signer by itself is no longer a
failure condition. The old test mocked the signer lookup but let the
actual provisioning helper access its runtime state. No specific
test-order dependency was demonstrated; a dependency on usable
key-store state was possible. The corrected test controls that helper
explicitly and no longer reads or creates real signer keys.

The corrected HTTP test checks a genuinely unavailable signer
(409 and byte-for-byte unchanged configuration), NIP-05 alone
(200, no provisioning call, signer still absent, explicitly managed
Zap disabled, public NIP-05 record present, LNURL does not advertise
Zaps even if a signer becomes available), later explicit Zap
activation (one successful provisioning call) and subsequent
Zap deactivation without changing the identity. The direct-handler
test also covers the combined failure and both omitted and explicit
false Zap flags for NIP-05-only configuration. No production code,
security checks, storage or runtime behavior changed.

The isolated local direct-handler test passed. The local HTTP/ASGI
test timed out (12 seconds); Docker Desktop API is inaccessible
to this agent. The updated original-release test run must therefore
be performed on the operator host. The targeted mode runs only the
two corrected tests, with the original failing HTTP test first to
avoid dependence on the previous 12-test sequence:

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1e1d.sh" --nip05-only
```

Status: 12 original release tests passed; the targeted repeat is
pending. No builds, commits, pushes or test-instance changes.

Only after successful targeted release tests, prepare both existing
isolated environments (no third instance, no new port pair):

```bash
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/prepare-wp1e1d-fresh-test.sh"
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/prepare-wp1e1d-existing-test.sh"
```

Fresh script preflights exact existing container/image/mounts/ports,
allocates and independently verifies an empty volume, requires
operator confirmation, then stops and renames the old Fresh container
as a retained backup and starts its replacement under the original
name on 18051/18052. Its original volume remains intact. No copying
of data or credentials. Existing Fresh network and tunnel stay
unchanged. If preparation fails, stop the new container, retain all
resources and attempt restoring the original name/state. Both
ordinary host and Docker Desktop /host_mnt paths are accepted.
The other script validates and restarts the isolated 18049/18050
container using its existing volume, source mounts, credentials,
environment and LND audit network; no replacement or data copying.

### Manual acceptance – Fresh (fresh.alex71btc.com)

Security prerequisite: the existing public tunnel can immediately
expose the passwordless instance. Ensure the initial administrative
setup, including /api/setup/password, is already restricted to the
operator before running the Fresh starter. The script asks for
confirmation; it does not install or change an access policy. If
that protection is not already in place, do not start the fresh
public instance until the operator explicitly arranges protection.

1. Verify new admin password setup and empty backend/domain/identity
   state. Configure Phoenixd or LND as appropriate.
2. On HTTPS Setup verify correct base domain suggestion and shared
   mode after backend save, own receipts visible and deselectable.
   Confirm local access does not suggest a public domain. Save
   setup; verify progress and actual public WSS confirmation directly
   in Setup, or failure and retry. No public NWC pairing before proof.
3. Create Lightning address and Nostr identity; check the initial
   Zap/NIP-05 choices, individual deselection and one Save with
   app signer automatically generated when needed. Test a new
   NIP-05-only identity without unnecessary signer creation where
   applicable. No notification nsec required.
4. Verify actual NWC, incoming LNURL/Zap, receipt and native Amethyst
   and Companion notifications, mobile data and restart. Additional
   encrypted DMs are off initially; inspect optional settings only.
5. Cloudflare DNS optional: verify a single zone selector; if chosen,
   save new ID/token with the same Save setup action. No DNS write.
   Review the five languages and narrow display.

### Manual acceptance – Existing (test.alex71btc.com)

1. Existing addresses, Offer/backend bindings, keys, histories and
   NWC URIs/budgets/permissions remain; settings are unchanged upon
   opening Setup, Relay Manager and identity dialog. No new defaults
   on existing identities, mode, receipt or DM policy.
2. Existing public/private connectivity remains and proof can be
   checked again if needed. No automatic changes to separate URLs.
3. Existing Cloudflare zone/token/ID and StartOS inheritance remain;
   do not publish or remove DNS records during acceptance.
4. Verify real existing NWC and Zap behavior, then inspect optional
   encrypted DM/Primal settings without changing them inadvertently.

Native StartOS package integration/manual acceptance remains a
common release candidate gate. WP1e.2, WP1e.3, WP1f and WP5 not
started. No DNS/tunnel changes, builds, commits or pushes.

## WP1e.1d.2 – Final One-Click UX & Status Polish (2026-12-21)

### Practical acceptance of WP1e.1d

The operator confirmed the successful fresh-installation workflow:
automatic base-domain detection, shared-domain preselection and derived
public addresses, opt-out preset for own receipts, automatic relay
startup and public verification, automatic app signer creation,
Zap/NIP-05 preselection, real incoming Zap and NIP-05 verification.
All 13 targeted release-runtime test cases passed, including the
corrected isolated recheck (12/13 on the first run; the failed NIP-05
case and direct transaction case subsequently passed in the unchanged
release image). The final real NWC and existing-installation acceptance
remain pending.

### UX implementation and read-only state projections

- Backend setup closes its section after the initial requested single
  backend or both requested dual backends are configured successfully.
  Failures leave it open; existing setup draft ownership, backend
  selection and management flows remain unchanged.
- Setup relay card separates actual process readiness from the public
  proof for the saved endpoint. Pending edits cannot inherit proof
  from a different URL. Private access is neutral; failed verification
  offers an explicit retry. The check remains the existing bounded
  browser challenge; no new background polling.
- Receipt checkbox alignment, cyan links, DNS & Cloudflare heading,
  and expandable technical detail reduce visual noise. Public consent
  and receipt publication information remain reviewable.
- Successful identity saves refresh the selected card from the server
  response and close the dialog; failures retain the dialog and draft.
  Identity relay inputs and optional encrypted-message settings are
  expandable. The bounded dialog uses responsive wrapping, internal
  scrolling and sticky controls at ordinary viewport heights.
- Alias and standard LNURL cards separate Lightning availability,
  BIP353 publication, Nostr association, NIP-05 configuration and Zap
  status. NIP-05 configuration is not presented as external HTTPS
  verification. Disabled or unavailable features are not given a
  positive operating status.
- Existing authenticated responses now include the read-only
  `relay_state` and `identity_status` fields. These derive state from
  existing helpers without storing configuration or running new network
  probes. No payment, Khatru, WebSocket, signer, DNS or key-management
  changes; no new service, dependency or persistent field.

### Targeted technical checks

Local: 11 Python cases passed (dialog, alias card, five-language
switch/layout and the two read-only state projections).
Additional Node controller checks passed: backend initial collapse gate
and reachability, setup draft/relay presentation, identity save,
failure, draft, shortcut and removal behavior. The five generated
catalogs are in sync (705 console keys per language). JavaScript
syntax for the changed controllers and inline console/admin scripts
and Git whitespace checks passed.

The two new backend read-only projection tests also have a dedicated
release-image runner, `../verify-wp1e1d2.sh`; execution in Docker is
pending because the development agent cannot access the Docker Desktop
socket. The existing 13 release-runtime cases are not repeated.
Viewport constraints and wrapping were checked structurally; interactive
desktop/mobile rendering remains part of manual acceptance (headless
Chromium could not run in the current environment).

### Updating both existing acceptance instances

After the two projection tests pass, run
`../restart-wp1e1d2-test-instances.sh` from the worktree (or invoke its
absolute path). The script checks the checkpoint, both designated
containers, original image, loopback ports, existing volume and
read-only source mounts (including Docker Desktop /host_mnt), then
restarts those same containers. It does not create, rename, delete,
clone or reset a container or data volume; network connections and
environment are retained. The successful Fresh database must remain
intact. This preparation script is outside the public worktree.
Docker restarts have not been performed by the agent.

Following restart, reload both consoles (hard refresh if needed).
On Fresh, check the saved domain and relay proof, identity settings,
compact status cards and real NWC pairing. On the existing installation,
check that all prior configuration and pairings remain intact. Verify
error/save transitions and both small and desktop viewport layouts,
with all five interface languages. WP1d.3 remains unchanged. No
builds, commits, pushes, DNS or tunnel changes; no new WP begun.

## WP1e.1d.3 – Final Status Polish & Manual DNS Workflow (2026-12-21)

Status: implemented; targeted local checks passed; release-runtime and
final manual acceptance of this increment pending.

### Acceptance of the previous increment

The operator confirmed all 15 distinct targeted release-runtime cases
from WP1e.1d through WP1e.1d.2 and successful manual acceptance on both
isolated installations, including real NWC, Zaps, NIP-05, mobile data
access without Tailscale, and existing-installation compatibility.

### Relay and receiving-card presentation

- Opening authenticated Setup now attempts the existing bounded
  public-relay challenge automatically for a saved, enabled public
  relay that is ready or starting/restarting but lacks proof. A clean
  saved configuration is required. At most one automatic attempt per
  saved revision/URL per page lifetime; explicit retry remains available.
  No background polling, new challenge mechanism or relay architecture.
- Compact alias cards put the address and wallet in the heading, then
  independent BIP353, LNURL, Identity, NIP-05 and Zaps status dots.
  Description, amount and existing actions follow; technical details
  and the existing payment-page switch remain under More actions.
  Responsive wrapping and existing cyan accent colors are retained.
- Green NIP-05 means configured and enabled, not verified by an
  external HTTPS request. Disabled or missing configuration is gray.
  Identity association and Zap activation are separate projections.

### BIP353: preparation versus publication

The alias model historically sets `published=True` after successful
local offer creation even in DNS mode None/Manual. This field also
affects legacy address and wallet handling, so its original storage
and API meaning are deliberately retained. An additive, read-only
`publication_state` provides the actual presentation:

- None: no saved offer (gray).
- Prepared: saved offer, no adequate DNS publication evidence (yellow).
- Published: recorded successful Cloudflare publication for the same
  canonical name, selected zone and exact offer content, or a positive
  matching public DNSSEC check (green). A contradictory or inconclusive
  explicit public check downgrades the displayed state. Provider proof
  is not described as an independent public DNSSEC verification.
- In None/Manual, the action prepares the offer, exposes the complete
  canonical TXT owner and content in copyable fields and explains that
  the operator must publish them. Renewal warns that DNS must be updated
  manually. No provider writes are attempted. Existing saved offers,
  backend bindings, historic publication evidence and DNS are unchanged.

Manual public verification evidence is held in the current card view:
a reload without recorded provider evidence returns to Prepared until
the next explicit successful public check. No persistent verification
cache or new database field is introduced.

### Independent public verification and provider diagnosis

The authenticated read-only verification API accepts
`source=public` independently of DNS mode, with alias, history,
standard and all scopes. It reuses the bounded DNSSEC resolver/subprocess
and checks the canonical receiving name alone, never the older
alternate name or the opt-in unsigned payment exception. Results
distinguish exact matching DNSSEC-valid payment TXT, authenticated
absence, mismatched offer, invalid/ambiguous record, and unverifiable
DNS/DNSSEC or transport failures. For a standard address without
local offer evidence, a valid TXT does not establish local ownership.
No repair flags are issued by the public check. It requires no
Cloudflare token and cannot publish or delete DNS. Checks are explicit,
not a new automatic background network operation. One diagnostic
batch at a time, with a 30-second start budget and existing resolver
worker limits (the final in-flight query can finish afterwards).

Cloudflare provider record checks remain separate, including the
existing explicit repair procedure. The former generic "Could not
verify the BIP353 TXT record" masked upstream provider errors: the
Cloudflare HTTP wrapper raises HTTP 502 even when the provider itself
returned an authorization or other distinct status. The new status
propagates a sanitized provider HTTP code or recognized configuration
category, without showing any token, response body or credentials.
A synthetic 403 regression confirms that diagnosis. The *actual*
existing-installation failure cannot be attributed to a specific
provider/zone/DNSSEC cause without its runtime result: Docker Desktop
access is denied to the development agent. On the existing installation,
run the separate Cloudflare check and public DNS check in Setup after
updating; record the two statuses separately. Do not repair or change
DNS merely because the public DNSSEC proof could not be obtained.

### Generated Offers and safe history clearing

Address offers are stored in the alias/configuration model while
ordinary generated offers are stored in SQLite history. Existing
standard publication and direct-offer references are also considered.
The authenticated history view now deduplicates by exact offer,
combines references without duplicating storage, retains backend
ownership (conflicting ownership displayed as unassigned) and exposes
address-managed offers with copy/QR/use-in-pay actions. Older
DNS-linked history outside the standard history limit remains visible.
Address-owned offers continue to be edited/deleted through the
Lightning Address Manager; conflicting or duplicate history rows
are not given competing whole-offer delete actions. The normal
Clear History action and default API path delete only ordinary,
unlinked history rows. DNS-linked and configuration-referenced
rows, address offers and all DNS entries remain intact. The existing
explicit legacy bulk-delete API remains available only through the
explicit non-default parameter and its previous safeguards; WP6 DNS
ownership audit remains open. No schema or general migration needed.

### Targeted checks and operator steps

21 distinct local Python cases passed: six new manual DNS/history
and canonical-worker cases; alias UI/CSRF, five-language console
and pay switching, legacy alias projection; provider repair,
explicit bulk DNS deletion safety and strict resolver regressions.
Node setup-draft/automatic-relay gate and identity-dialog checks
passed. Modified JavaScript and inline console/admin syntax,
generated catalogs (728 console and 1241 pay keys per language)
and Git whitespace checks passed. DNS and backend requests in the
new tests are synthetic; the actual public DNSSEC response and
interactive desktop/mobile layout must still be checked in acceptance.

15 targeted release-runtime cases are prepared in the host-side
`../verify-wp1e1d3.sh` (new cases plus affected existing provider,
history, DNSSEC and backend-binding checks). It uses the unchanged
v0.4.5.1 image ID, network isolation, read-only source mounts and
temporary test data. It has not been run by the agent because the
Docker Desktop socket denies access. After success, reuse the
existing `../restart-wp1e1d2-test-instances.sh` to validate and
restart both existing containers (18049/18050 and 18051/18052);
no volume resets or new instances.

Manual acceptance, after hard-refreshing both consoles:
1. Open Setup after each restart; confirm the saved public relay
   is automatically checked once, with retry available if needed.
2. Check compact cards at desktop and mobile widths; configured
   NIP-05 is green independent of Zaps; inactive states gray.
3. On the existing installation, run the two separate DNS checks
   and record the precise result. Existing publications, wallet
   mappings, identity and NWC configuration remain intact.
4. In non-automated DNS mode, prepare a disposable alias offer only
   if needed; verify yellow Prepared, complete copyable TXT owner
   and content, and absence of an automatic DNS write. Public
   verification must not turn a missing/mismatched/unverifiable
   record green. A pre-existing matching DNSSEC-valid TXT may be
   used to confirm green; no DNS write is required for acceptance.
5. Check Generated Offers for address offers and their correct
   LND/Phoenixd ownership. If testing Clear History, first confirm
   which disposable, unlinked entry will be removed; existing
   address/DNS-linked offers must remain.
6. Verify all five languages and narrow-window wrapping. No
   need to repeat the previously accepted NWC/Zap/payment runtime
   suites.

WP1d.3 report remains byte-for-byte unchanged. No builds, commits,
pushes, tunnel/DNS changes, live data resets, relay-engine or
App-Signer changes. WP1e.2, WP1e.3, WP1f and WP5 have not begun.

## WP1e.1d.4 – Final UX Cleanup (2026-12-21)

Status: implemented and targeted local checks passed; this increment's
release-runtime and final visual/functional acceptance pending.

### Acceptance of WP1e.1d.3

The original v0.4.5.1 release-image run passed all 15 targeted cases
(operator log: `../wp1e1d3-release.TAISoo.log`). The maintainer
confirmed practical acceptance on both Fresh and existing installations:
automatic public relay verification, the compact receiving-card design,
correct NIP-05 status, unified Generated Offers, manual BIP353
publication in DNS Mode None, strict public DNSSEC verification and the
Prepared-to-Published transition. Remaining UI refinements are addressed
by this increment.

### Direct public DNS verification

- The prepared Lightning-address card now has a visible Check public DNS
  action; the identical action is available immediately beneath the full
  copyable DNS name and TXT content in More actions. The details action
  remains available for an already published offer.
- Both controls perform a single authenticated read-only request to the
  existing verification endpoint with `scope=aliases&source=public&alias=...`.
  Only the selected, locally saved alias with a prepared offer is
  resolved. Unknown/unprepared aliases and incompatible scopes or
  provider-mode selectors are rejected before DNS resolution.
- The existing strict canonical DNSSEC resolver and diagnostic limits
  are unchanged. The check cannot generate an offer, access the
  Cloudflare API, save configuration or authorize DNS repair.
- Both controls share an in-flight guard and translated status feedback;
  a matching proof updates the card to Published, while a mismatched,
  missing, invalid or unverifiable DNS result leaves it Prepared.
  Request failures are shown on the card without inventing evidence.
  Delayed responses cannot update a replacement card or overwrite a
  newer individual check with an older central batch response.
- Central DNS & BIP353 Verification remains available. Setup's
  standard-only public check is explicitly labelled "Check standard
  BIP353 address" in all five languages. The two Setup relay status
  indicators use the same unbordered colored dots as receiving cards.
  Cyan links and the accepted card layout remain unchanged.

### LNDK test-environment limitation

The missing LNDK availability on the existing isolated WP1a instance is
explained by its original test environment, as confirmed by the
maintainer: `BOLT12_PAY_MANAGE_LNDK=false`, empty
`LND_GRPC_ADDRESS`, `ALLOW_PAY_OFFER=false`, and no inherited
LNDK certificate configuration. This increment does not change those
settings, the containers, the backend setup or certificates. A real
LNDK/BOLT12 payment test remains **open** and must be performed in a
later suitable LNDK acceptance environment; the successful synthetic
backend checks are not a substitute.

### Focused checks and operator steps

Nine targeted local unittest cases passed, including card controllers
and copy actions, individual public verification with all DNS modes,
address and authorization rejection, concurrent/late result handling,
setup layout and five-language labels, language switching, existing
central provider/public verification and unsigned-worker opt-in.
Console JavaScript and Python syntax, five generated catalogs (729
console keys per language) and Git whitespace checks passed.

Five targeted release-runtime cases are prepared in
`../verify-wp1e1d4.sh`, using the unchanged original release image
with isolated temporary data and networking disabled. The Docker Desktop
socket is still inaccessible to the development agent; the new release
run and both container restarts have not been performed. After success,
reuse `../restart-wp1e1d2-test-instances.sh` (both existing volumes
and the already configured Fresh installation are retained).

Final manual checks:
1. On a prepared BIP353 card, verify the top-level button and the
   identical button beneath the copyable TXT data. Check the matching
   DNS result and green Published transition; verify that the details
   button remains available, and that failures are displayed directly
   on the card.
2. Confirm that central verification still works, the Setup standard
   address action is clearly distinguished and relay indicators have
   only colored dots (no enclosing borders).
3. Confirm both existing instances and their saved configuration remain
   intact, and check narrow-window wrapping and language switching.

No further WP started. No relay architecture, App-Signer, DNSSEC
resolver, offer storage, LNDK configuration, data, DNS or tunnel
changes, builds, commits or pushes. WP1d.3 remains byte-for-byte
unchanged.

## Final WP1e.1 acceptance – 2026-12-21

Status: IMPLEMENTED AND MANUALLY ACCEPTED

The maintainer has completed the final manual
WP1e.1d.4 acceptance with all five acceptance
criteria passed.

The current visual design, including the orange
checkbox, is explicitly accepted and remains unchanged.

The complete WP1e.1 implementation is approved
for a signed development checkpoint.

Successful practical acceptance includes:

- Fresh installation and existing installation.
- Shared-domain relay through the existing tunnel.
- Automatic public WebSocket verification.
- NWC, Zaps and NIP-05.
- Mobile connectivity without Tailscale.
- Manual BIP353 publication and strict DNSSEC verification.
- Unified offer history and compact address cards.
- Address-specific public DNS verification.

### Outstanding acceptance item

Practical LNDK BOLT12 payment acceptance remains
pending in a suitable LNDK-enabled environment.

The existing isolated test environment is not
modified for this purpose.

### Checkpoint scope

Include all WP1e.1 implementation and documentation
files, together with the completed WP1d.3
architecture report.

No additional functional or visual changes.
No unnecessary test repetitions or builds.
No push or release.

WP1e.2 and subsequent work packages remain untouched.
