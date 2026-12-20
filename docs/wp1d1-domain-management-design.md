# WP1d.1 — Domain management design (v0.4.6)

**Status:** approved architecture refined by WP1d.1b and simplified by WP1d.1c (implementation documented separately).
**Binding decisions:** WP1d.1c explicitly withdraws alias-local intended NIP-05 domain overrides. All NIP-05 aliases use the single global Setup setting; host-independent publication remains approved. WP1d.1b supersedes the WP1d.1a decision to prohibit all automatic zone derivation. Cloudflare zone selection supports automatic suggestions and explicit individual/legacy zones. A compatible saved zone, including a delegated subdomain, remains intact. A different effective zone must never inherit the old zone ID; unchanged zones retain their credentials. See the WP1d.1b decision below. The original current-state analysis describes checkpoint WP1c.
**Baseline:** signed checkpoint `cc10c624a0810d7fba9b3dd059f7e492a717860f`, branch `feat/v0.4.6-wp1a`.
**Scope:** central base domain, NIP-05 inheritance, intentional domain exceptions, safe changes on existing installations.
**Date:** 2026-12-20.

WP1a through WP1c remain accepted. The WP1b.2 decision against a new legacy migration remains binding. Only source and existing test definitions were inspected; no configuration or test volume was opened, no test was executed, and no provider, container or package was changed.

## 1. Decision in brief

The unified Setup introduced in v0.4.5 already implements almost all of the **global** inheritance policy requested for WP1d. Do not introduce a second base domain, migrate the configuration, or replace Setup. Keep its explicit source selection and materialized compatibility fields.

For ordinary installations, NIP-05 should use the existing global NIP-05 domain, which itself inherits the base domain when configured to do so. For an installation that uses a different domain for NIP-05 overall, the existing global Custom setting suffices. No individual NIP-05 association overrides are supported: manual acceptance identified them as unnecessary complexity.

The global domain describes the intended public NIP-05 address; it does not create domain-specific identity namespaces or make the hostname an access-control boundary. This distinction is significant: the existing NIP-05 endpoint exposes enabled mappings by name on any hostname routed to the application. Keeping that behavior is necessary for existing multi-host/proxy installations. If strict per-host publication isolation is desired, it requires a separate explicit decision before implementation (section 5).

Preserve existing individual values, including intentionally empty/global legacy settings, until the administrator explicitly selects inheritance. No change during startup or merely opening a dialog. No change to payment addressing, offers, relay settings or activation flags as a side effect of editing a NIP-05 domain.

## 2. Source inventory: current authoritative state

### 2.1 Storage and precedence

`app/backend/config.py` merges persisted configuration with defaults. The default standard addresses are `bolt12@pay.local` and `lnurl@pay.local`; empty domain/URL fields retain legacy fallback behavior. `setup_domains` and `nip05_domain` are already Setup revision dependencies; the identity map is included too.

| Setting / consumer | Current resolution at the accepted checkpoint |
|---|---|
| Central base domain | `setup_domains.base_domain` in config.json. The policy is interpreted on Setup save, not a universal runtime fallback. |
| Source selection | `setup_domains.sources[field]`: persisted `inherited` or `custom`; absence displayed as `legacy` / Existing setting. Inherited values are materialized into the existing fields by `_setup_domains`. |
| BIP353 domain | `get_bip353_base_domain(cfg)`: nonempty saved `bip353_base_domain` → domain of saved `public_bolt12_address` → `BIP353_BASE_DOMAIN` environment → domain of `PUBLIC_BIP353_ADDRESS` environment → empty. A merged `pay.local` placeholder can therefore mask an environment fallback; do not silently change this legacy precedence in WP1d. |
| LNURL domain | `get_lnurl_base_domain(cfg)`: nonempty saved `lnurl_base_domain` → startup `LNURL_BASE_DOMAIN` → empty. Inherited: base domain. |
| LNURL base URL | `get_lnurl_base_url(cfg)`: nonempty saved `lnurl_base_url` → startup `LNURL_BASE_URL` → empty. Inherited: `https://<effective LNURL domain>`, not necessarily the base domain. Custom may intentionally have another host, port or path. |
| Global NIP-05 domain | Saved top-level `nip05_domain` only. Inherited: base domain once Setup has saved it. No current NIP-05 domain environment fallback or individual identity-domain field found. |
| Standard addresses | `get_public_bolt12_address` / `get_public_lnurl_address`: saved full value → corresponding PUBLIC_* environment value; empty if public receiving owner is unassigned. Default placeholders can mask ENV. On a Setup edit, BIP353 standard address must agree with shared BIP353 domain; an unrelated full LNURL address can be retained. |
| Cloudflare | Saved `cloudflare.zone_name`, `zone_id`, `api_token`, DNS mode. Zone name may inherit base while DNS mode is Cloudflare. A parent zone may contain a receiving subdomain; these are not interchangeable. No domain inheritance for zone ID or token. |
| Nostr relay URLs | Independent settings (external identity relay lists, integrated relay URL, NWC bindings, etc.). None are NIP-05 domain overrides. Out of scope. |

Evidence: `app/backend/app.py`: `get_public_*_address`, `get_lnurl_base_*`, `get_bip353_base_domain`, `_setup_public_fields`, `_setup_domain_values`, `_setup_pristine`, `_setup_domains`, `_apply_setup_changes`, `_saved_cloudflare_config`. Typed input and IDNA/domain syntax validation in `app/backend/setup_config.py`.

### 2.2 Existing Setup UX and save contract — keep

- Lightning Address Manager → Setup offers Base domain, local names, generated complete addresses, Advanced domain settings with inherited/custom/existing source, a shared-domain draft action and restore-loaded-values. Existing installations see suggestions, not silently adopted settings.
- Clean/pristine installations get guided inherited defaults for BIP353, LNURL, LNURL URL, NIP-05 and Cloudflare zone (the latter applied only in Cloudflare mode). For a non-pristine installation, adding the first base domain defaults existing fields to Custom unless inheritance is selected explicitly. This includes an absent/empty NIP-05 domain. A base domain alone on a legacy installation is therefore **not** a promise that NIP-05 will become configured.
- The typed authenticated PATCH `/api/setup/config` validates the draft; uses CSRF, revision HMAC, publication serialization, pending privacy-cleanup checks and conditional atomic save. `save_config(..., expected_config=previous, strict_setup=True)` protects against concurrent writers. The older POST adapter deliberately does not accept new source/base/NIP-05 fields.
- Changing existing nonempty effective domains or non-placeholder standard addresses in the typed path already requires `confirm_public_address_change`. The client shows a before/after domain/address summary and has explicit conflict/rebase controls.
- Standard BIP353/LNURL full-address movement already follows a changed inherited domain if the old address belongs to that domain (or is the factory placeholder); unrelated legacy LNURL addresses remain unchanged. The frontend infers full-address mode from host inequality, not from a separately persisted intent bit. BIP353 cannot have a full address with a host inconsistent with its configured BIP353 domain.
- Save setup / Save Cloudflare configuration save configuration, **not** DNS records or offers. Existing publication, check, repair and explicit previous-record deletion are separate operations.

Evidence: `app/assets/setup-draft.js` (readServer/effective/suggestions/adoptAll/payload/issues/rebase), `app/assets/setup-ui.js`, `app/frontend/public/index.html`, README “Set up public addresses”. Existing test definitions in `app/tests/setup_draft.cjs` and `test_unified_setup.py` already cover many of these paths.

### 2.3 Lightning addresses, LNURL and BIP353

Registered aliases are stored by local name in `aliases`, not by full address. They retain their owner/backend, description, amount, offer and publication evidence. All registered aliases share the effective LNURL and/or BIP353 domains. There is no general per-payment-alias domain override at this checkpoint.

- `_alias_address`, `_lnurl_identifier`, `_build_alias_response`, `_payment_target_discovery`, public alias page, manager standard binding and wallet receiving views consume these shared domains. `wallet.py` also uses the LNURL suffix for local-address detection.
- `/.well-known/lnurlp/{username}` returns metadata bearing the configured LNURL identifier and a callback assembled from the configured LNURL base URL. `/api/lnurl/callback/{username}` resolves the alias and rebuilds metadata/description hash when issuing an invoice. Registration requires usable HTTPS configuration. Explicit registered names take precedence over the old `LNURL_ALIAS_MAP` and wildcard pathways, including unavailable-wallet cases.
- An intentionally distinct standard LNURL address can be retained by Setup but is not necessarily a locally usable receiving binding: `_manager_standard_lnurl_binding` and `_zap_activation_target` require the current LNURL domain. Do not promise arbitrary per-address LNURL routing merely because the full address is stored. Privacy mode continues to disable LNURL/Zaps, independently of the NIP-05 domain.
- BIP353 TXT owner name: `<alias>.user._bitcoin-payment.<BIP353 domain>`. `_alias_dns_name` falls back to LNURL domain/zone only if no BIP353 domain resolves. Standard owner name and Cloudflare-zone containment are validated by `_public_bip353_dns_name`. Outgoing payment DNSSEC / LNURL lookup uses the recipient address; no local base-domain rewrite of third-party destinations.
- For existing aliases, `dns_name`, `dns_content`, `last_offer`, optional `dns_zone_id` and standard `bip353_publications` describe actual past publication, not desired target. `_build_alias_response` already exposes `expected_dns_name` and `dns_needs_republish` when a published alias no longer matches desired domain. Retain the evidence unchanged on a domain save.
- A BOLT12 offer is a payment object distinct from its human-readable DNS address. A domain change must not generate a new offer, rebind a wallet or change payment history. Explicit later publication/repair remains subject to existing owner/evidence checks. A successful configuration save is not evidence that the new DNS record resolves.

Relevant paths: app.py functions above, `_resolve_lnurl_alias`, `_resolve_legacy_lnurl_alias`, `lnurl_pay_metadata`, `lnurl_callback`, `payment_target_discovery`, `_publish_or_refresh_alias`, `republish_standard_receiving_address`, DNS repair and privacy cleanup paths; `wallet.py`; `bip353_dnssec.py` / `bip353_records.py`. No changes needed to BIP353 DNSSEC policy, backend selection or receiving capability rules.

### 2.4 NIP-05 and Zaps

There are three separate relationships: receiving alias → wallet, Nostr alias → public key/profile, and NIP-05 name → intended HTTPS domain. They must not be conflated.

- `identity_map[alias]` holds the key, association (`zap_identity_alias`), flags and relay settings. A shared recipient profile owns its key and relay list; each referencing alias has its own NIP-05/Zap activation. Current WP1b.1 shortcut opens the **source** profile, not a new identity, when referenced.
- The address-bound `/api/identity-config/zap` GET builds `nip05_address` from the **selected local alias** and global `nip05_domain` in `_zap_activation_view`. POST currently requires a nonempty global NIP-05 domain when explicitly enabling NIP-05. Zap activation remains bound to actual LNURL availability and wallet; NIP-05-only mapping does not require the app Zap signer.
- The full `/api/identity-config` editor (Nostr / Identity, shared tools in `app/assets/shared-tools.js` and admin markup) is also used for standalone/NIP-05-only names. It currently has no domain field and does not check the global domain before saving a NIP-05 flag. It may show default flags for a missing entry. This is a separate editor contract, not evidence that an unconfigured identity is published.
- **Important:** `/.well-known/nostr.json?name=<alias>` calls `_nostr_well_known_data(cfg, name)`. It does not use a configured domain or HTTP Host to select a mapping. Named lookup needs a stored truthy `nip05_enabled`, then direct key or explicit `nip05_use_zap_identity` reference resolution; empty/removed names are not published. Aggregate listing has additional existing listing/page privacy checks. Legacy name-map-only entries are not automatically published here. The JSON names are local parts, not full addresses; relays are keyed by pubkey. The global domain today affects displayed/advertised address and the address-bound enable guard, **not** endpoint authorization or filter.
- A valid NIP-05 string is not proof of public verification. HTTPS routing for `/.well-known/nostr.json` must exist on the advertised domain. The app does not control remote Nostr profile metadata (including its NIP-05 and Lightning Address fields). No key, receipt, notification, relay or NWC identity should change when the advertised name moves.

Evidence: `app/backend/app.py`: `_zap_activation_target`, `_zap_activation_view`, address-bound POST, `_get_nostr_identity_for_name`, `get_identity_config`, `save_identity_config`, `_nostr_well_known_data`, `nostr_well_known`; `zap_notifications.identity_recipient`; `app/assets/zap-activation.js`. See WP1b.2a and WP1c.1/2 for the legacy and removal invariants. No legacy migration.

## 3. Approved target architecture (WP1d.1c)

Use one global resolved NIP-05 domain from the existing configuration snapshot,
separate from key/profile resolution. A stored nonempty global `nip05_domain`
remains authoritative. Only an explicitly inherited source can fall back to
`setup_domains.base_domain` when the inherited value is not yet materialized.
Custom/legacy empty values remain empty. No fallback through LNURL, BIP353,
Cloudflare, incoming HTTP Host or another identity profile.

The Setup source controls whether a later base-domain edit moves the NIP-05
domain; a global Custom value remains explicit even if equal to the base.
Neither saving a domain nor opening a dialog creates or activates a profile.
All standalone and referenced aliases use the same domain but retain their own
names, keys or source references, relay lists and activation flags.

| Base | Global NIP-05 source / value | Intended NIP-05 address |
|---|---|---|
| pay.example.com | inherited | alice@pay.example.com |
| pay.example.com | custom / identity.example.net | alice@identity.example.net |
| new.example.com | inherited | alice@new.example.com |
| new.example.com | custom / identity.example.net | alice@identity.example.net |
| pay.example.com | legacy/custom empty | not configured; adopt explicitly |
| no base | custom / identity.example.net | alice@identity.example.net |

The unreleased WP1d.1a per-alias feature is removed, not disabled behind a
flag. No schema extension, runtime cleanup, migration or compatibility write
path for that feature is introduced. Test-only values left by WP1d.1a have
no influence on domain resolution; remove only those fields from the designated
isolated test clone using the separate operator helper with a private backup.
This preserves the original WP1c unknown-field guard without special cases.

## 4. Domain changes and compatibility

| Operation | Expected result |
|---|---|
| Add a base to a clean setup | Existing guided inheritance behavior, with no new activation flags. |
| Add a base to legacy configuration | Retain values and ENV precedence; per-field adoption is explicit. Never infer intent because values happen to equal the new base. |
| Change base after saved Setup | Only inherited fields move. Custom/legacy values (including custom global NIP-05, custom URL/path and compatible or custom Cloudflare zone) remain. Preview actual before/after, require explicit confirm, persist atomically. |
| Set/change global NIP-05 Custom | Change intended address for all NIP-05 names. No payment domain/offer/key/relay/wallet changes. |
| Base removed | Existing UI already prepares Custom values for inherited fields; server rejects inheritance with no base. Require explicit freeze of existing values or explicit source changes; do not fall back silently. |
| Existing legacy/missing NIP-05 domain | Keep published name response and flags untouched, including mappings already served by a proxy despite no displayed domain. Show missing domain for advertisement until explicitly resolved. |
| Unsupported/corrupt/ambiguous stored data | Existing validation and WP1c unknown-field guard are retained; no implicit rewriting of unknown configuration. |

A base-only edit can impact many names and addresses: show old/new effective LNURL, BIP353, callback URL, global NIP-05, affected NIP-05 aliases (including standalone and shared-reference names; distinguish enabled from not enabled), and retained exceptions. Reuse Setup impact preview rather than adding a domain manager. Do not list aliases publicly. For a global NIP-05 change from empty to nonempty, show the new addresses of previously enabled names as well; the existing change confirmation is triggered only for nonempty prior effective values, so extend confirmation for affected enabled name advertisements. Never automatically enable an inactive identity.

Other domain-change risks to test and, if confirmed within scope, fix minimally:

- Current full-standard-address UI infers custom intent from host mismatch. A manually selected full address equal to the shared domain is not durably distinguishable from an automatic address after reload. Do not introduce a complex address-policy migration; clarify that the current custom **domain** source is the persisted protection, and require explicit impact confirmation for changed standard addresses. If persistent full-address intent independent of host equality is required, agree on a separate additive flag before implementation.
- `_setup_domains` materializes inherited fields on save, including unrelated saves; historic out-of-sync values could be changed by normalization. Test absence of unintended changes on unrelated saves; preserve unresolved legacy/custom values and require confirmation for real effective changes.
- WP1d.1b addresses inherited zone changes that previously could retain an old zone ID. Preserve compatible saved and custom zones; clear the old ID upon an actual zone change even if the previous ID is resubmitted. Accept only an explicitly supplied different syntactically valid ID; the token is preserved unless explicitly changed. Containment checks do not prove provider ownership. Show the zone change and tell the operator to verify the new ID/token scope. Do not perform provider calls on Setup save. Existing publication safeguards remain; provider verification and cleanup are outside this task.
- LNURL clients may have fetched old metadata just before a base/LNURL change. Because callback computes the identifier/description hash again, an intervening change can make the old metadata incompatible with a later invoice. Keep old routing during controlled cutover; ask clients to fetch fresh metadata. Do not try to weaken invoice/description-hash validation or rebind old requests. Use one configuration snapshot per relevant read where feasible to avoid internally mixed old/new values; review affected call sites that currently reload config independently. Invoice creation, settlement logic and persisted pending Zap receipts must not be rewritten. Already issued invoices and pending receipts retain their original data; test that they still settle/deliver.
- HTTPS routing, TLS, Nostr profile fields, DNS propagation and stale client caches are external to config save. Maintain old routing/DNS as needed while transitioning. NIP-05 verification status must remain unverified/externally checked, not “verified” because a domain was saved. No automated DNS cleanup (WP1d.3).
- LNURL base URL also informs the existing secure-cookie decision (`_secure_ui_cookies`) and Companion VAPID subject (`_companion_vapid_subject`). Changing it in Setup must not relax cookie security, change the VAPID key or invalidate existing companion pairing by design. External host changes may require signing in again. NIP-05-only domain edits must not change this URL at all.

## 5. Public NIP-05 endpoint / multi-domain decision

Leave `_nostr_well_known_data` named and aggregate behavior unchanged. The administrator routes the global NIP-05 domain's HTTPS path to this service and uses the resulting address in their Nostr client. Both old and new names may verify on routed hostnames as before. No arbitrary request-based URL generation, outbound probes or redirects. No hostname may select a different pubkey for the same local alias within this model; distinct identities need distinct aliases. No claim that a configured domain hides an alias from other routed domains.

Strict host partitioning would be a different feature: today Umbrel's documented Cloudflare Tunnel configuration rewrites HTTP Host to `umbrel.local`; local, Tor, Tailscale, reverse-proxy and StartOS routing may expose several hosts or rewrite Host. A simple `request.url.hostname` comparison against the NIP-05 domain would invalidate currently working public lookups. Trusting arbitrary forwarded-host headers instead would create host-spoofing and publication inconsistencies. Do not make either change in WP1d. Global named lookup must continue to work even on an already configured alternate host with no saved base domain.

If the maintainer wants actual domain-scoped publication (not merely intended verification addresses), first define trusted external hostname routing, legacy/noncanonical host fallback, named and aggregate filters, duplicate-name semantics, and how WP1c's publication comparison handles each domain. That is not required for global domain management. It must not be smuggled into WP1d as an innocuous UI change.

## 6. Minimal UX and implementation (WP1d.1c)

**Setup:** keep Base domain and Advanced NIP-05 source selector. Reuse
the existing before/after impact summary and list affected enabled/disabled
NIP-05 names; if the global domain remains unchanged, no NIP-05 names move.
Apply changes only via existing Save setup, with confirmation and revision
conflict handling. Custom global fields can differ from the payment domain.

**Nostr identity & Zaps:** display the selected alias's active NIP-05
address using the global domain. No duplicate domain input, custom toggle,
reset control or per-alias write. Distinguish disabled, unsaved activation,
missing global domain and configured-but-not-HTTPS-verified states. Keep
the existing identity/relay shortcuts, unsaved protection and compact
Remove identity confirmation.

**Nostr / Identity:** no domain editor added. The existing profile and
legacy flag/default semantics remain unchanged; Setup is the sole domain
configuration location.

**Server:** reuse the global Setup domain parser, authenticated revision
checks, atomic save and explicit confirmation of affected enabled names.
Preview includes only local name, resolved global domain and activation
state; no private data is exposed. Discard the unreleased alias-domain
API field entirely (unknown input is rejected).

**WP1c compatibility:** retain the exact original removal field allowlist
and all shared-source/external/malformed/pending/publication guards. The
test-only cleanup must occur separately before testing removal of an alias
that contained the abandoned field. No access, key or receipt changes.

## 7. Platform boundary

- **Docker:** operator-managed env on the existing compose/startup paths remains valid; `deploy/docker-compose.local.example.yml` supplies PUBLIC_LNURL_ADDRESS, LNURL_BASE_DOMAIN and LNURL_BASE_URL. Saved values currently take precedence as described above; retain explicit overrides and old defaults. Do not write to external env files.
- **Umbrel:** local package source at official fork HEAD `2882a110` and Community Store HEAD `89b617c` was inspected read-only via git. Both manifests already allow public `/.well-known/*` through their proxy policy. Keep authentication, host rewrite, trusted proxy/cookie settings and allowlists unchanged. Base domain is not the internal host `umbrel.local` merely because the upstream Host is that value.
- **StartOS:** local package HEAD `e90845b`, `startos/utils.ts::lnurlEnv` maps a selected primary URL to LNURL_BASE_URL, LNURL_BASE_DOMAIN, PUBLIC_LNURL_ADDRESS and PUBLIC_BIP353_ADDRESS; `startos/main.ts` reads `primaryUrl.bestUsable` and injects these as env. The core saved-value and placeholder precedence still applies; this does not populate `setup_domains.base_domain` or `nip05_domain`. No SDK, package, env semantics or primary-URL sync changes now. WP1d.2 should separately decide how to propose/adopt a primary domain without overriding stored/custom settings or assuming a local/internal URL is publicly usable.

Use one common implementation in the core app. These local package snapshots are evidence of wiring, not a verification of live marketplace packages or running installations.

## 8. Required vs. already working

| Item | Recommendation |
|---|---|
| Base domain + explicit global source selection | Already implemented; preserve. No new config model. |
| Automatic global NIP-05 inheritance after Setup adoption | Already implemented; expose source clearly and guide missing legacy case without automatic migration. |
| Individual installation-wide LNURL/BIP353/NIP-05/URL/zone exceptions | Already supported for the respective global fields. Clarify payment-domain limits. |
| Individual NIP-05 intended address override | Rejected and removed in WP1d.1c. |
| Consistent preview/confirmation of NIP-05 address changes | Targeted UX/server extension for enabled and disabled names impacted by global changes; retained in WP1d.1c. |
| Same snapshot for affected domain display/validation | Reuse current cfg argument paths and narrowly fix demonstrated mixed-snapshot bugs; no wholesale domain resolver rewrite. |
| Preservation of aliases/offers/owners/DNS evidence | Already intentional; regression assertions needed, not migration. |
| Public hostname-based namespace/isolation | Not current behavior; explicitly defer; legacy public reachability unchanged. |
| DNS publication/cleanup, StartOS Primary Domain | Existing publication flow stays; WP1d.2 and WP1d.3 are separate. |

## 9. Risk-based test and acceptance plan (later implementation; not executed here)

Use synthetic configurations first, extending the existing focused tests; no blanket repeat of WP1c's 57 accepted release-runtime tests. Use the already available isolated dual-backend release environment (web 18049, relay 18050) for only affected release checks where feasible, retaining test volume/credentials and all worktrees. No builds of unaffected components. Record the actual platform and passed/failed/not tested status at implementation/acceptance.

| Priority | Scenario / suggested existing suite | Required assertion |
|---|---|---|
| P0 | Fresh Setup, legacy with no base; divergent custom domains; explicit same-value custom source; base added or changed (`test_unified_setup.py`, `setup_draft.cjs`, `test_setup_bip353_domain.py`) | Only inherited fields move; no unrequested changes, including empty legacy values, ENV fallback/placeholder handling, custom URL path, parent zone, and custom NIP-05. Restart/reload retains source intent. |
| P0 | Global inherited NIP-05; custom global; equal-to-base global custom value; base changed | Effective address and source consistent in both editors, flags/keys/other profiles unchanged. All aliases use the same global setting. No domain means appropriate warning/enable guard. |
| P0 | Shared reference, source with dependents, independent key, NIP-05-only standalone (extend `test_zap_activation.py` and `test_lightning_address_manager.py`) | Referring alias uses its own local name on the global domain. Same pubkeys, relays, activation flags; standalone without wallet still verifies with existing route. Named/aggregate response and visibility unchanged on domain-only edit. |
| P0 | Legacy maps, absent flags, removed tombstone, externally supplied maps | Exact compatibility of published names and Zap admission; no implicit enable or profile creation/migration. Existing editors preserve unrelated identity settings. |
| P0 | Remove direct/reference; shared source/external/malformed/pending blocked; reassign | Existing WP1c guarantees and minimum disabled state; no change to other associations, no legacy fallback. Invalid field never weakens protection. |
| P0 | Malformed/missing domain, full URL, port/path, Unicode/IDNA, stale revision, concurrent Setup/identity/receipt writer, cancel, I/O failure | Valid normalization only on explicit writes; failures atomic; auth/CSRF/no-store on private previews, no lost concurrent data. No domain-based SSRF or header trust. |
| P0 | NIP-05-only domain edit in dual-backend with multiple addresses and queued/settled Zaps | No LNURL metadata/callback, BIP353 target, offer, DNS evidence, wallet, receipt/history, NWC URI/budget/ACL, signer/relay or notification changes. Pending receipts still deliver from pinned data. |
| P0 | Base switch affects LNURL/BIP353; Privacy vs Compatibility; fixed amount and hidden/retired/detached aliases (`test_lnurl_metadata_response.py`, `test_lnurl_payment_integrity.py`, `test_alias_dns_warning.py`, `test_console_alias_addresses.py`, `test_public_receiving_qr.py`) | Intended new addresses, coherent new callback/metadata and invoice hash, no wallet fallback, no payment or visibility policy changes. Old issued invoice remains valid; pre-switch metadata may require re-fetch, but no weakened verification. |
| P0 | Cloudflare inherited/custom parent zone and mismatched zone/name/ID; manual and none (`test_dns_publication_safety.py`, `test_alias_dns_repair.py`, `test_unified_setup.py`) | No automatic provider writes/deletes/offers on Setup save; past evidence unchanged; intended vs published status shown; existing wrong-record/owner safeguards preserved. |
| P1 | Standard address full override inequality, same-domain explicit custom source, base clear/freeze, adopt/restore, rebase conflict (`setup_draft.cjs`) | Preview matches serialized server state, no hidden reset of retained domain or address, cancel preserves draft. |
| P1 | Named and aggregate NIP-05 across routed external host and rewritten/local Host, privacy/listed state | Existing endpoint response remains equivalent; no public configuration list, auth changes or host-derived rewrite. Verify real intended HTTPS address from a client only when operator provides and routes a test domain. |
| P1 | All 5 UI languages, small viewport, copy intended NIP-05 address, shared source shortcut, Remove dialog/cancel (`zap_dialog_dismiss.cjs`, `test_zap_dialog_ui.py`, `console_language_switch.cjs`) | Correct alias/source, retained dirty guard and translation coverage. |
| P1 | HTTPS/HTTP reverse proxy and cookie/Companion checks if LNURL URL changed | No relaxed cookie policy or VAPID key/pairing changes; public paths unaffected. |
| P1 | Docker, Umbrel and StartOS config fixtures and smoke/upgrade checks | No platform-specific core behavior, old explicit settings and environment defaults retained. No Primary Domain adoption work until WP1d.2. |

Manual acceptance: verify two addresses sharing one identity and an
independent identity all use the same NIP-05 domain. Verify a global custom
domain remains independent of the base and inheritance follows base changes.
Preview affected names, cancel once, then save an approved test change and
reload. Preserve both shortcuts, Remove identity/reassociation and same
wallet/offer/NWC identifiers. Verify public NIP-05 only on an actual routed
test domain; do not publish or delete DNS. No full-volume rollback over newly
settled payments; revert explicit Setup changes through the existing save path.

## 10. Binding decision

Keep the existing global Setup policy and materialized values as the sole
central domain model. WP1d.1c rejects alias-local domain configuration
because of unnecessary complexity. The inheritance, global Custom setting,
expanded NIP-05 preview and WP1d.1b Cloudflare improvements remain.

Do not start WP1d.2 (StartOS Primary Domain adoption), WP1d.3 (historic DNS
cleanup), relay work or CLN. No general migration, build, commit or push.

## WP1d.1b — Cloudflare zone refinement (binding decision)

The actual published v0.4.5.1 tag resolves to commit
`f4ad53002bee04090acc509954fedf5d60207a90`; its `app/VERSION` is
`0.4.5.1`. Its `_setup_domains` and Setup draft code already had
`setup_domains.sources` (inherited/custom, missing marker = legacy),
guided defaults for pristine installs, preservation of existing overrides,
and a parent-zone containment check. Its inherited Cloudflare zone was the
**full base domain** when DNS mode was Cloudflare, not a registrable-domain
calculation. Reuse that data model and its explicit source selection.

| Condition | Decision |
|---|---|
| Fresh guided Setup, Cloudflare selected | Suggest the registrable domain of the effective BIP353 receiving host, e.g. `zap.alex71btc.com` → `alex71btc.com`. |
| Automatic mode with compatible saved zone | Retain that zone, including explicitly managed subdomain zones, rather than replace it with a guess. |
| Automatic mode, previous zone no longer contains receiving host | Suggest the new registrable domain; clear old zone ID. |
| Custom or legacy zone | Preserve the stored value. If the new receiving host is outside that zone, reject the save until the operator explicitly changes zone or source. Bulk base adoption does not replace a configured zone. |
| Custom selection, ambiguity, unrecognized suffix | Offer possible zones from registrable domain to receiving host; permit a syntactically valid explicit zone containing the receiving host. With no recognized suffix, do not guess. |
| Zone unchanged | Preserve saved zone ID and API token unless intentionally edited. |
| Actual zone change | Invalidate old zone ID even if resent; permit a distinct explicitly entered ID and retain the token, which may need different authorization. Do not touch publication evidence. |

The browser and server use the same local, versioned Public Suffix List
(ICANN and PRIVATE rules, including wildcard and exception rules).
This is an offline suggestion and not proof of the Cloudflare account's
actual zone boundaries. The bundled snapshot is Debian publicsuffix
20231001.0357-0.1 (October 2023; MPL 2.0); a newer or privately delegated
zone may differ. No network lookups, new dependencies or PSL download at
runtime. Review/update the snapshot deliberately before future releases as
needed. The operator checks the actual Cloudflare zone and selects Custom
if the suggested zone is not correct.

Automatic suggestions are materialized only for Cloudflare DNS mode, on
activation or intentional receiving-host/source changes. Unrelated Setup
saves do not try to repair an inconsistent historical provider configuration.
The same selector and candidate values appear in DNS and advanced domain
settings. Draft zone IDs are scoped to the current zone; section-only saves
that would resolve a different zone than the full draft are blocked until
Setup is saved. The domain change preview warns that the old ID does not
carry over. The existing authenticated, CSRF-protected revision and atomic
save path remains authoritative. No DNS publication/deletion, Offer creation,
migration, host-routing change, StartOS Primary Domain or historical DNS
cleanup is part of this refinement.

## WP6 follow-up — Public Suffix List

The automatic Cloudflare zone suggestion, compatible-zone ID retention
and subdomain handling were manually confirmed by the operator. During WP6,
review the bundled October 2023 Public Suffix List against the current
upstream list, refresh it with correct MPL attribution, document a
repeatable update and long-term maintenance procedure (including
ICANN/PRIVATE, wildcard and exception rules), and run the focused
server/browser parity regressions. Keep offline resolution and manual
zone selection; do not introduce runtime list downloads. No PSL source
update or Cloudflare behavior change is part of WP1d.1c.

## Final architecture decision – 2026-12-20

Status: ACCEPTED

The final domain management architecture is:

- Central base domain with automatic domain inheritance.
- Optional global custom NIP-05 domain.
- No per-alias NIP-05 domain overrides.
- Automatic Cloudflare zone selection using the Public
  Suffix List, with support for explicitly configured zones.
- Preservation of existing Cloudflare zone IDs and API
  tokens when the selected zone remains unchanged.
- No automatic DNS publication or deletion.
- Extended domain-change preview for NIP-05 identities.
- Existing domain-independent NIP-05 endpoint preserved.
- No general data migration.

The per-alias NIP-05 domain feature introduced during
WP1d.1a was explicitly rejected and removed in WP1d.1c.

Public Suffix List updates and long-term maintenance
are deferred to WP6.

WP1d.2 and WP1d.3 remain out of scope.
