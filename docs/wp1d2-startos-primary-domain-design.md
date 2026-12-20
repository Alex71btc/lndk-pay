# WP1d.2 – StartOS Primary Domain Integration Design

Status: Architecture approved in principle; source verification completed on 2026-12-20. Final implementation recommendation below, pending implementation approval and real StartOS acceptance.

Baseline: BOLT12 Pay `cae77ba2dc616394fc5f010b6921bd869d6237a6` (WP1d.1 accepted). This completes the earlier design report whose local source verification was pending. No new configuration architecture, migration or SDK upgrade is proposed.

## 1. Verified package and SDK compatibility

The clean development worktree `work/v046-wp1a` is at the expected checkpoint. The separate local StartOS release packaging checkout `~/bolt12-pay-startos-release-0.4.5.1`, commit `f503fa1ff748ef6ae4d933606337d0d00243cc06`, is the relevant wrapper, not the older locally modified `~/bolt12-pay-startos` checkout. The package version is `0.4.5.1:0`; its Dockerfile pins the v0.4.5.1 application image.

The local release wrapper pins **@start9labs/start-sdk 5.0.0** in all three places: `package.json`, `package-lock.json` (lockfile v3), and installed `node_modules/@start9labs/start-sdk/package.json`. The current upstream Start9-Community package main branch was also read through GitHub: the Git blob IDs for the following files match the local release checkout exactly.

| Upstream package file | Matching Git blob |
| --- | --- |
| `package.json` | `26b81e561c2952fc19b68af3259dae3b2514288b` |
| `package-lock.json` | `34ee46b38a3220a26bb976d8279f98f7e90b0474` |
| `startos/versions/current.ts` | `86a5be95710867e28ab1e63232843ce7ede13158` |
| `startos/primaryUrl.ts` | `613a93c57729349eda7cd11056d76a7fc86c3af8` |
| `startos/utils.ts` | `a07ea7d3c454fc826e6492b06c6fd563bb09446a` |
| `startos/main.ts` | `338b1216f380f2d45c729f9b0f4f69c63b46d00f` |

This establishes the release source, not a byte-level inspection of the deployed marketplace S9PK. No registry installation or build was performed.

- SDK 5.0.0 exports `OSVersion` as `0.4.3` in `esm/lib/StartSdk.mjs`; `esm/lib/manifest/setupManifest.mjs` uses that value as the default manifest OS version. The wrapper's `startos/manifest/index.ts` does not override it. The official SDK 5.0.0 release notes confirm this requirement. **The current package minimum is StartOS 0.4.3; do not broaden or raise that requirement for WP1d.2.**
- Historical package `c689146` (app v0.4.3) used SDK 4.1.0; the installed SDK 4.1.0 in the older checkout declares StartOS 0.4.2 as its OS version. The historical package already used `setupPrimaryUrl`, `fallback: false`, the file-model getter/setter and `bestUsable(effects).const()`. The SDK 5 transition occurred with app v0.4.4 (package commit `c07cef0`, PR #70).
- The required APIs are already present in the pinned SDK. No SDK upgrade, manifest-version change or new dependency is required to implement the integration. Preserve existing actions, volume models, LND lifecycle, and interfaces. Older released packages retain their original compatibility and behavior. An older wrapper without the new optional hint must still run the common app unchanged; this does not imply that the current S9PK installs on older StartOS releases. The generic README reference to StartOS 0.4 and versioned documentation are not a promise of 0.4.0–0.4.2 or 0.3.5 support for this package.

## 2. Selected versus effective Primary URL

The actual package already implements the official Primary URL recipe, with a stricter fallback policy than the generic example. Relevant sources:

- `startos/primaryUrl.ts`: action `set-primary-url` (Set Primary URL) uses the **Web UI** host/interface, not the StartOS admin UI or the separate integrated relay. The existing `get` and `set` read and merge the selected value using `storeJson`; **`fallback: false` is already set**.
- `startos/fileModels/store.json.ts`: optional `primaryUrl` in `./store.json` on the persistent StartOS volume. It is the user's selection, independent of the application's `/data/config.json`. Do not add a second action or persist a second copy.
- `startos/actions/index.ts` registers the existing action. `startos/interfaces.ts` also reads the effective URL for the Web UI launcher; retain this behavior.
- `startos/main.ts` reads `await primaryUrl.bestUsable(effects).const()` before forming the daemon environment. The SDK's `Watchable.const()` subscribes to changes when the context provides `constRetry`; `bestUsable` combines the stored-choice reader and interface address source. The existing main code is explicitly reactive to Primary URL changes. A different effective URL leads to updated daemon environment on reconciliation/restart; confirm timing on real StartOS, including while stopped.
- `startos/init/taskSetPrimaryUrl.ts` already reads the persisted choice with `await storeJson.read(s => s.primaryUrl).const(effects)` and creates a critical re-selection task only if a choice exists but no effective URL remains. Fresh installs without a choice get no task; the service is not forced to have a public address.

The installed SDK 5.0.0 implementation (`esm/lib/primaryUrl/setupPrimaryUrl.mjs`, functions `offeredBy`, `follow`, `resolve`) establishes the precise distinction:

| Stored choice / Web UI interface | Actual `bestUsable` with present policy |
| --- | --- |
| No stored selection, even if public/local/Tor addresses exist | `null` |
| Exact selected URL is still offered | Selected URL |
| Selected hostname exists, scheme or port changed | URL on that same hostname; same scheme preferred |
| Selected hostname is no longer offered, other addresses exist | `null`, **not** another hostname |
| Stored hostname becomes available again | Matching URL on that hostname |

With SDK's default `fallback: true`, the resolver could use a different preferred hostname or even the old unavailable choice. This package explicitly prevents that. The UI action can still select non-public addresses: the SDK's default `ssl: false` and non-local interface address list are not a public HTTPS eligibility filter. In this context “nonLocal” does not mean Internet-reachable.

Thus `bestUsable` already distinguishes a chosen hostname from unrelated fallback addresses. It is not necessarily byte-for-byte identical to the stored URL. If stronger provenance is needed, compare parsed normalized hostnames from the stored selection and current effective URL using the existing file model and `bestUsable`; omit an adoption hint if either is missing, invalid or mismatched. Use reactive reads in the same main evaluation, and never trust a launcher fallback or a hostname from an incoming request. For this release, conservatively require both stored and effective URLs to meet the public-origin eligibility conditions below before offering automatic prefill (a formerly HTTP or non-standard-port selection can be reselected explicitly).

## 3. Existing environment transport and application priority

`startos/utils.ts::lnurlEnv(primaryUrl)` returns no variables for a missing or unparseable URL. Otherwise it trims the URL and trailing slash, parses its lower-case hostname, and returns **exactly these four variables**. `startos/main.ts` spreads them into the daemon environment; `assets/start.sh` preserves them and starts the common app with `/data/config.json`. There is no separate BIP353 base-domain variable, NIP-05 domain, central setup policy or selected-source flag generated by this helper.

| Variable | Wrapper value for `https://zap.example.com` | Current application precedence at checkpoint |
| --- | --- | --- |
| `LNURL_BASE_URL` | `https://zap.example.com` (full selected/effective URL, including nonstandard port if present) | `get_lnurl_base_url`: nonempty saved `lnurl_base_url`, otherwise this environment value |
| `LNURL_BASE_DOMAIN` | `zap.example.com` (hostname only) | `get_lnurl_base_domain`: nonempty saved `lnurl_base_domain`, otherwise this environment value |
| `PUBLIC_LNURL_ADDRESS` | `lnurl@zap.example.com` | `get_public_lnurl_address`: nonempty saved/default-merged `public_lnurl_address`, otherwise env; unassigned receiving backend suppresses the address |
| `PUBLIC_BIP353_ADDRESS` | `bolt12@zap.example.com` | `get_public_bolt12_address`: nonempty saved/default-merged `public_bolt12_address`, otherwise env; unassigned receiving backend suppresses the address |

The first four variables are read into the application from the environment at startup (`app/backend/app.py`). BIP353's separate resolver `get_bip353_base_domain` uses (1) nonempty persisted `bip353_base_domain`, (2) domain of persisted/default-merged `public_bolt12_address`, (3) `BIP353_BASE_DOMAIN` environment variable if separately configured, (4) domain of `PUBLIC_BIP353_ADDRESS`. The wrapper does not emit (3). The NIP-05 resolver `_global_nip05_domain` uses the nonempty global `nip05_domain` or the explicit inherited `setup_domains.base_domain`; it does not depend on these four variables. WP1d.1 Cloudflare zone rules similarly use the existing receiving-domain/zone configuration.

Important: `backend/config.py::load_config` deep-merges defaults, including `bolt12@pay.local` and `lnurl@pay.local`. Even a new raw config can therefore mask the public-address ENV values and BIP353 domain while still taking the LNURL domain/URL from ENV. The four variables are compatibility fallbacks, not a consistent central-domain assignment. Nor are they proof of StartOS origin: non-StartOS deployments can provide the same values. They intentionally retain compatibility with local, Tor, and older explicit selections, and must not be reinterpreted or removed.

A changed Primary URL can already change a legacy installation's **unsaved** environment-derived values (or remove them if the choice disappears). This is existing behavior, not a persisted overwrite. Nonempty saved settings continue to win, including inherited values materialized when Setup was saved. Preserve the legacy fallback contract; do not claim that an installation relying solely on environment fallback has a frozen domain. For a stable, explicitly chosen base domain, use the existing explicit Setup save. No implicit conversion of legacy installations.

## 4. Recommended minimal implementation

Keep the common app and the existing domain model: `setup_domains.base_domain` and per-field inherited/custom sources, saved by the existing authenticated Setup transaction. No new persistent domain source mode, migration, StartOS-specific application fork, auto-write on startup, or second configuration action.

**Transport:** retain the four values exactly as today. Add at most one optional, explicitly named platform hint, proposed `BOLT12_PAY_STARTOS_PRIMARY_URL`. In the StartOS wrapper, derive it from a currently offered eligible effective URL with the stored-choice checks in §2. It carries an origin only, not a base-domain override. Omitting it is normal; all other deployments and older wrappers remain unchanged. The marker is needed for platform provenance, not to repair the existing fallback policy. The backend independently validates the hint before making its normalized hostname available in the authenticated Setup response; never expose raw invalid URLs, credentials or general environment contents.

**Eligibility:** reuse `lnurl_egress.checked_url` and `setup_config.domain_name` (strict URL syntax and IDNA normalization); additionally require a public-domain-shaped HTTPS origin, port absent or 443, path empty or root, no userinfo, query or fragment (including empty query/fragment delimiters). Reject IP literals, single-label names, malformed values, local/private-use or special-use suffixes (including .local, .localhost, .internal, .home.arpa, .lan, .onion, .test, .invalid and .example), HTTP, and nonstandard ports. The existing domain validator alone is not sufficient: for example, it accepts syntactically valid local-style names and some numeric hosts. No DNS lookups, SSRF-prone probes or connection attempts to determine eligibility. Public-looking names, split DNS and VPN domains do not establish public reachability. Normal manual configuration, local-only and Tor operation remain available regardless of eligibility. The UI describes the hint as a configured StartOS domain, not verified reachability.

**First setup:** prefill a normal, visibly unsaved Setup draft with the eligible hostname and the already implemented guided inheritance defaults when the domain configuration is demonstrably untouched. Persist only after the user uses existing Save setup; do not save as a side effect of startup, fetching Setup or selecting a Primary URL. Adopt no aliases, do not enable NIP-05/Zaps or DNS mode, and do not generate or republish offers. If not demonstrably unconfigured, present the optional adoption action instead.

There is a specific implementation trap at the checkpoint:

- `app/backend/app.py::_setup_pristine` requires no effective domains except the BIP353 factory placeholder, no aliases/publications/identity map, default addresses, and no public-address ENV values. `_setup_public_fields` sets `guided_defaults` only with no setup policy and a pristine configuration. Consequently, StartOS's four nonempty ENV values make this false even on a fresh install.
- `setup-draft.js::readServer` consequently interprets some factory values as legacy/custom, and `suggestions` is only a list derived from existing effective domains; `setup-ui.js` uses it as a placeholder/list, not prefill. In particular with default `lnurl@pay.local` but an ENV-derived LNURL domain, this can look like an individual full address rather than a factory placeholder.
- Do **not** solve this by globally weakening `_setup_pristine` or treating every empty base domain as new. Derive a narrow, StartOS-hint-specific first-domain-setup decision from actual persisted domain/address fields and configuration evidence: no policy, meaningful custom domain/address or zone/ID/token, DNS configuration, aliases (including retired mappings), existing offer/publication or identity settings (including legacy name maps), and no incompatible configuration/environment override. Conservatively check existing-use evidence where applicable (e.g. existing receiving history/NWC) and treat ambiguous, restored or legacy state as existing. Do not equate lack of a config file to a fresh StartOS install: `assets/startos_config.py::ensure_locked_password` calls `initialize_backend_lifecycle` and creates a raw config and locked bootstrap credential before Setup. Default credential/backend bootstrap state alone does not establish a configured public domain.
- Only ignore the exact known StartOS-derived fallback values in that narrow **draft-default** assessment; preserve the normal environment and resolver behavior. No new migration or persistent “first install” flag. If the evidence is insufficient, it is safe to show a one-click adoption suggestion instead. Use true server state as the baseline, and prefill only the unsaved draft so validation, change preview, Cancel and Save remain meaningful. Explicitly send the intended inherited sources and the default address names when appropriate: `_setup_domains` conservatively defaults new sources to custom if not pristine, so do not depend on its heuristic or fabricate persisted state in the GET result.

**Existing configuration / later changes:** show a differing eligible StartOS hostname as an optional “use StartOS domain” action in Setup (all five languages), even when a base is already saved. It edits only the draft base domain while retaining existing domain sources, individual receiving-address configurations and explicit Cloudflare zone. For legacy configurations with no policy, preserve existing effective values unless the user expressly selects inheritance using the existing controls. Do not invoke the existing blanket `adoptAll` (it switches fields to inherited and untoggles individual addresses); reuse its underlying draft/preview/save mechanisms without forcing custom fields to follow. Use the existing WP1d.1 change preview, including affected NIP-05 identities. If there are unsaved edits, preserve them; don't reset or re-prefill on refresh, language switch or rebase. A disappeared, invalid, local, Tor or changed hint never clears or silently replaces a saved domain. Repeated starts are idempotent. Explicit adoption and saving are required even if the previous saved domain initially originated from StartOS.

**Save and security:** use the existing authenticated `GET /api/setup/config` and `PATCH /api/setup/config` with CSRF, revision checking and strict atomic config write (`_setup_revision`, `_apply_setup_changes`, `_commit_setup`, `save_config`). A hint must not be promoted to a privileged runtime override, unauthenticated configuration disclosure, or shortcut around server-side validation. Changes of selected URL while editing must not silently rebind a draft (restart/revision conflict should require reloading/reviewing). Preserve the distinction between an explicitly chosen draft domain and a platform suggestion. No changes to the domain-independent NIP-05 endpoint, no Host-header restriction. Retain WP1d.1 global NIP-05 override, Public Suffix List-based zone proposal, chosen zone independence, and same-zone ID/token retention. For actual zone changes use existing incompatible-zone-ID clearing and explicit-zone validation; never silently replace a custom zone. No auto DNS publication/deletion, DNS mode activation, relay changes or exposure changes. Keep offers, wallet/backend assignments, keys, Zaps, NWC and payment history intact. No per-alias NIP-05 domains.

## 5. Risk-based acceptance (future implementation only)

| Area | Targeted verification |
| --- | --- |
| SDK lifecycle / provenance | On real StartOS 0.4.3 (current minimum) and current supported target if different, confirm service starts before any selection, public URL choice via existing action, environment propagation, re-run while running and effective URL on start after stop. Remove selected hostname while another public/local address remains: all existing wrapper values and new hint are absent, critical task remains; restore hostname and verify task clears/reappearing hint. Same-host scheme/port changes are not a different selected hostname; reject ineligible origins. |
| Fresh setup | Fresh instance, selected valid HTTPS domain before opening Setup: prefilled base, factory address names, inherited LNURL/BIP353/global NIP-05 and existing Cloudflare proposal where applicable. Cancel/reopen, edit domain manually, explicit Save, restart and verify persistence. Before Save no central-domain configuration mutation. NIP-05, Zaps, DNS and relay activation states unchanged. Repeat with Primary URL selected after opening Setup (no clobber of draft). |
| Existing / legacy | Manual and inherited settings, global override, explicit address or Cloudflare zone, legacy config with no central base, environment-only config, ambiguous or restored data including defaults masked by ENV: keep current behavior and show adoption only. Existing saved values win. Change A to B, remove A, switch to local/Tor, restore A: saved base unaffected; preview/cancel/explicit adoption. Verify no overwrite of unsaved edits, stale revision, or cross-session settings. |
| Invalid / local | Missing selection, `.local`, Tor, IP, single-label, private/reserved suffix, malformed origin, credentials, query, path, HTTP, nonstandard port, forged or stale hint; no auto-prefill and no external probe. Local-only access and existing legacy ENV compatibility remain functional. Verify five languages and authenticated-only hint exposure. |
| WP1d.1 regression | Subdomain switch within same Cloudflare zone preserves zone/name ID/token; different zone clears incompatible ID as already designed, explicit zone retained or validation requires operator correction. Inherited global NIP-05 follows base; custom global NIP-05 and independent address overrides remain. No automatic DNS writes, offer recreation or relay changes. |
| Public operation | Where domain already publicly reachable/published, externally verify HTTPS/TLS, LNURL callback, BIP353 DNS and NIP-05 resolution. Tests must not auto-publish DNS; compare existing records and all offer/key/wallet/NWC/history invariants without printing secrets. |
| Compatibility | Targeted shared-app setup draft, validation, auth/CSRF/revision, inheritance and legacy precedence tests. No-hint Docker/Umbrel and previous StartOS wrapper must remain unchanged, including independently supplied ENV values. Real StartOS runtime/upgrade/restore acceptance needed; isolated Docker alone cannot prove SDK lifecycle. |

## 6. Sources, decision and implementation boundary

Primary sources checked: the checkpoint files `app/backend/app.py`, `config.py`, `setup_config.py`, `lnurl_egress.py`, `app/assets/setup-draft.js`, `setup-ui.js`, and the accepted WP1d.1 design/implementation; the source-identical release package files listed above, its installed SDK 5.0.0, and historical package source. Upstream documentation consulted specifically for the existing API and SDK version:

- https://docs.start9.com/packaging/recipe-primary-url.html — Primary URL action, `bestUsable`, fallback option and lifecycle.
- https://github.com/Start9Labs/start-technologies/releases/tag/start-sdk%2Fv5.0.0 — SDK 5.0.0 and StartOS 0.4.3 requirement.
- https://github.com/Start9-Community/bolt12-pay-startos — published packaging source, current `0.4.5.1:0`; verified matching Git blobs above.
- https://github.com/Start9-Community/bolt12-pay-startos/pull/72 — prior v0.4.5 package update (merged); SDK 5 transition already occurred with PR #70.
- https://docs.start9.com/start-os/0.4.1.x/overview.html and https://docs.start9.com/start-os/0.4.2.x/installing-startos.html — historical version navigation, not the minimum version of the active package.
- https://github.com/Start9Labs/papra-startos — prior report's official package example; no need to adopt its additional configuration patterns.

**Final recommendation:** feasible with SDK 5.0.0 already pinned. Keep existing Primary URL selection and `fallback: false`, retain all four compatibility variables, expose one optional validated platform hint, and reuse the authenticated central-domain draft and Save setup. Correct the narrowly scoped fresh-install draft detection; no automatic change of an existing saved domain or legacy migration. No SDK upgrade required. Real StartOS acceptance of reactivity, installation and public reachability remains mandatory when implementation is approved.

This was a read-only source/architecture investigation apart from this report. No productive code edits, dependency installations, data changes, container changes, builds, tests, commits or pushes were performed. WP1d.3 and subsequent work packages remain untouched.
