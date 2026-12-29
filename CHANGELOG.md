# Changelog

All notable changes to this project will be documented in this file.

## [0.4.6]

- Simplify base domain and Cloudflare zone setup. Support the optional StartOS primary URL hint, manual BIP353 TXT publication and persistent public verification tied to the offer.
- Share the public HTTPS domain with the integrated relay. Add automatic verification, relay diagnostics and more compatible public relay probes.
- Choose the NWC wallet independently. Change relays and permissions in one save, preserve budgets and credentials, and allow early authorized reads during replay protection. Add configurable management locking and improve QR scanning.
- Add native outgoing LND AMP payments with persistent recovery, reusable invoices and separate incoming settlements in history, fiat reporting, CSV and notifications.
- Support amountless BOLT11 creation on LND and Phoenixd. Use actual received amounts and improve expired AMP invoice errors.
- Manage shared Nostr identities, publish and remove NIP-05 proofs, and manage external NIP-39 proofs. Connect browser or remote signers across managers.
- Authorize a separate persistent NIP-46 signer for encrypted Zap messages. Remove a saved personal notification key independently.
- Bundle Android Companion 1.2.3 with explicit AMP receipt descriptions in five languages.

See [upgrade notes and limitations](docs/release-notes-v0.4.6.md).

## [0.4.5.1]

### Relay networking and upgrade compatibility

- Enable dedicated relay client networking for Umbrel, StartOS and Docker.
- Support public relay addresses through Cloudflare Tunnel and other reverse proxies.
- Add public WebSocket connection verification and copyable proxy service URLs.
- Restore existing integrated NWC connections after internal runtime port changes without re-pairing.
- Preserve existing NWC credentials, wallet bindings, budgets and transaction history.
- Add Relay Manager shortcuts to the homepage and setup navigation.
- Retain pair-scoped access controls and separate internal runtime networking.
- Android Companion and the modified LNDK base remain unchanged.

## [0.4.5]

### Integrated Nostr relay and NWC

- Add an optional, resource-conscious Khatru relay dedicated to BOLT12 Pay,
  with separate runtime and client listeners and pair-scoped NWC access.
- Add Relay Manager with lifecycle controls, status metrics and private/public
  connection address selection. New installations prefer the integrated relay;
  existing connections retain their URLs.
- Edit existing NWC names, per-invoice limits, budget periods, budgets and
  permissions without re-pairing. Preserve wallet bindings and history.
- Extend NWC wallet history with paginated transactions and verified Zap
  metadata for compatible clients; improve relay and history handling.
- Optionally publish eligible own Zap receipts on a separate local relay path;
  preserve external NIP-57 delivery.
- Add external, combined, integrated-only and disabled delivery options for
  additional encrypted Zap notifications. Preserve normal Zap receipts and
  Android Companion notifications.

### Setup and identity

- Guide first-time setup with backend selection, a prominent Compatibility /
  Privacy choice and local browser persistence of its expanded state.
- Derive BIP353, LNURL, LNURL HTTPS URL, NIP-05 and Cloudflare defaults from
  one base domain, with individual overrides and explicit migration of old values.
- Save ordinary setup changes atomically, with validation, unsaved-change
  indicators and revision checks. Keep offer creation, DNS publication and
  backend operations explicit.
- Edit Cloudflare settings directly and save the zone, ID and optional new token
  atomically without overwriting unrelated drafts or publishing DNS records.
- Configure Zaps and NIP-05 together or independently in Lightning Address
  Manager. Reuse an existing public identity or enter a public key; no personal
  private key is required to enable Zaps. Preserve wallet and identity bindings.
- Improve dialog behavior, local navigation without a domain and browser
  password-manager handling of configuration fields.

### Security and compatibility

- A periodic NWC budget of zero blocks new outgoing payments; unlimited budgets
  must be selected explicitly. Preserve outstanding payment reservations.
- Restrict integrated relay access to authorized pairs and notification
  recipients, with separate public receipt retrieval.
- Retain strict DNSSEC and invoice integrity checks and existing LND/Phoenixd
  wallet bindings. No new AMP support or external Nostr signer integration in
  this version; those are planned for v0.4.6.
- Android Companion remains at 1.2.2. The modified LNDK base is unchanged.

## [0.4.4]

### Historical fiat accuracy

- More accurate historical fiat valuations for Lightning and
  on-chain transactions.
- Preserve suitable cached spot prices close to transaction time.
- Use historical minute and hourly references where available,
  with transparent daily fallback.
- Prefer actual payment settlement times over creation times.
- Persist historical price references across restarts.
- Simplified historical fiat display with expandable rate details.
- Improved Lightning and on-chain CSV exports with historical
  price references and provenance.
- Missing historical rates remain unavailable rather than being
  replaced with current prices.

### Lightning address compatibility

- Restore straightforward LNURL payments without unnecessary
  BIP353 verification prompts.
- Show the payment method selection dialog when both BOLT12
  and LNURL are available.
- Improve payment target discovery and prevent stale selections
  from being submitted.
- Fix LNURL connectivity with IPv4-mapped public IPv6 addresses.
- Improve LNURL callback error reporting.
- Fix LND payment hash encoding in NWC invoice responses,
  improving interoperability with LaWallet and other NWC clients.

### Security and compatibility

- Preserve strict DNSSEC validation for BIP353 payments.
- Preserve public-address validation, HTTPS protection and
  BOLT11 invoice integrity checks.
- No automatic fallback after a failed explicitly selected
  BIP353 payment.
- Existing wallet connections, addresses, settings and
  transaction history remain compatible.
- Android Companion remains at version 1.2.2.
- Existing LNDK runtime remains unchanged.

## [0.4.3]

### Important upgrade notice — BIP353 and DNSSEC

Strict DNSSEC validation is now the default for outgoing BIP353
payments. If a previously working BIP353 address stops working,
check whether the recipient's domain supports DNSSEC.

For eligible unsigned domains, open Setup, enable
**Allow unsigned BIP353 addresses (not recommended)** and save.
This compatibility option reduces security and requires explicit
confirmation for each payment.

Invalid or unavailable DNSSEC proofs remain blocked.
Direct BOLT12 offers and ordinary LNURL payments remain supported.
If BIP353 resolution is unavailable, an already displayed LNURL
payment target can use the normal LNURL payment flow.
Invalid DNSSEC proofs require explicit safety confirmation.

### Added

- Dedicated Lightning Address Manager and improved Wallet Manager.
- Independent selection of the standard receiving backend.
- Management of alternative BOLT12 offers and BIP353/LNURL addresses.
- Configurable public homepage and standard receiving QR codes.
- Channel liquidity overview for active LND integrations.
- Shortcuts to additional wallet and address management tools.

### Improved

- Receiving address, offer and QR-code workflows.
- Wallet-specific receiving targets and DNS publication verification.
- Lightning and on-chain history performance.
- Backend lifecycle management and payment status handling.
- Payment security, authentication, privacy and resource management.
- LNURL compatibility with valid BOLT11 text-description invoices,
  while rejecting incorrect metadata hashes whenever a hash is present.
- StartOS integration and authenticated DNS-over-TLS transport
  for local DNSSEC validation.

### Android Companion 1.2.2

- Native QR scanner with zoom controls and pinch-to-zoom.
- Tap-to-focus.
- Independent fiat currency settings.
- Improved fiat values in payment notifications.
- Preserve the configured public HTTPS address when re-pairing.

### Upgrade compatibility

Existing wallet connections, receiving addresses, transaction
history, settings and Companion pairings are retained during
normal upgrades.

## [0.4.2]

### Changed

- Receive → BOLT12 shows the selected wallet’s standard offer and BIP353
  address with QR and copy actions, plus optional offer creation.
- For wallets without the standard offer, show their published BIP353 aliases
  and allow direct publication of a new alias with configured Cloudflare DNS.
- Assign an existing standard address with unknown ownership inline. The app
  saves its receiving-wallet binding after explicit republication and keeps the
  active payment backend selected. Receive can confirm the new record with
  Cloudflare while public DNS still has the old record cached.
- Keep the verified BIP353 wallet when renaming the standard address in
  Setup. Setup and Receive use the same TXT checks for the configured name.

- Unify standard and alternative BIP353 receiving addresses with the
  address QR first and the corresponding BOLT12 offer QR below.
- Improve BOLT12 offer QR readability with larger responsive codes
  and a tap-to-enlarge view.

## [0.4.1]

### Fixed

- Improve Receive dialog compatibility with existing BOLT12 offers
  and BIP353 addresses from older installations.
- Allow explicitly unverified configured receiving targets to be
  inspected without claiming wallet ownership.
- Preserve backend isolation, conflicting-provenance safeguards
  and existing DNS ownership protections.
- Refresh browser asset versions to load the updated Receive dialog.

### Validation

- Add backend and frontend regression coverage for legacy receiving
  addresses and conflicting wallet provenance.
- Include updated UI translations in all five supported languages.

### Upgrade notes

If an existing Android Companion pairing does not refresh correctly
after upgrading, pair the device again using a trusted HTTPS server
address.

## [0.4.0]

### Added

- Add explicit LND/Phoenixd/Dual selection for new installs, optional LND
  lifecycle controls and an integrated LNDK supervisor. Keep legacy wallet,
  offer, alias, NWC and Companion bindings during upgrades. Provide local
  StartOS optional-dependency and Umbrel Phoenixd-only packaging candidates.
- Add password-confirmed cleanup of removed backend data at the next startup,
  with a durable journal, exact Cloudflare TXT ownership checks, safe retry,
  and preservation of shared identities and Companion pairings.

- Add a compact Payments card with matching Pay/Receive actions, directional
  arrows and the original orange/lightning styling. Offer a receiving dialog for BOLT11 invoices,
  existing BOLT12/BIP353 and LNURL targets, and the shared on-chain receiver.
  Preserve original receiving wallets and require an explicit choice for combined
  Bitcoin/Lightning requests. Recognize Bitcoin addresses and BIP21 in the main
  payment field, clipboard and QR scanner without automatically paying.
- Show historical and current fiat comparisons in on-chain transaction details
  for LND and Phoenixd, using the existing rate cache and provider preferences.
  Include fiat values, provenance and differences in on-chain CSV exports, with
  explicit missing/pending historical rates. Share the backend switch with the
  Console alias manager. Translate the new flows into all five UI languages.
- Copy receiving QR codes and text with type-specific labels/toasts. Show original
  receiving-wallet logos and create backend-bound offers or LNURL aliases directly
  in the dialog using the existing APIs. Save new dialog offers in Generated
  Offers, preserve standard addresses and leave DNS publication to the Alias Manager.
  Explain HTTPS at browser pairing and reject HTTP pairing QR creation.

- Replace an app-created LND payment that spent its whole UTXO without change.
  Native PSBT coin selection adds confirmed fee inputs, preserves the original
  recipient and amount, and returns an exact additional-cost review. Bind and
  lease the reviewed inputs; sign and publish only after confirmation. Link the
  old and replacement TXIDs and retain notification stages for the same payment.
- Sign messages with the LND node identity from Wallet details, with exact UTF-8
  content and a copyable Lightning signature. Offer the shared backend switch
  next to the Wallet heading as well as in the Lightning payment form.
- Make both backend switches smaller and quieter, and show backend logos in the
  Wallet heading as well as the payment form. Copy either backend's node ID from
  Wallet details. Close on-chain receive/send dialogs by clicking the backdrop,
  releasing prepared inputs while protecting in-flight sends. Reuse the camera
  and clipboard input icons and show success toasts for address copies.
- Use overlapping squares for copying node IDs, with a translated hover label.
  Lead the compact Wallet title with its backend logo/name and give image import a gallery
  icon, short caption and full tooltip. Open and focus the latest transaction
  from a submitted payment with a read-only "View in On-chain History" action.

- Start fee increases from unconfirmed on-chain history entries, with a frozen
  review and explicit confirmation. LND uses a verified own output for CPFP or
  replaces an existing registered child sweep with RBF, with an explicit
  per-output fee budget. Phoenixd uses its current funding channel's CPFP call
  and requires acknowledgement of its unavailable fee quote/budget. Persist
  requests and distinguish acceptance, confirmation and uncertain outcomes;
  never automatically repeat a possibly submitted fee increase.

- Report Android Companion version and supported notification features when
  pairing, renewing or opening an already paired app. Show an explicit on-chain
  compatibility notice for old or unknown devices without blocking Lightning
  delivery, and clear the notice once support is confirmed.

- Share durable on-chain notification events between authenticated browser views
  and encrypted Android UnifiedPush (including ntfy distributors). Distinguish
  receipt, first confirmation, verified Phoenixd Lightning availability, accepted
  withdrawal and withdrawal confirmation; suppress imported history and repeated
  stages across restarts. Notification links open read-only transaction details.
- Copy the receiving address by tapping its QR code or address, with keyboard
  access and the existing modal clipboard fallback. Paste Bitcoin addresses or
  complete BIP21 links into the on-chain send form, preserving exact amounts.

- Read QR codes from a selected local image or screenshot, including on mobile,
  without uploading the image or requiring camera access. Reuse the same
  Bitcoin/Lightning routing and keep image selection available after camera errors.
- Show accepted Phoenixd splice-outs immediately with their destination and TXID,
  including a labelled transfer in Lightning History. Report known withdrawal
  fees and check block confirmations at the selected explorer. Show browser
  notices for an accepted withdrawal and a newly observed confirmation.
- Import a public Root CA for a saved local HTTPS explorer, including StartOS.
  Scope trust to that explorer and Bitcoin network, retain certificate and
  hostname verification, and share the setting across fees, history and WSS.
  Show its SHA-256 fingerprint and allow removing the additional CA.
- Track Phoenixd deposits through the selected Mempool/
  Esplora explorer. Retain receiving addresses and deposit history across
  restarts, show confirmations and transaction links, and keep tracking when
  the browser is closed. A private explorer has no automatic public fallback.
- Show Phoenixd splice-in progress and its funding transaction alongside each
  tracked deposit. Confirm completion only when the deposit's exact output is
  spent by a confirmed transaction attested as channel funding by Phoenixd;
  show a browser notice once for a newly detected completed splice.
- Follow Phoenixd deposits automatically while the history is collapsed, with
  15-second explorer checks until the splice completes and two-minute checks
  while idle. Show a clearly labelled pending balance from Phoenixd while the
  selected explorer has not yet supplied individual transaction details.
- Listen for new unconfirmed deposits through the selected Mempool server's
  live address feed, retaining TXIDs and transaction details before the first
  block. Subscribe receiving addresses before displaying them and keep normal
  HTTP tracking as a fallback.

### Fixed

- Label combined BIP21 route amounts as payment amounts rather than balances;
  use explicit On-Chain/Lightning route buttons in all five languages.
- Keep wallet routes in the global API authentication/CSRF checks across
  FastAPI router representations.
- Serialize fee-increase status checks with confirmation and backend changes.
  Diagnose blocked Cloudflare cleanup with sanitized HTTP/connection details
  while retaining the journal and local ownership evidence.

- Preserve complete notification links through login, including the on-chain
  event ID. Load transaction details from the event's wallet independently of
  the currently selected payment backend, including older history entries.
- Show fresh fastest, medium, slow and economy fee suggestions in the fee-increase
  dialog, with source/time, manual refresh and manual rate entry. Preserve manual
  rates across updates, respect the selected output's minimum replacement rate,
  and explain LND child rates versus the combined parent/child rate.
- Restore gold-orange for the Lightning balance and blue for the on-chain
  balance and Bitcoin symbol. Retain the existing purple Lightning icon.
- Refresh the active wallet's balance and on-chain history immediately when a
  browser notification arrives. Briefly retry delayed backend data, stop when
  the notified stage is visible, and retain normal idle polling. Coalesce
  event bursts and stop retries on wallet switches or hidden tabs.

- Read Phoenixd outgoing history beyond the first page of old Lightning payments,
  with a recent-payment query, bounded backfill and incremental refreshes.
  Preserve accepted withdrawals across delayed history, errors and restarts.
- Route Bitcoin addresses and complete BIP21 QR payloads from the general scanner
  to the on-chain form; preserve exact amounts and existing uncertain payments.
  Name the separate Lightning form explicitly and show progress on status checks.
- Make StartOS certificate setup visible next to local HTTPS explorer URLs,
  with a direct import action and certificate-error guidance in On-chain History.
  Show a compact saved-certificate state after import.
- Describe spent deposits with unavailable historical channel proof without
  suggesting that a link is still being established; do not infer splice success.
- Use Mempool's single-address live subscription for the currently displayed
  receive address, including saved-address selection. This respects the default
  one-address limit instead of submitting a rejected batch. Report live transport
  failures and TLS certificate verification errors without changing provider.
- Re-fetch previously discovered pending transaction IDs from the newly selected
  explorer and validate their outputs there, so a private explorer with an empty
  pending address index can still supply a transaction it knows by ID.
- Apply the saved explorer automatically to fees, links and Phoenixd deposit
  tracking, without a second activation button. Share settings across backends
  and browsers per Bitcoin network. A single switch stops automatic fee and
  deposit queries; preserve private sources and existing opt-outs when migrating.
- Use Mempool's supported transaction outspends API for Phoenixd splice
  verification, including Bitcoin Core/Electrum responses that provide only
  a spent flag. Resolve missing transaction IDs against Phoenixd's own channel
  funding transaction and verify its exact deposit input. An unavailable saved
  address no longer discards deposits
  discovered at other addresses during the same scan.
- Make wallet address and transaction copying work when the browser rejects
  the Clipboard API, including inside receive dialogs. Saved receiving
  addresses have their own copy buttons.
- Show when wallet refresh is running, check the explorer immediately on
  manual refresh, and reuse pending history requests during background polls.
- Read unconfirmed deposits from dedicated explorer mempool or UTXO routes
  where supported, alongside address history.
- Label a pending splice as awaiting its transaction's confirmation and show
  its confirmation count separately from the deposit's confirmations.

## [0.3.32] - 2026-11-26

### Fixed

- Restore Nostr Zap receipt publication for LND and Phoenixd.
- Restore native Nostr Zap notifications.

### Improved

- Detect existing NWC connections with an incompatible app signer.
- Provide reconnection and cleanup instructions in all five languages.

### Security

- Harden outgoing Zap receipt relay connections.
- Retain all security improvements introduced in v0.3.31.

### Upgrade note

If an existing NWC connection is marked as incompatible, create
a new connection and reconnect your Nostr client. Once the new
connection works, delete the old connection.

## [0.3.31] - 2026-11-26

### Security

- Hardened API authentication and authorization.
- Improved protection against cross-site scripting and CSRF.
- Strengthened browser security policies and login rate limiting.
- Added a security policy and enabled private vulnerability reporting.

This is an important security update. All users are strongly
encouraged to upgrade.

Thanks to dritzps for responsible vulnerability discovery and
Matt Hill for developing the security fixes.

## [0.3.30] - 2026-11-22

### Security

- Invalidate existing Pay sessions and NWC admin unlocks when the UI password
  changes, including resets through StartOS. Sign in with the new password
  and unlock NWC again to access its settings.

## [0.3.29] - 2026-11-20

### Security

- The Docker image can initialize the BOLT12 Pay password before serving
  requests when the installation supplies an initial password. The stored
  password takes precedence on upgrades and restarts.

## [0.3.28] - 2026-11-20

### Added

- Deactivate a Phoenixd connection to stop background sync and notifications
  on this installation. Reactivate it without replaying payments from the pause.
- Keep existing Phoenixd Offers and BIP353 addresses available on alias pages
  while disabling unavailable LNURL and BOLT11 fallbacks. Optionally hide those
  public alias pages while the connection is deactivated.
- Remove Phoenixd credentials from Setup and choose whether to keep the local
  Lightning History. Reconnecting the same node restores its wallet
  bindings.
- Optionally remove a Phoenixd wallet's local offers and alias pages along
  with their matching Cloudflare BIP353 records. Report DNS records that need
  checking with another provider.
- Recreate a missing public BIP353 record with LND when the address was
  previously bound to Phoenixd, even after removing that connection.

### Fixed

- Protect the public Setup address from bulk Phoenixd publication cleanup.
- Match Cloudflare TXT records split into multiple quoted chunks when removing
  Phoenixd alias publications.

## [0.3.27] - 2026-11-19

### Fixed

- Import existing Phoenixd payments into Lightning History without sending
  historical Android Companion notifications. Incoming payments settled after
  the wallet is attached can still notify during the initial sync.
- On upgrade, cancel pending or retrying historical Phoenixd deliveries left
  by older versions while preserving payment history and paired devices.

## [0.3.26] - 2026-11-18

### Added

- Add an optional Phoenixd wallet for interactive BOLT11 and BOLT12 payments,
  offer creation/decoding, Lightning addresses and LNURL payments.
- Support Phoenixd-only receiving aliases, public BOLT11/LNURL invoices and
  BIP353 publication, with each address bound to its original wallet.
- Support Phoenixd-backed NWC connections and encrypted local Nostr keys when
  no LND signer is configured, including zap settlement and push notifications.
- Support LNURL authentication and withdrawal with either LND or Phoenixd,
  including QR scanning, domain confirmation for login, and visible results.
- Add Setup navigation and a direct backend switch on Pay and Console.
- Give Setup an explicit BIP353 domain shared by the default BOLT12 address and
  all aliases, with live examples and separate explanations for LNURL fallback
  and Cloudflare zones. Existing configurations retain their derived domain.
- Check published alias DNS automatically when opening Console or Setup in
  Cloudflare mode and warn about missing, conflicting or outdated records.
  Offer an explicit bulk repair that reuses existing offers and wallet bindings,
  preserves old DNS names and clearly labels the action when replacing a
  conflicting BIP353 record. Keep unresolved problems reachable after
  dismissing the dialog and refresh verification after alias changes.
- Import Phoenixd payment history alongside LND history, preserving the wallet
  and direction of each transaction.
- Filter Lightning History by wallet and export the selected wallets and date
  range as CSV. Preserve both sides of payments between wallets.
- Preview BOLT12 minimum amounts locally and suggest them in an empty Pay amount
  field. Distinguish offer minimums from exact LNURL amounts; keep user-entered
  amounts and do not guess currency, quantity or conflicting protocol amounts.
- Show the receiving backend consistently in browser receipt toasts and include
  its family in encrypted Companion push messages. Android Companion 1.1.4 displays the receiving backend and
  opens the matching payment directly in Lightning History.

### Fixed

- Create the internal encrypted app signer automatically on first NWC setup,
  without requiring a notification nsec or Zap configuration. Standalone mode
  can initialize an empty legacy LND envelope; existing encrypted identities
  retain their original key binding. Explain local versus LND key unlocking.
- Publish alias BIP353 records under the receiving address domain, including
  subdomains and configurations with a separate LNURL domain. DNS verification
  checks the canonical address instead of trusting a legacy saved DNS name.
- Distinguish BIP353 and LNURL addresses in the alias manager. Its address-copy
  and address-QR actions now use BIP353; intentional separate fallback domains
  remain supported, and outdated saved DNS names show a republication hint.
- Use the BIP353 domain for the manual DNS preview and reject inconsistent
  BIP353 domain/default-address combinations before publishing or saving.
- Share incoming-payment notification deduplication across tabs and navigation,
  claim notifications atomically where supported, and suppress stale history
  replays and unbounded toast stacks.
- Keep background tabs from consuming browser payment alerts and retain live
  monitoring across navigation for delayed BOLT12 history imports. Deduplicate
  repeated rows within one response and start only one monitor per document.
- Surface Phoenixd's explicit BOLT11/BOLT12 failure reason and retain transport
  diagnostics for uncertain offer submissions, without retrying payments.
- Keep separate BOLT12 offer attempts so a later payment cannot inherit an
  earlier failure's timestamp or payer note; unresolved attempts still block
  resubmission, including attempts created before the update.
- Normalize LND signing responses for LNURL authentication and accept known
  plain-text Phoenixd offer/authentication responses.
- Explain LNURL TLS and callback failures and add a read-only link inspection.
- Diagnose Cloudflare Tunnel 1033 and HTML access pages instead of reporting
  only invalid LNURL JSON, without exposing voucher URLs or response bodies.
- Display the known BOLT12 invalid-amount error in sats in all five languages,
  preserving the exact millisatoshi values sent to the backend.
- Follow validated HTTPS redirects when fetching LND withdrawal metadata and
  distinguish metadata/callback HTML and proxy errors. Withdrawal callbacks
  are never automatically followed or retried.
- Preserve existing LNURL-withdraw callback query parameters when appending
  the LND invoice and challenge. LNbits voucher state such as id_unique_hash
  was previously lost, causing the service to reject otherwise valid requests.
- Unwrap LNbits wallet-launch links containing a lightning=LNURL query when
  pasting into LND Auth/Withdraw or inspecting a link, matching QR handling.
  Preserve HTTPS validation and the service's own callback query parameters.
- Keep the actual backend label on NWC activity rows; the NWC method label
  previously replaced it, leaving only the user-defined connection name visible.
- Include the LNDK CLI and reuse the existing LNDK sidecar in the isolated
  dual-backend test launcher, including after a host restart.

### Release highlights

- Android Companion 1.1.4 with payment-specific notification deep links,
  automatic transaction highlighting and preserved full history.
- Wallet filters and date-based CSV export in Lightning History.
- Improved Setup layout with backend selection first.
- Live-tested Phoenixd-only, LND and dual-backend operation.
- Existing Umbrel installations retain their LND integration;
  Phoenixd is available as an additional backend.

### Upgrade notes

- App version 0.3.26. Existing history migrates
  automatically to wallet/direction/payment-hash keys. Before migration, the
  app automatically snapshots the database and configuration under
  `backups/before-wallet-history-v1`; no manual backup is required to upgrade.
  Returning to the older schema requires restoring that automatic snapshot.
- Existing LND addresses and NWC connections retain LND. New aliases and NWC
  connections use the selected wallet and retain it after later switches.
- Phoenixd Keysend is not exposed by this integration. LNURL-withdraw and LNURL-auth have been tested with both LND and Phoenixd.

## [0.3.25] - 2026-11-16

### Added

- Show incoming-payment notifications across Pay, Setup and Console, with a
  direct link to the matching Lightning History entry.
- Show read-only incoming and outgoing balances for active LND channels,
  including total capacity, peer aliases and public keys.
- Add a Lightning History shortcut to the Pay action bar.

### Improved

- Make payment notifications easier to read over page content.
- Clarify supported payment types and move offer decoding into the Create offer
  panel, accessible from the QR menu.
- Scale channel liquidity bars to compare total balances across channels.
- Explain supported payment failures and link to Channel Liquidity when
  relevant.


## [0.3.24] - 2026-11-13

### Added

- Show deduplicated incoming-payment alerts with amount, payment category and
  optional comment in the authenticated Pay PWA, and open the matching
  Lightning History entry when an alert is selected.
- Copy the numeric sat value from Lightning History by tapping, clicking or
  using the keyboard on an amount.

### Fixed

- Remove legacy PWA caches, reload after a service-worker update and version
  local JavaScript and translation assets so updates do not reuse stale UI
  files or expose raw translation keys.

## [0.3.23] - 2026-11-07

### Added

- Encrypted browser-mediated Android Companion pairing for Umbrel, retaining direct pairing for StartOS.
- Authenticated push subscription renewal and device revocation.

### Improved

- Android Companion 1.1.3: streamlined pairing, clearer status and direct access to pairing management.
- Five-language interface support for the new pairing workflow.


## [0.3.22] - 2026-11-07

### Fixed

- Replace the outdated bundled Android Companion APK with the signed
  Android Companion v1.1.0 (versionCode 13).
- Ensure the in-app Android Companion download includes encrypted
  payment notifications, pairing and optional payment comments.
- Update the published APK checksum and document the requirement
  for an installed UnifiedPush distributor on Android.

## [0.3.21] - 2026-11-06

### Added

- Introduce optional end-to-end encrypted Android payment notifications
  through UnifiedPush, supporting self-hosted notification distributors.
- Ship Android Companion v1.1.0 with device pairing, revocation and
  notification settings.
- Support optional private payment comments from BOLT12 payer notes,
  Lightning Address payments, Keysend messages and supported BOLT11
  alias-fallback invoice descriptions.
- Add public payment-target discovery for supported aliases.

### Improved

- Open Android notification settings and Lightning History directly
  from the Companion, preserving the intended destination after login.
- Add dedicated SVG icons for Zap and Android notifications.
- Preserve device pairing and pending notifications across restarts.
- Deliver payment notifications without artificial waiting time while
  retaining delivery retries and duplicate protection.

### Fixed

- Reuse valid Pay sessions when navigating from Android notifications
  by using SameSite=Lax for the authentication cookie.
- Hide the empty Android Companion pairing QR container.
- Improve payment-comment classification and reconciliation without
  sending duplicate notifications.

## [0.3.20] - 2026-11-03

### Added

- Ship Android Companion v1.0.1 with native per-app language selection.
- Full five-language support: English, German, Spanish, French and Polish.
- Centralized translation catalogs for Console, Pay, login, public payment
  links, alias pages and Android Companion.
- Live language switching with English fallback and preservation of form
  inputs, QR content, pending requests and error states.
- Automated CI validation for translation keys, placeholders, generated
  assets and untranslated interface text.

### Fixed

- Refine language selectors with compact EN/DE/ES/FR/PL labels.
- Display the running application version in the Pay page footer.
- Initialize the Pay QR code with the configured payment address while
  preserving priority for an active BOLT12 offer.
- Improve mobile payment-target editing and touch-to-copy behavior.
- Display the editing button only on touch-oriented devices and improve
  the mobile action layout.
- Correct remaining untranslated interface labels and nested error messages.

## [0.3.19] - 2026-11-01

### Added

- Reuse supported outgoing payment targets from Lightning History directly in
  the Pay form, including Lightning/BIP353 addresses, BOLT12 offers, LNURL-pay
  strings and Keysend pubkeys when present in stored history. Never offer
  single-use BOLT11 invoices, hashes or unrelated technical identifiers.

### Changed

- Expand and refresh Lightning History automatically after a successful
  payment while retaining the Last Payment Result view.
- Reset amount and payer note when reusing a historical target. Require an
  explicit new payment action; no automatic repeat payment.
- Avoid opening the Android soft keyboard after automatic target insertion from
  contacts, clipboard, payment links and Lightning History, and dismiss it
  after successful payments. Manual typing and clipboard fallback stay intact.
- Open the contacts picker on Android without focusing Search Contacts or
  displaying the soft keyboard. Preserve desktop search autofocus and mobile
  search on deliberate tap.

### Fixed

- Prevent BIP353 payment resolution and LNDK invoice timeouts from blocking the web UI event loop.

## [0.3.18] - 2026-10-31

### Changed

- Submit the protected Pay login with Enter, the on-screen keyboard action or
  the Login button through one native form-submit path.

### Fixed

- Validate empty login attempts before sending them, prevent duplicate login
  requests while one is in progress, and preserve passwords exactly as entered
  in the same-origin JSON request body.
- Keep login errors and rate-limit feedback localized, and restrict post-login
  redirects to same-origin paths.

## [0.3.17] - 2026-10-31

### Added

- Add compact QR scanner, clipboard and contacts actions beside the Pay target.
  Detect and insert BOLT12 offers, BOLT11 invoices, LNURL targets, Lightning
  Addresses and node public keys directly from the clipboard.
- Show when the current payment target is already saved as a contact without
  repeating the Lightning Address below the Pay field.

### Changed

- Submit payments with Enter from the Pay form while reusing the existing
  validation and single-flight payment guard to prevent accidental duplicate
  submissions.
- Copy Lightning Addresses and BOLT12 offer strings by selecting the populated
  Pay field, with format-specific confirmation messages.
- Keep status messages visible in the mobile visual viewport while scrolling or
  using the on-screen keyboard, and provide clearer HTTPS guidance when Android
  blocks clipboard access on an insecure origin.

### Fixed

- Avoid the intermediate disabled clipboard state and keep browser-native paste
  fallback behavior available when automatic clipboard reads are restricted.
- Preserve the current address/contact context while simplifying the Pay layout
  and removing the duplicate Lightning Address action row.

## [0.3.16] - 2026-10-24

### Changed

- Update `rustls-webpki` to 0.103.16 for the eMudhra certificate distrust fix
  and refresh the bundled Rust TLS and networking dependencies.
- Rebuild the matching LNDK server and CLI images for AMD64 and ARM64 without
  changing application data or requiring a migration.

## [0.3.15] - 2026-10-21

### Added

- Show incoming BOLT12 payer notes in Lightning History separately from the
  offer memo. Preserve Unicode, emojis and line breaks without application-level
  truncation, and include notes in activity search.
- Persist received notes by payment hash before returning the payable invoice,
  retain them across restarts, and migrate existing history automatically.

### Changed

- Bundle matching LNDK server and CLI builds with an authenticated incoming-payment
  metadata API. Retain native onion messaging, amountless offers, descriptive offer
  memos and invoice reuse for repeated requests from the existing patched runtime.
- Preserve existing application data, payment history, NWC connections, aliases,
  identities, Keysend messages and custom-record handling. No manual migration
  or Companion update is required; the existing signed Android Companion remains
  available.

## [0.3.14] - 2026-10-19

### Fixed

- Recover Nostr Wallet Connect subscriptions after relay-side `CLOSED`
  messages and safely retry rate-limited response events without executing the
  original wallet operation twice.
- Narrow shared NWC relay subscriptions by both client author and wallet
  service pubkey to reduce unrelated relay traffic.
- Avoid republishing the replaceable NWC info event during rapid reconnects
  and advertise the supported invoice/history read methods consistently.

## [0.3.13] - 2026-10-17

### Fixed

- Provide separate standard 192x192 and 512x512 launcher icons plus a
  dedicated 512x512 maskable Android icon so browsers no longer have to reuse
  the maskable artwork for desktop integration.
- Keep the shared Pay/Console PWA identity introduced in 0.3.12 while making
  the Android install manifest requirements explicit.

## [0.3.12] - 2026-10-17

### Fixed

- Use one shared BOLT12 Pay PWA identity for the Pay and Console views so
  Chromium does not have to resolve two overlapping applications on the same
  server origin.
- Keep navigation between Pay and Console inside the installed app while
  retaining the existing routes and data.

## [0.3.11] - 2026-10-17

### Fixed

- Provide real 192x192 and 512x512 `any` icons whose pixel dimensions match
  the PWA manifests so Chrome can complete its installability check.
- Explain that Chromium does not offer PWA installation from Incognito or
  Private browsing windows and that Firefox on Linux has no direct PWA prompt.

## [0.3.10] - 2026-10-17

### Fixed

- Restore Chrome's direct PWA installation prompt after uninstalling either web
  app by using an effective network-only service worker fetch handler.
- Declare each PWA's own manifest ID for reliable installed-state detection on
  current desktop Chromium releases.
- Explain that installation must use the configured HTTPS origin instead of an
  insecure direct server port.

## [0.3.9] - 2026-10-17

### Added

- Add the BOLT12 Pay Android Companion 1.0.0 for safe handoff of BOLT11 invoices,
  BOLT12 offers, Lightning addresses, and Amethyst BIP321 links to the web payment form.
- Offer the signed Companion APK from the mobile web app on Android devices.
- Add German and English Companion interfaces and Android intent validation.

### Changed

- Preserve the configured BOLT12 Pay server across normal Companion app updates.
- Improve Android launcher, installer, and payment chooser icon sizing.
- Keep every handoff review-only: the Companion pre-fills the web form but never starts
  a payment automatically.

### Fixed

- Resolve Lightning addresses through the existing amount-entry flow before payment.
- Keep the local LNDK Compose overlay compatible with BOLT12 payments.

## [0.3.0] - 2025-09-27

### Bug Fixes

- Unneeded clone on pay_offer
- Use correct google.rpc.Status with structured error details

### Documentation

- Add docker and docker-compose support
- Remove make and use just to run tests
- Add error handling guide with grpcurl examples
- Change link to cargo-dist

### Miscellaneous Tasks

- Update readme
- Upgrade ring dependency
- Upgrade ubuntu image
- Use corepc-node instead of bitcoind
- Upgrade lnd to 0.18.5-beta
- Add simple nix flake
- Itest behind cfg and feature
- Add components to rust build ci
- Upgrade lnd protos
- Bump lightning and bitcoin to latest version
- Bump `rust-toolchain` to `1.85.0`
- Add justfile to handle commands
- Remove makefile
- Bump corepc-node to 0.8
- Bump ldk-sample
- Bump rand_core and rand_chacha
- Bump tonic related crates
- Bump mockall to 0.13.1
- Standardize error responses, adding stable machine codes
- Add LndError enum for improved LND error handling
- Bump dist from 0.28.0 to 0.30.0
- Bump install-nix-action to v31.7.0
- Use machine error codes in cli
- Replace nested LndStatus with String messages in error enums

### Refactor

- Move TLS utilities from server to main module
- Simplify quantity parsing by removing error handling
- Improve error handling in Bolt12InvoiceString conversion
- Extract repeated gRPC client setup and metadata handling

### Testing

- Upgrade bitcoind to 28_0
- Store stderr and stdout logs lnd itest
- Upgrade integration tests
- Move `test_transient_keys` from integration to `lnd_requests`
- Use `create_reply_path` from `lnd_requests` in integration
- Test get_invoice flow on integration tests
- After LND is running check that node address is in sync
- Add more channel capacity default network
- Add `wait_for_addresses_to_sync` helper
- Add integration test for check pay offer

### Cfg

- Point logs to the correct location

### Ci

- Add cli bin unit tests
- Use just to run tests on CI

### Cli

- Look in correct directory for tls cert
- Add tests reading certs and args
- Fix decode-invoice encoding docs
- Add fees limits args to pay_invoice and pay_offer
- Test fees args validations

### Handler

- Remove harmful unwrap of context
- Remove unauthenticated logs
- Remove payments from active hashmap when receiving error
- Do not respond invoice after verifying
- Refactor nested match condition when receiving invoice
- Remove unused payment states
- Extract `send_payment` and `track_payment` to `lnd_requests`
- Remove unused `Option` in `send_invoice_request`
- Fix clippy warnings
- Abstract `get_node_id_from_scid` in a separate method
- Respond to invoice requests with invoices
- Send `Invoice` message through LND
- Retry `pay_invoice` on failure for each blinded path

### Itest

- Extract setup ldk node to different function
- Add `wait_for_nodes_addresses` on lnd
- Add route error handling
- Fix flaky test on building network test payment retry
- Testing same node with multiple channels

### Messager

- Remove shutdown triggers
- Add a task that subscribe to custom message stream

### Messenger

- Close server on lnd kill
- Implement `ConnectionNeeded` event handling
- Add retryable wrapper
- Add a integration test to check reconnection.
- Increase sleep time on integration test
- Add an additional comment about the reconnection
- Add retry intents on connect to peer

### Multi

- Add logs when tracking payments

### Nix

- Add just to dev shell

### Offers

- Refactor code into a modular structure
- Add create_offer functionality
- Better peer selection for offers

### Onion_messenger

- Place subscribe to custom message in a loop.
- Add custom MessageRouter implementation

### Readme

- Update installation docs
- Correct required protoc version

### Ref

- Build ExpandedKey from lnd signature message
- Use larger invoices on lnd

### Server

- Default lndk conf in lndk dir

### Server+cli

- Expose create_offer

### Trait

- Implement `PeerConnector` to lightning client

## [0.2.0] - 2024-09-02

### Documentation

- Add instructions for paying an offer with the cli
- Add instructions for paying an Eclair offer
- Update docs with new mode for passing in creds
- Update docs with server updates
- Update cargo fmt instructions for contributors
- Update compiling instructions
- Add bakemacaroon instructions for paying offers

### Miscellaneous Tasks

- Update cargo-dist and regenerate
- Update release process documentation & remove cosign key

### README

- Add discord invitation
- Fix bakemacaroon typo

### Testing

- Add bitcoind node setup for testing
- Test that ldk node can send onion message
- Add lnd git submodule
- Add initial Makefile for lnd bin
- Organize needed bitcoind data in a struct
- Clean up directory structure
- Add a utility for retrying grpc calls
- Add lnd to integration tests
- Test that lndk forwards onion messages
- Specify log level in ldk nodes
- Split off connect_network fn for reuse
- Split out setup_lndk fn for reuse
- Update test pubkey to return two keys

### Actions

- Update github actions with new test process
- Install protobuf-compiler so we can build tonic_lnd
- Specify Rust version to use
- Update fmt workflow with max comment width
- Update codecov-actions to v4

### Cfg

- Pass in extra ips to tls certificate

### Cli

- Add global arguments for connecting to lnd
- Add cli command to pay offer
- Default macaroon path should depend on the specified network
- Add option to pass cert/macaroon in directly to cli
- Update CLI to connect to new gRPC server
- TLS connection with server
- Add option to pass in LNDK tls cert directly
- Return error code on error
- Split tls/macaroon processing into separate functions
- Add get_invoice/pay_invoice commands
- Don't pass in full cli args to read function

### Clippy

- Move outer attribute into inner
- Move outer attribute into inner

### Config

- Clarify where log file is stored by default

### Itests

- Update lnd submodule to tagged hash change
- Add walletrpc subserver to lnd Makefile/README
- Add lnd API calls needed to set up channels
- Export bitcoind for tests
- Bump ldk-sample to newer version
- Advertise ldk node address
- Set more granular lnd logs
- Add lnd new_address api call

### Lib

- Implement and use OfferMessageHandler on OfferHandler
- Refactor create_invoice_request to be a method of OfferHandler
- When finding route, add missing fee ppm parameter
- Move and Arc-ify OffersHandler
- Remove offer from map if we fail/succeed to pay

### Lnd

- Export network verifier for cli
- Export get_lnd_client, features_support_onion_messages & network checker
- Convert network string to lowercase before processing
- Move get network logic into separate function

### Logs

- Filter out useless dependency logs
- Add ldk sublogger

### Main

- Move main logic for running lndk into a library
- Replace simple logger with log4rs
- Ignore unused imports from configure_me
- Add config option for specifying log level
- Add grpc server config options
- Auto-create data directory at ~/.lndk
- Move logger setup further up
- Handle sigterm/sigint signals

### Main+lib

- Move logger out of run method

### Maintainers

- Add notes from first release

### Messenger

- Fix PeerConnected empty features bug

### Multi

- Propagate shutdown signal from caller to lndk
- Refactor to create OfferHandler and LndkOnionMessenger
- Add verification details to invoice request
- Split off uir signing portion of create_invoice_request into a method
- Upgrade to ldk v20
- Send offer payment
- Add option to pass cert/macaroon in directly to lndk
- Delete started channel
- Expose payment when done tracking it
- Setup grpc server
- Format comments to 100 width
- Separate pay_offer into two methods
- Remove metadata ir parameter
- Allow passing in a payer note
- Configurable timeout for receiving invoice
- Move to derive_new_key for key gen

### Offers

- Rename create_invoice_request
- Add logic for connecting to the introduction node peer
- Validate offer amount user input
- Wait for onion messenger ready signal before sending request
- Build a reply path for invoice request
- Send invoice request
- Verify invoice upon return
- Add InvoicePayer for paying an offer
- Add timeout for invoice response
- Change OfferState to PaymentState
- Return PaymentId for later use
- Split create_invoice_request from send_invoice_request
- Track active payments instead of offers
- Improve offer flow logs
- Handle invoice request build failures more gracefully
- Rename pay_invoice to send_payment
- Change validate_amount parameters
- Remove extra cltv expiry delta
- Add back extra cltv expiry delta
- Don't choose unadvertised node as introduction node

### Onion

- Remove RefCell from MessengerUtilities

### Readme

- Update branch instructions

### Release

- Update cargo-dist

### Server

- Require TLS for interacting with server
- New get_info and pay_offer endpoints
- Return invoice object for now
- Only log request message
- Include payer note in invoice contents
- Correctly convert invoice features

### Server+cli

- Add DecodeInvoice command

### Utils

- Add Default for MessengerUtilities to satisfy clippy

## [0.0.1] - 2023-05-18

### Documentation

- Add contributor covenant code of conduct v2.1
- Fix typo
- Add command for generating a custom macaroon

### Miscellaneous Tasks

- Generate release workflow with `cargo-dist`
- Include Sigstore Cosign signing in release workflow
- Add MAINTAINERS.md with release process
- Add release hook for CHANGELOG generation

### README

- Add architecture description for onion messages
- Link contributor guidelines
- Add more specific instructions for compiling and running LND
- Move architecture section to a separate file
- Split off the cargo-crev note into its own subsection
- Update running lndk instructions to make it more obvious there is a config file option

### Actions

- Include token in codecov action

### Arch

- Update references to org

### Cargo

- Add tonic_lnd dependency
- Add futures crate
- Add tokio with multi threaded runtime
- Update repository
- Set version to 0.0.1

### Contributing

- Add contributor guide
- Point developers to discussions for meta help
- Update references to org repo

### Cosign

- Add github actions pubkey and signature

### Github

- Add initial CI workflow
- Create coverage reports
- Use actions-rs/toolchain@v1; bump checkout action to v3

### Gitignore

- Add target and cargo lock

### Lnd

- Add docs for lnd node signer

### Lnd/docs

- Add documentation for lnd client setup and features

### Lndk

- Cargo new

### Main

- Add blocking lnd client fetch and example call
- Pull argument parsing out + add enum
- Run clippy fix
- Run cargo fmt
- Implement NodeSigner using LND signerrpc
- Implement EntropySource trait for Onion Messenger
- Implement logger trait for messenger utilities
- Add onion messenger
- Advertise onion messaging feature bit upon startup
- Test advertising of onion bit
- Add messenger events and consumer
- Run onion messenger events loop and init with online peers
- Implement peer events producer to supply messenger events
- Implement PeerEventProducer for LND's peer events stream
- Consume peer events from LND's subscription API
- Remove unnecessary info clone
- Small logging fixups
- Exit with error on bad args, don't panic
- Buffer by peers length +1 to prevent panic when we have no peers
- Remove copy trait from MessengerEvents enum
- Add incoming message events to consumer
- Add producer for incoming messages
- Implement IncomingMessageProducer trait for LND's grpc api
- Consume message events from LND's API
- Change name of messages_exit_sender to clarify that it's for incoming messages
- Add local CurrentPeers map to keep up-to-date track of peers to send outgoing onion messages to
- Alter testing pubkey function to generate a random key
- Update logs to match the outlined standards
- Add producer and consumer for processing outgoing onion messages
- Spin up outgoing message producer in a new task
- Send one outgoing message per peer rather than all at once
- Fail if LND does not support onion messages

### Maintainers

- Update cosign key pair generation

### Multi

- Make internal peers map private and surface via method
- Remove onion_support from peer_connected
- Add test utils with deterministic pubkey generation
- Rename current peers to TokenLimiter
- Add rate limiter trait implemented by TokenLimiter
- Add clock module for handling of time, implement with tokio
- Add rate limiting to current peers tracker
- Move lnd client setup and feature checks into lnd module
- Move LndNodeSigner into lnd module
- Move messenger utilities into onion_message module
- Move onion messenger into module

### Multi/refactor

- Move CurrentPeers into its own module

### Onion_messenger

- Fixup and update documentation

### Onion_messenger/docs

- Update MessengerUtilities docs

### Readme

- Update to require dev build tag and custom messaging workaround
- Move architecture to bottom of initial resource list
- Update links to org
- Add high level description of project and milestones
- Update github link to org

### Workflows

- Remove frozen tag from cargo test
