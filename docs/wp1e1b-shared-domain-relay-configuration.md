# WP1e.1b – Shared domain relay configuration and UX

Status: implemented; local targeted checks passed; release-runtime and manual
acceptance pending (2026-12-21). Base checkpoint:
`16c8e27f03a18eef6a240e25cb62af8775330c42`.
Retain WP1e.1a/a.1 and the accepted WP1d.3 report unchanged except the
prototype report's new acceptance section.

## Behavior

- Setup and Relay Manager offer one explicit **Use shared public domain**
  action when the configured effective LNURL HTTPS URL is suitable and the
  secured relay/launcher can support the shared ingress. For
  `https://pay.example.com` the proposed base is
  `wss://pay.example.com/relay/ws`. The candidate is not a pairing URL.
  Local IPs, local/private suffixes, onion, non-HTTPS, nonstandard ports,
  and non-root web paths are not eligible. DNS/TLS reachability is not
  inferred.
- Existing saved addresses are not changed when opening Setup, adopting a
  StartOS primary domain, changing domains, or restarting. Adoption only
  modifies the draft. Explicit saving and confirmation are mandatory for
  shared activation, deactivation and endpoint replacement. Existing
  auth/CSRF, revision checks, atomic config save and runtime policy apply.
- The one public WSS field retains custom addresses. The new
  `local_nwc_relay_shared_domain` strict boolean stores consent; no second
  domain/configuration store or migration. The existing public preference
  governs new connections only; the user can choose private new connections
  without disabling the existing shared ones. No existing NWC file, keys,
  capability, URI, grants, budget, identity/backend, wallet or payment history
  is rewritten by changing these settings.
- The actual NWC endpoint is `/relay/ws/nwc/<per-pair-capability>`.
  Only explicitly marked new pairs are admitted; old/private pairs remain
  usable on their old routes but are denied by the shared path. The bare base
  is not an unrestricted relay and `/relay` stays the authenticated
  manager. Independent root paths `/zap-receipts` and
  `/zap-notifications` retain the existing Go, privacy and recipient
  policies. They are forwarded only when the corresponding views are
  currently allowed; activation never enables a disabled policy, alters
  external delivery plans or rewrites pending receipts. Explicit confirmation
  warns that already enabled views may become reachable through the shared
  service on any forwarded origin, and that previously issued shared clients
  may lose access if the address changes or shared access is disabled.
- The existing Check public connection action uses the existing challenge
  under `/relay/ws/.well-known/bolt12-pay-relay-check`. A bridge-only,
  ephemeral HMAC over the Go result distinguishes actual shared ingress from
  direct relay routing. The old separate relay probe remains unchanged.
  The UI distinguishes saved/unverified, verified and failed checks;
  configuration changes and restart revoke proof. No public pair issuance
  until proof and current policy ACK. The check is from the operator's
  browser; success is not a guarantee of universal public reachability.
  A verification from LAN/Tailscale does not establish internet reachability.
- Launcher consistently enables the prototype's bounded Uvicorn WebSocket
  mode (1 MiB messages, queue 1, compression off). Shared configuration is
  refused if the launcher environment declares multiple web workers. Capability-bearing URL
  logging remains blocked; ordinary Uvicorn HTTP access logging is also
  suppressed by the launcher, even when shared ingress is off. Application
  logs remain. No additional proxy or service; all platforms use the same
  application code. The separate Khatru client listener stays available.
  Existing explicit prototype environment support is retained only when no
  persisted selection has been made.
- The five existing console/pay language catalogs and generated assets are
  consistent. Nostr identity & Zaps needs no new setting; its existing Relay
  Manager link is retained.

## Verification so far

| Check | Result |
| --- | --- |
| New persisted mode, direct proof rejection, independent views and candidate restrictions and invalid multi-worker configuration; existing affected old-pair isolation, unchanged URI marker, view independent revocation and legacy direct proof | 7 passed locally |
| Relay Manager one-address form, shared controls and status | 1 passed locally |
| Setup draft adoption, preservation on subsequent domain change and unsuitable domain; existing draft regressions | passed (Node) |
| Console language switching with new shared adoption button, preserved draft/requests | 1 passed |
| All five catalog keys and deterministic asset consistency | passed |
| Direct Setup and Relay Manager handler checks with synthetic data (auth/CSRF mocked, no ASGI transport) | passed: reject unconfirmed selection and missing consent-bearing revision, accept consent, preserve old address on domain move, disable and private new-pair preference |
| Release-runtime 14 specifically affected tests incl. authenticated API paths and real Go + Uvicorn proof/isolation | pending operator execution |

The prior twelve successful prototype release tests and resource measurements
are recorded in WP1e.1a.1; the full suite is not repeated. The sandbox cannot
access the Docker socket; the local ASGI HTTP test run stalled during the
first login and was stopped at 25 s without a result. The direct handler
checks are supplemental, not a substitute for the authenticated API tests.
Run on the operator host:

```sh
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1e1b.sh"
```

The script verifies the exact original release image and checkpoint; only
source overlays are mounted read-only, tmpfs config and no external network,
no real data, build or pull. The new runtime test checks direct Go proof
rejection, shared proof acceptance, old private capability denial, continued
marked sessions when public new-pair selection is turned off, explicit
disable/cleanup, and unchanged direct relay access.

## Manual acceptance (existing isolated test instance)

After successful release tests, run the prepared local-only launcher
`../prepare-wp1e1b-test.sh` (absolute command below). The old release image
has the original Uvicorn launcher: a restart alone cannot activate the new
bound ingress unless the new entrypoint is mounted. The script checks
image/checkpoint, designated isolated container, exclusive clone volume,
loopback ports and original mounts; asks for JA before replacement; uses
the same config/data volume, image, environment and connected networks
(including the LND audit network). Retains the old container stopped.
It does not print credentials, change the public tunnel/proxy or DNS,
rebuild or pull. The script is prepared, not executed or Docker-validated
in the sandbox. Never run two copies against the same wallet data.

```sh
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/prepare-wp1e1b-test.sh"
```

1. Log in to the existing isolated instance at
   `http://127.0.0.1:18049`. Separate relay port 18050 stays loopback-only.
   Before editing note existing public/private relay setting and NWC
   connections. Do not copy or disclose full URIs/capabilities.
2. In Setup with an eligible existing HTTPS domain, check suggested WSS
   base and that no old address changes until choosing adoption and saving.
   Cancel confirmation once; reopen and verify stored settings unchanged.
   Choose adoption, confirm and save. No automatic DNS changes, no
   automatic enabling of a stopped Khatru relay. Verify Relay Manager agrees.
3. Before any real shared-path proof, verify UI reports unconfirmed and
   refuses new public NWC creation. Existing private NWC remains usable.
   Don't change public tunnels in this phase: the isolated local web
   instance is not the public endpoint. A failed/missing verification is
   expected. Do not interpret candidate as reachable or attempt real public
   pair creation against a different installation.
4. Switch the new-pair preference to private and save; shared consent stays
   set. Disable shared ingress via its checkbox, cancel then confirm;
   existing separate relay path and unchanged NWC URIs remain. Restore
   original isolated settings explicitly when done.
5. Confirm custom WSS still works without shared consent. Check changing
   the base-domain draft does not rewrite saved custom/shared WSS. Check
   DE/EN/ES/FR/PL and narrow screen, both Setup and Manager, including
   current view settings and cancellation. Verify no admin access from
   protocol paths.
6. Mandatory later release-candidate native StartOS/Umbrel/Docker
   acceptance: only with an operator-approved existing HTTPS forwarding
   route, check actual browser proof, new marked NWC URI and usable client
   (including separate/private pairs, own receipts and encrypted delivery
   where already configured); confirm a domain move never changes issued
   URIs. Real public reachability cannot be accepted by local tests alone.

## Scope / changed files

Additional WP1e.1b changes: backend `app.py`, `config.py`,
`setup_config.py`, `local_nwc_relay.py`, `shared_relay.py`,
`entrypoint.sh`; UI `setup-draft.js`, `setup-ui.js`,
`relay-manager.js`, public index and admin relay HTML; five source
translations in each console/pay catalog and their two generated assets;
tests `setup_draft.cjs`, `console_language_switch.cjs`,
`test_unified_setup.py`, `test_relay_manager.py`, `test_shared_relay.py`,
`test_shared_relay_runtime.py`; architecture, prototype and this report.
The two local helper scripts are outside the repository. Previous prototype
files/diffs remain. WP1d.3 remains unmodified and should be included at
the next signed development checkpoint. No build, commit, push or live
tunnel/DNS change. WP1e.2, WP1e.3 and WP1f not started.

## Practical acceptance – 2026-12-21

All 14 targeted release-runtime tests passed in the unchanged v0.4.5.1
image (operator log: wp1e1b-release.i7anzr.log). The operator confirmed
public WSS via the existing Cloudflare tunnel, real NWC pairing and
operations, incoming zaps and Amethyst zap notifications, and public
reachability on mobile data without Wi-Fi or Tailscale. No additional
relay domain or forwarding rule was necessary. WP1e.1b is practically
accepted; the approved architecture and protocol remain unchanged.
WP1e.1c is authorized for UX refinement.
