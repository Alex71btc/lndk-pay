# WP1e.1c – One-click relay setup and UX polish

Status: implemented; targeted local tests passed; release-runtime and
manual acceptance pending. Checkpoint 16c8e27f03a18eef6a240e25cb62af8775330c42.

## Changes

- Setup and Relay Manager use the same three access modes: shared public
  domain, custom public WSS, private only. No new persistent mode field.
  Existing local and separate addresses, including hybrid shared/private
  selection, are retained unless the user explicitly saves a mode change.
  A contextual adoption action is shown only when an existing shared
  address/preference differs from the current proposal.
- Only a conservatively identified unused setup (initialized lifecycle,
  no relay settings, aliases/legacy mappings, pending zaps, NWC metadata or
  relevant history; read-only DB check) can preselect a shared-domain
  draft. No activation on open or ordinary unrelated configuration save.
  Explicit mode save and one confirmation persist validated settings and
  relay enablement through existing revision checks and atomic save.
  The existing secured supervisor starts the relay under the same control
  lock. A durable save with a runtime failure is not a successful probe.
- Shared and custom public mode save directs the browser to the Relay
  Manager (or reloads that page) with a one-shot address/revision-bound
  verification intent in sessionStorage. The saved origin is now in the
  page CSP; the original probe and confirmation endpoints are reused.
  No server-side request to the public URL and no TLS bypass. The bounded
  browser challenge rejects bad data, unexpected close and timeout.
  If not ready/check fails, show failure and retain manual Check public
  connection. No public new pair without server-side verified status.
  Private mode skips public verification and does not remove existing
  links or external proxies, while disabling shared ingress on explicit
  mode selection. Existing published shared NWC may become unreachable
  if the operator intentionally changes/disables its endpoint.
- Technical listener/runtime/target details are in a collapsible block.
  Separate proxy help only in custom public mode. Added Setup and Zap
  Notification shortcuts, including dirty-draft guarded navigation from
  Nostr identity & Zaps and a return link from existing Zap settings.
- The existing Relay Manager notification URL derives from saved public
  WSS origin at the established /zap-notifications path, visible/copyable
  when integrated delivery is selected and permitted. Clarified Amethyst
  manual relay subscription and distinction from Zap receipts; Primal
  Android still needs external delivery. No change to policy defaults.
- App Signer: inspected _initialize_nostr_notification_keys; it reads the
  existing stored/environment signer and generates a new one only if
  missing, saves the explicitly provided notification credential via the
  existing secret store. The existing identity dialog can provision a
  signer through its existing action. No duplication, automatic nsec
  transfer, new secret input or signer regeneration. WP5 stays separate.

## Verification

Operator's prior acceptance: all 14 WP1e.1b release tests passed and
Cloudflare shared WSS, NWC, Zap/Amethyst and mobile public access confirmed.
WP1e.1c local: new direct Setup and Relay Manager handler tests passed
(mocked auth/supervisor, synthetic config), including first-install guard,
consent, revision, atomic activation and preservation of policy/NWC data.
Relay Manager form test passed. Setup draft Node tests and new browser
probe test passed (matching revision/URL, success, invalid proof,
disconnect, timeout). Console language-switch and Zap dialog dirty draft/
shortcut tests passed. Five-language catalog checks, syntax and Git diff
checks passed. No Khatru or bridge protocol retesting requested.

Six targeted release image tests prepared:
```sh
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/verify-wp1e1c.sh"
```
Uses original v0.4.5.1 image with read-only code overlay, no operator data,
network, pull or build. Docker Desktop API is inaccessible to this agent;
release results remain pending. The existing isolated instance already
has the WP1e.1b launcher and data. Reuse its preparation script, which
accepts both the host source path and Docker Desktop /host_mnt source path:
```sh
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/prepare-wp1e1b-test.sh"
```
It restarts the isolated instance when the worktree entrypoint is already
mounted; otherwise follows prior guarded replacement procedure. No new
test data or backend credential entry. Script not executed here.

## Manual acceptance

1. Existing test instance: check saved shared mode and existing NWC links,
   no automatic change opening setup/manager. Review compact technical
   details and both navigation shortcuts.
2. Select shared mode, save/confirm; if stopped, relay starts and a browser
   probe runs automatically on the manager page. If existing HTTPS tunnel
   forwards to this exact test service, expect verified only after the
   actual challenge. Check failure/retry on unavailable routing without
   changing the tunnel. Verify no new public pairing before verification.
3. On existing isolated data, test cancel and explicit custom/private
   selection; record old links without revealing secrets, confirm no
   rewriting. Private mode may intentionally stop existing shared access;
   separate proxy configuration is untouched. Restore original tested
   shared mode deliberately if desired. No DNS or tunnel changes.
4. Check existing notification policy stays unchanged; use Zap notification
   shortcuts, verify existing signer retained, copy the derived notification
   relay URL and, if already using integrated DMs, add it manually in
   Amethyst. Verify receipt/DM distinction and Primal compatibility.
5. Check both screens in all five languages and narrow width. Fresh
   setup default is covered with synthetic configuration; native fresh
   install/StartOS/Umbrel acceptance belongs to the common release candidate.

WP1d.3 retained unmodified. No Khatru engine, relay bridge, TLS policy,
NWC URI or key-store changes, no builds, commits, pushes, DNS or public
tunnel changes. WP1e.2, WP1e.3, WP1f and WP5 not started.

## Fresh-installation acceptance preparation – 2026-12-21

All six targeted WP1e.1c release-runtime tests passed in the unchanged
v0.4.5.1 image (operator log: wp1e1c-release.G8xI2n.log). Full manual
acceptance remains pending.

A separate local-only starter is prepared outside the worktree:

```sh
bash "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/start-wp1e1c-fresh-test.sh"
```

It preflights ports 18051/18052 and refuses existing resource names,
checks the exact checkpoint and release image, creates and verifies a
new empty volume without copying image data, and uses a separate bridge
network. Current backend/frontend/assets and entrypoint are mounted
read-only (Docker Desktop /host_mnt inspect variants accepted).
Only the fresh web and relay client ports are bound to loopback. No
settings, secrets, credentials, data or network attachment are copied
from the existing 18049/18050 instance. After startup, the public setup
status endpoints must report no configured password, backend or domain.
The database schema is created normally by the application.

The operator will configure the fresh public domain and tunnel separately.
Create the local admin password before making the instance public.
Phoenixd can be entered through existing Setup; LND access remains a
deployment/platform prerequisite rather than a new UI credential workflow.
Use a separate browser profile/private window because loopback cookies are
host-scoped, not port-scoped. The starter is syntax-checked, not executed:
Docker and host-port inspection are blocked in the agent environment.

## Manual acceptance – 2026-12-21

Status: ACCEPTED (WP1e.1c). Operator confirmed all six release-runtime
tests and practical fresh installation on ports 18051/18052 with
`fresh.alex71btc.com`: Phoenixd-only setup, automatic relay start after
Save setup, actual browser WSS verification through the existing
Cloudflare tunnel, LNURL, NIP-05, Zaps, own Zap receipts, native Amethyst
Zap notifications and Companion Android push without a personal
notification nsec, Wallet Manager toast, and Phoenixd NWC self-Zaps.
Mobile access without WLAN/Tailscale and NWC/Zap delivery after restart
also passed. The reported missing Wallet Manager toast was caused by
the unrelated disabled Zap wallet, not application code.

The remaining first-installation UX improvements are separate WP1e.1d
work. No payment, Toast, WebSocket bridge or Khatru protocol changes
are required for those improvements.
