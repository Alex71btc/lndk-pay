<a id="-bolt12-pay"></a>

# <img src="app/assets/icon-192.png" alt="" width="48" height="48" align="absmiddle">&nbsp;BOLT12 Pay

**Self-hosted Lightning addresses, payments, wallet management and Nostr identity.**

BOLT12 Pay connects to your existing **LND node** and uses an integrated, modified fork of
**[LNDK](https://github.com/lndk-org/lndk)** for **BOLT12 offer creation and payments**,
including **amountless offers**.
Alternatively, use an **external [Phoenixd](https://github.com/ACINQ/phoenixd) backend**, or connect both through one interface.
Send and receive Lightning payments, manage your backends’ on-chain funds, publish your own
payment pages and connect Nostr applications to your server.
Wallet funds and channels remain managed by your connected Lightning backends.

**Released: v0.4.4** · [Release notes](CHANGELOG.md#044)

Available on **StartOS** and **Umbrel**.

<p>
  <a href="https://marketplace.start9.com/?registry=https:%2F%2Fcommunity-registry.start9.com%2F&amp;id=bolt12-pay"><img src="https://img.shields.io/badge/StartOS-Community%20Registry-purple" alt="Available on StartOS — Community Registry" height="42"></a>
  &nbsp;&nbsp;
  <a href="https://apps.umbrel.com/app/bolt12-pay"><img src="https://apps.umbrel.com/api/app/bolt12-pay/badge-dark.svg" alt="Available on the Umbrel App Store" height="42"></a>
</p>

[Install](#installation-and-quick-start) · [User guide](#configuration-and-user-guide) ·
[Roadmap](#development-roadmap) · [Screenshots](#application-screenshots) ·
[Security & privacy](#security-and-privacy)

## Self-host everything.

Your Lightning addresses. Your Nostr identity. Your wallets.
Your relay *(planned)*. Your server. Your level of privacy. Your choice.

- **Choose your wallets:** use LND with bundled LNDK, Phoenixd, or both side by side.
- **Own your receiving setup:** manage standard addresses and alternative aliases,
  independently of the wallet selected for spending.
- **Share a public payment page:** offer QR codes, reusable receiving addresses,
  variable or fixed amounts and an optional BOLT11 fallback for older wallets.
- **Use the interface that suits you:** the web app, installable PWA and existing
  Android Companion are available today; a full native Android client is planned.

### Wallet Manager

![Wallet Manager with Phoenixd selected, Lightning and on-chain deposit balances, Pay and Receive actions, and backend switching](docs/images/wallet-manager.png)

Wallet Manager with Phoenixd selected in a dual-backend demo. Balances are
synthetic example data. [See the LND view and backend setup](#application-screenshots).

### Public receiving page

![Public receiving page with a standard BIP353 address and QR code, a variable-amount alias and a fixed-amount donation alias](docs/images/public-alias-page.png)

Share standard receiving addresses and alternative aliases from your server,
with QR codes and variable or fixed amounts. Public payment pages are separate
from the authenticated Wallet Manager.

## ✨ Features

| Area | Available in v0.4.4 |
| --- | --- |
| **Lightning payments** | Create and pay BOLT12 offers, BOLT11 invoices and Lightning Addresses; LNURL-pay fallback, LNURL-auth and LNURL-withdraw. Camera scanning, clipboard input, QR-image import, BIP21 and Bitcoin address input. |
| **Wallet Manager** | Lightning and on-chain balances, channel liquidity for active LND integrations, sats/BTC/fiat display and balance hiding. Receive via BOLT11, BOLT12/BIP353, LNURL or on-chain. |
| **On-chain management** | Manage existing backend wallets: LND UTXO selection, fee recommendations, supported RBF/CPFP; Phoenixd swap-in deposits, splice-out withdrawals, splice tracking and channel CPFP. |
| **Lightning Address Manager** | Wallet-bound BIP353 and LNURL addresses, alternative offers, independent receiving-backend selection, DNS publication checks and public homepage settings. Optional Cloudflare DNS automation. |
| **Public alias pages** | Standard receiving addresses, alternative aliases, QR codes, variable or fixed amounts and an explicitly requested BOLT11 fallback invoice. |
| **History & fiat** | Lightning History and On-chain History with wallet filters, current and historical fiat values, cached spot/minute/hourly/daily references, expandable rate details, persistent provenance and CSV exports. Incoming BOLT12 payer notes and LNURL comments. |
| **Nostr & NWC** | Nostr identity, NIP-05 verification, NIP-57 Zaps, encrypted Zap notifications and wallet-bound Nostr Wallet Connect connections with individual permissions and spending budgets. |
| **Web, PWA & Android** | Installable web app and Android Companion for Lightning links, native QR scanning and optional encrypted Lightning/on-chain notifications. Independent Companion fiat settings. |
| **Payment validation** | Local BIP353 DNSSEC validation, LNURL invoice integrity checks and explicit unsigned-domain compatibility controls. Versioned payment-target discovery JSON for wallets and automated clients. |
| **Languages** | English, German, Spanish, French and Polish, switchable without reloading. |

<a id="roadmap"></a>

## Development roadmap

| Milestone | Status | Direction |
| --- | --- | --- |
| **v0.4.4 — Wallet & Payment Platform** | **Released** | Redesigned Wallet Manager, advanced on-chain management, independent Lightning backends, Lightning Address Manager, improved security and historical fiat valuations. |
| **v0.4.5 — Integrated Nostr Relay** | **Next milestone** | Lightweight, optional self-hosted relay dedicated to NWC, Zaps and Nostr Identity, with privacy-focused access control, limited resource consumption and continued support for external relays. No general-purpose social media relay or complete Nostr timeline storage. |
| **v0.5.0 — Native Android Experience** | **Planned** | Evolve the existing Companion into a fully native BOLT12 Pay client: Wallet Manager, Lightning payments, transaction history, secure server pairing, device-specific permissions and biometric protection. Wallet credentials and payment processing remain server-side. |
| **v0.5.x — Full Native Management** | **Long-term vision** | Native on-chain wallet management, UTXO selection, fee management, RBF, CPFP, Lightning Address Manager, NWC, Nostr Identity, integrated Relay Manager and advanced administration. |

The existing web application and PWA will remain fully supported. The roadmap
describes the intended development direction; features, priorities and version
assignments may evolve. It does not set release dates.

<a id="screenshots"></a>

## Application screenshots

The management and payment views show a local demo with synthetic example data.
The Android capture shows the current Companion settings.
On-chain and history examples are expanded below. Open the additional LND
section for two more screenshots.

**Lightning Address Manager**

![Lightning Address Manager showing example aliases with independent LND and Phoenixd wallet assignments](docs/images/lightning-address-manager.png)

Manage receiving addresses and their wallet assignments independently of the
wallet selected for spending.

<details>
<summary>Show 2 more screenshots: LND wallet and backend setup</summary>

**Wallet Manager with LND selected**

![Wallet Manager with LND selected and the original Backend saved confirmation after switching backends](docs/images/wallet-manager-lnd.png)

The original **Backend saved.** confirmation shows the backend switch.
Balances are synthetic example data.

**Backend setup**

![Demo setup showing both LND and Phoenixd integrations and LND selected as the active backend](docs/images/backend-setup.png)

LND and Phoenixd integrations in the same demo installation.

</details>

<details open>
<summary>On-chain management and UTXO selection — 2 screenshots</summary>

![LND on-chain payment form with fee selection and a manually selected example UTXO](docs/images/onchain-management.png)

Choose transaction inputs, a fee rate and how fees affect the recipient amount.
This example uses synthetic regtest data.

**Review before sending**

![LND on-chain review showing the recipient amount, network fee, total wallet debit and selected example UTXO](docs/images/onchain-review.png)

Review the amount, fee and selected inputs before confirming the transaction.

</details>

<details open>
<summary>Lightning History and historical fiat details</summary>

![Synthetic Lightning History with LND and Phoenixd BOLT12 payments, payer notes, a Zap and expanded historical fiat reference details](docs/images/lightning-history.png)

Example payments with payer notes, wallet attribution and an expanded historical
fiat reference, including its source, reference time and rate basis.

</details>

**Android Companion**

<img src="docs/images/android-companion.png" alt="Current Android Companion with server connection, UnifiedPush notifications, payment-comment settings and USD fiat estimates" width="360">

The existing Companion supports payment handoff, encrypted notifications and
independent fiat settings. A fully native Wallet Manager is part of the roadmap.

## Installation and quick start

| Platform | Start here |
| --- | --- |
| **Umbrel** | Install from the [Umbrel App Store](https://apps.umbrel.com/app/bolt12-pay), open `https://umbrel.local:8367` and choose your backend in Setup. [Complete Umbrel, HTTPS and Tunnel guide](#-umbrel-setup). |
| **StartOS** | Install from the Community Registry, run **Create UI Password**, start the service and choose your backend. [Complete StartOS guide](#-startos-setup). |
| **Docker** | Use the standalone Phoenixd-only Compose example, set the initial password and configure your existing Phoenixd server. [Docker instructions](#-standalone-docker--phoenixd-only). |

### Guide contents

- **Install & connect:** [Before you start](#-before-you-start) · [Umbrel](#-umbrel-setup) · [StartOS](#-startos-setup) · [Docker](#-standalone-docker--phoenixd-only)
- **Configure receiving:** [Backends & lifecycle](#lightning-backends) · [Domains, BIP353 & LNURL](#-domain-configuration-bip353-vs-lnurl) · [DNSSEC](#dnssec-setup-for-bip353-addresses) · [Cloudflare Tunnel](#cloudflare-tunnel-on-umbrelos-20) · [Local HTTPS & CA](#trust-umbrelos-20-https-for-local-pay-app-and-qr-scanner-access)
- **Use your wallets:** [Wallet & payments](#wallet-and-payments) · [Address Manager](#lightning-address-manager) · [Public alias pages](#public-alias-pages) · [On-chain management](#on-chain-management) · [History, fiat & CSV](#historical-fiat-values-and-csv)
- **Connect applications:** [Nostr identity & Zaps](#-nostr) · [Encrypted Zap notifications](#2-enable-encrypted-zap-notifications) · [NWC & troubleshooting](#-nostr-wallet-connect-nwc) · [Android Companion & pairing](#android-companion) · [Payment target discovery](#payment-target-discovery)
- **Operate safely:** [Security & privacy](#security-and-privacy) · [Access control](#-access-control) · [Privacy cleanup](#privacy-cleanup-of-a-removed-lightning-backend) · [Backups](#backups-and-upgrades) · [Architecture](#-architecture) · [License](#-license)


---

## 🌍 Before You Start

BOLT12 Pay works best when you already own a domain name.

Recommended:

- a personal domain (for example `yourdomain.com`)
- DNS hosted at Cloudflare
- Cloudflare API Token (optional, for automatic DNS management)

Without a domain you can still:

- create, pay and receive BOLT12 Offers
- use the private wallet and on-chain payment functions locally

However:

- BIP353 Lightning Addresses require a domain
- LNURL Addresses require a domain
- Public payment pages require a public domain

### Official app availability

BOLT12 Pay is officially available on:

- Umbrel App Store
- StartOS Community Registry / Marketplace

---

> **Important upgrade notice since v0.4.3 — BIP353 and DNSSEC**
>
> Strict DNSSEC validation is now the default for outgoing BIP353 payments.
> If a previously working BIP353 address stops working after upgrading,
> check whether the recipient's domain supports DNSSEC.
> For eligible unsigned domains, open Setup, enable
> **Allow unsigned BIP353 addresses (not recommended)** and save.
> This compatibility option reduces security and requires explicit
> confirmation for each payment. Invalid or unavailable DNSSEC proofs
> remain blocked. Enable DNSSEC on your own domain to protect your
> published BIP353 addresses.
> Direct BOLT12 offers and ordinary LNURL payments remain available.
> Since v0.4.4, ordinary LNURL payments no longer wait for optional
> BIP353 discovery or require unnecessary DNSSEC confirmations.
> The payment method dialog appears when both methods are available.
> Explicitly selected BIP353 payments retain strict validation.

---

<a id="-umbrel-setup-manual-lnd-config-required"></a>

## 🟣 Umbrel Setup

### Quick start

1. Install **BOLT12 Pay** from the Umbrel App Store.
2. Open `https://umbrel.local:8367`. On first launch, BOLT12 Pay opens **Setup**.
3. Choose **LND + LNDK**, **Phoenixd only**, or **Dual** and configure the backend.

<a id="lnd-v021x-recommended"></a>

For **LND + LNDK**, install and sync Umbrel's **Lightning Node** app, unlock its
wallet and provide active channels. LND v0.21 and newer include Onion Messaging;
no manual LND configuration is required. **Phoenixd only** needs a reachable
Phoenixd daemon and its API credentials; the Lightning Node app is optional.

If you install Lightning Node after BOLT12 Pay, recreate BOLT12 Pay through
Umbrel so it detects the node, then choose **Add LND** in Setup. Deactivation
stops LND requests and LNDK. An existing read-only LND credential mount remains
until Umbrel recreates the container.

When Cloudflare automation asks for the **Zone Domain**, enter the root domain, for example `yourdomain.com` — not `pay.yourdomain.com`.

#### Reverse proxy client identity

Forwarded client IP headers are ignored by default. Requests through the same
unconfigured proxy share rate limits. Advanced operators can configure exact,
verified proxy IPs using `BOLT12_PAY_TRUSTED_PROXIES`; never trust a shared bridge
or arbitrary private network. See the [trusted proxy deployment notes](docs/wp6.4a-trusted-proxy.md).

The HTTPS hostname already configured as the Lightning Address base URL in
Setup automatically requires Secure cookies when the ingress preserves Host.
Other local HTTP hostnames remain usable. Use HTTPS redirects at the public
edge. For HTTPS-only deployments, `PAY_UI_COOKIE_SECURE=true` protects all
hostnames. Native HTTPS is detected automatically. Mixed HTTP/HTTPS on the
same hostname still requires a verified scheme proxy; never trust arbitrary
forwarded headers. See the [cookie security deployment notes](docs/wp6.4b-cookie-security.md).

<a id="lnd-v0201-beta"></a>
<a id="--upgrading-from-lnd-v020x-to-lnd-v021x"></a>
<a id="step-1--edit-lnd-config"></a>
<a id="step-2--add-this"></a>
<a id="step-2--edit-lnd-config"></a>
<a id="step-3--add-this"></a>
<a id="step-3--restart-lightning-node-app"></a>
<a id="step-4--restart-lightning"></a>

#### Legacy LND upgrade notes

Only LND v0.20.1 and older needed the legacy custom-message configuration.
Before upgrading an old installation to LND v0.21 or newer, remove its complete
legacy custom-protocol block and restart LND before the update. Current LND
versions have native Onion Messaging; do not copy old custom-message settings
into a new installation. Run only one LNDK instance per node.


<a id="umbrel--cloudflare-tunnel-note"></a>

### Cloudflare Tunnel on UmbrelOS 2.0

Use Umbrel's HTTPS origin and keep certificate verification enabled. The Umbrel CA certificate only needs to be available to the **Cloudflare Tunnel app** for this setup. You do not need to install it on every device that opens your public domain or an Alias page; visitors receive the normal public Cloudflare certificate.

Before configuring the public hostname:

1. Download the **Umbrel Local HTTPS CA** certificate in Umbrel: **Settings → Advanced settings → Network → How to use HTTPS → Advanced certificate settings → Download certificate**.
2. Open the **Files** app in Umbrel.
3. Navigate to **Apps → cloudflared → data**.
4. Select **Upload** and place the certificate there with the exact filename `umbrel-local-ca.crt`. Confirm that it appears next to the existing `token` file.
5. Restart the Cloudflare Tunnel app. Inside its connector container, the certificate is now available as `/data/umbrel-local-ca.crt`.
6. Configure the public hostname with the settings below.

![Download the Umbrel Local HTTPS CA certificate](docs/images/umbrel-download-local-ca.png)

![Umbrel Files path for the Cloudflare Tunnel CA certificate](docs/images/umbrel-cloudflare-data.png)

| Cloudflare setting | Value |
| --- | --- |
| Service | `https://umbrel.local:8367` |
| Origin Server Name | `umbrel.local` |
| Certificate Authority Pool | `/data/umbrel-local-ca.crt` |
| HTTP2 connection | On |
| No TLS Verify | **Off** |
| Match SNI to Host | Off |
| HTTP Host Header | `umbrel.local` |

![Cloudflare Tunnel settings for UmbrelOS 2.0](docs/images/umbrel-cloudflare-tunnel.png)

Under **Origin request and connection settings → HTTP Settings**, set **HTTP Host Header** to `umbrel.local` as well. This is a separate setting from **Origin Server Name** under TLS. It makes Cloudflare send requests to Umbrel with the host name Umbrel expects; without it, the public domain may fail to open the landing page, `/pay`, and `/app` (including the setup screen at `/app?setup=1`).

![Cloudflare Tunnel HTTP Host Header set to umbrel.local](docs/images/umbrel-cloudflare-http-host-header.png)

If your device can reach Umbrel through Tailscale, you can open the public domain and follow Umbrel's login redirect when prompted. After signing in, you can use the full BOLT12 Pay app through the domain without entering Umbrel's LAN IP manually.

In BOLT12 Pay, enter your public Tunnel address — for example `https://pay.yourdomain.com` — as the **LNURL Base URL**. Wallets need this public address to find your Lightning Address and complete payments.

<a id="recommended-setup-cloudflare-access"></a>
<a id="cloudflare-tunnel--access"></a>

Cloudflare Access is optional. If you use it, protect only the private admin area. Do not put a Cloudflare login in front of the entire public domain, because wallets cannot click through a login page and payments would fail. See [Cloudflare Access Control settings](#cloudflare-access-control-settings-optional) for an example.

<a id="trust-umbrelos-20-https"></a>

#### Trust UmbrelOS 2.0 HTTPS for local `/pay`, `/app` and QR scanner access

This is a separate, general UmbrelOS step. It is needed on any device that should directly access local pages such as `/pay` and `/app` (the console) at `https://umbrel.local:8367`. Trusting the local CA removes browser certificate warnings and allows secure camera access for BOLT12 QR scanning. It is not required for visitors opening BOLT12 Pay or an Alias page through your public Cloudflare domain.

UmbrelOS 2.0 uses a private **Umbrel Local HTTPS CA** for local addresses. Download it from **Settings → Advanced settings → Network → How to use HTTPS → Advanced certificate settings → Download certificate**, then install the CA certificate on every device that should open BOLT12 Pay locally. Install the CA certificate, never a private key.

On Debian or Ubuntu, assuming the downloaded certificate is named `umbrel-local-ca.crt`:

```bash
sudo install -m 0644 ~/Downloads/umbrel-local-ca.crt /usr/local/share/ca-certificates/umbrel-local-ca.crt
sudo update-ca-certificates
```

Completely restart the browser afterwards. The local addresses are:

```text
Umbrel:       https://umbrel.local
BOLT12 Pay:   https://umbrel.local:8367
Pay page:     https://umbrel.local:8367/pay
Console:      https://umbrel.local:8367/app
```

A redirect to an Umbrel login page is normal and does not indicate a certificate error.

- Firefox: if the CA is still not trusted, import it in Firefox certificate settings or enable `security.enterprise_roots.enabled` in `about:config`.
- Chromium: inspect certificate handling at `chrome://settings/certificates`.
- Camera access is stored separately for `https://umbrel.local` and `https://umbrel.local:8367`. Allow it for the address including port `8367`.

`about:...` and `chrome://...` belong in the browser address bar, not in a terminal. If the camera works in a private window but not in the normal profile, reset the camera permission and stored site data for `https://umbrel.local:8367`.

---

<a id="-startos-setup-recommended"></a>

## 🟢 StartOS Setup

BOLT12 Pay is available in the official Start9 Community Registry for StartOS 0.4.

<a id="-startos-community-marketplace"></a>

### Install from Community Registry

Inside StartOS:

1. Open **Marketplace** and switch to **Community Registry**.
2. Search for **BOLT12 Pay** and install it.
3. Run **Create UI Password**, start the service and open its web interface.
4. Choose **LND + LNDK**, **Phoenixd only**, or **Dual** in **Setup**.

<a id="requirements"></a>
<a id="install-lnd"></a>
<a id="bolt12-pay-automatically-detects-native-onion-messaging-support-on-newer-lnd-versions"></a>

For LND, use the official StartOS LND package with its wallet unlocked and
active channels. In Setup, confirm **Add LND** to request access, then confirm
again after the service restart to verify the node. LND v0.21 and newer support
Onion Messaging without manual configuration. LNDK is bundled with BOLT12 Pay.

**Phoenixd only** needs no LND dependency. Configure the reachable Phoenixd
daemon and its API credentials in Setup. Existing installations retain their
saved backend configuration. Removing the LND integration revokes its credential
mount when StartOS rebuilds the service.

[StartOS package repository](https://github.com/Start9-Community/bolt12-pay-startos)

### Remote Access (recommended)

Recommended:

- Cloudflare Tunnel
- Cloudflare Access for admin protection

Public payment endpoints must remain reachable.

---

## 🐳 Standalone Docker — Phoenixd only

The [standalone Compose file](deploy/docker-compose.phoenixd-only.yml) runs
BOLT12 Pay with its own app data volume, without an LND credential mount or
an LNDK process.

Set `BOLT12_PAY_INITIAL_PASSWORD` in the environment. From this repository, run:

```bash
docker compose -f deploy/docker-compose.phoenixd-only.yml up --build -d
```

Open `http://127.0.0.1:8091` and configure Phoenixd in **Setup**. The example
listens on loopback and creates a fresh data volume. For public receiving
addresses and Zaps, put it behind an HTTPS reverse proxy.

---

## Configuration and user guide

<a id="-requirement-lnd-lightning-node"></a>

### Lightning backends

Choose a mode in **Setup**:

| Mode | Requirements | How it works |
| --- | --- | --- |
| **LND + LNDK** | An LND node with active channels | The bundled LNDK supplies BOLT12 support; LND manages the wallet and channels. |
| **Phoenixd only** | A reachable Phoenixd daemon and its API credentials | Phoenixd handles payments and channels. No LND or LNDK connection is needed. |
| **Dual** | Both backends | Switch the active spending wallet in Pay or the Console. |

Both backends support offers, receiving aliases, BIP353, LNURL/BOLT11 and
wallet-bound NWC connections. Phoenixd manages its channels automatically;
its HTTP API does not expose Keysend. With LND, run only one LNDK instance per
node to avoid competing invoice responses.

Existing receiving addresses and NWC connections retain their original wallet
when the active spending backend changes. New aliases and connections use the
selected wallet. Existing LND-encrypted Nostr identities still need their
original LND signer; they are never silently replaced in standalone mode.

On a new installation, BOLT12 Pay connects to LND only after you choose
**Add LND**, even if the deployment already provides LND access. A Phoenixd-only
installation can serve public addresses, Zaps and NWC alongside a separate
routing node.

<a id="packaging-and-isolation"></a>

#### Manage backend connections

**Deactivate** runs the checks for pending operations, preserves all wallet
bindings and migrates any LND-encrypted app secrets to the local wrapping key.
**Resume** verifies the original node. **Remove** can perform the same checks
directly or finish offline after successful deactivation. It removes only the
BOLT12 Pay integration. The LND wallet, channels, history, NWC connections
and public address bindings are preserved. **Add LND** reattaches saved LND
bindings only to the verified original node and network. Previously shared
offers and DNS records can continue to identify the wallet they were published
for, even after removal.

To erase retained app data after removing a backend, use the separate
[privacy cleanup](#privacy-cleanup-of-a-removed-lightning-backend) action.

---

<a id="private-wallet-view-source-implementation"></a>

### Wallet and payments

The authenticated **Pay** page shows the selected wallet, its balances and
matching **Pay** / **Receive** actions. Use sats, BTC or fiat, choose
Kraken/Coinbase/CoinGecko rates, and hide balances with the eye button. Display
and visibility preferences are remembered per browser.

#### Lightning Address Manager

Manage standard receiving addresses, alternative aliases and public BOLT12
offers independently of the active spending wallet. Choose the standard
receiving backend, verify existing DNS publications and configure which
payment targets appear on your public homepage.

The Wallet Manager and Lightning Address Manager provide shortcuts to
additional tools. Channel liquidity is displayed when the LND integration
is active, including dual-backend operation with Phoenixd selected.

#### Public alias pages

The public homepage can show standard receiving targets and a directory of
alternative aliases. Each public alias has its own payment page with QR codes
and a variable or fixed amount. Choose which addresses and offers are displayed
in the Lightning Address Manager; receiving routes stay bound to their wallets.

Public Alias pages use the Lightning Address/LNURL path without creating a BOLT11 invoice in the background. A visitor can explicitly click **Generate BOLT11 fallback invoice** if an older wallet still needs one. For an alias with a variable amount, the visitor enters the amount first; an alias with a fixed amount uses its configured value. Reloading the page never creates another invoice.

#### Receive

- **BOLT11:** create an invoice for the selected wallet.
- **BOLT12 / BIP353:** show the wallet's standard offer and receiving address,
  with separate address and offer QR codes, copy actions and a larger QR view.
  Published alternative addresses for the selected wallet are also available.
  Create an offer or publish a new alias with configured Cloudflare DNS directly
  from the dialog. An existing standard address with unknown wallet ownership
  can be assigned through explicit republication.
- **LNURL:** use an existing receiving alias or create one for the selected wallet.
- **On-chain:** show a receiving address with QR and copy actions.

<a id="pay-and-activity"></a>

#### Pay and history

Paste a payment target, scan it with the camera or import a QR image. Bitcoin
addresses and BIP21 links open the on-chain flow. Combined Bitcoin/Lightning
requests ask which payment method to use. Every payment requires confirmation.

Lightning History and On-chain History offer wallet filters, transaction details,
current and historical fiat values, and CSV export. Incoming BOLT12 payer notes
are stored separately from offer descriptions and remain available after restarts.
Unicode, emojis and line breaks are preserved without an additional app-level
length limit; the sending wallet and protocol determine what can be transmitted.
Notes are rendered as text, not HTML.

#### On-chain management

LND provides on-chain send/receive, manual UTXO selection, fee recommendations
and supported CPFP/RBF fee increases. Phoenixd provides swap-in deposits,
splice-out withdrawals and channel CPFP, with swap-in/splice tracking in
On-chain History. Phoenixd fee credit is shown separately from spendable funds.
Use the default mempool.space explorer or configure your own; local HTTPS
explorers support importing their public root CA in **Wallet → Details**.

#### Historical fiat values and CSV

Both histories provide fiat valuations for past transactions, with expandable
exchange-rate details. Cached spot, minute, hourly or daily references are used
where available, with their provenance retained across restarts. CSV exports
include historical price references. Missing historical rates remain unavailable;
they are not replaced with today's exchange rate.

The web app and Android Companion can use different display currencies.
The Companion uses the server's rate cache and falls back to sats when a suitable
rate is unavailable. This display preference does not rewrite historical records.

Payment history migrates automatically during upgrades. Before changing its
schema, the app creates a database/configuration snapshot under
`APP_DATA_DIR/backups/before-wallet-history-v1`.

---

### 🌐 Domain Configuration (BIP353 vs LNURL)

Many setup issues are caused by confusion between:

- Cloudflare Zone Domain
- BIP353 (Lightning Address) Domain
- LNURL Domain

---

#### DNSSEC setup for BIP353 addresses

DNSSEC protects Bitcoin payment addresses against manipulation of DNS records. It
is required by the [BIP353 standard](https://bips.dev/353/) for authenticated
payment address resolution. Direct BOLT12 offers (`lno1…`) work without DNSSEC,
a domain or Cloudflare. BOLT11 invoices and LNURL do not require BIP353 DNSSEC
validation either.

For a domain-independent receiving page, open Setup in the Lightning Address
Manager, create a public BOLT12 offer with the selected wallet, and enable the
standard receiving QR. The homepage prefers that offer; available BIP353 and
LNURL addresses remain selectable by default. In **Address and homepage settings**,
you can choose which of the three payment targets appear on the homepage. For an
offer-only homepage, enable BOLT12 Offer, disable BIP353 and LNURL, and disable
the public address directory. These display settings are independent of the
payment mode; LNURL remains unavailable in Privacy mode. Hiding an address does
not delete DNS records, change protocol discovery APIs or disable payments.
If both protocols use the same address, displaying either one reveals that address.
Private generated offers are not automatically published. Removing the public offer
from the homepage does not revoke copies already shared with others.

##### Enable DNSSEC in three steps

1. Enable DNSSEC at the provider that hosts your authoritative DNS zone.
2. If your registrar and DNS provider are different companies, follow their
   instructions to publish the DS (Delegation Signer) record supplied by your DNS
   provider at your registrar. Do not add a DS record to your own zone in place
   of the parent-zone delegation. Some registrars handle this step automatically.
3. Check that the entire chain of trust is valid using [DNSViz](https://dnsviz.net/).
   Allow time for DNS changes to propagate, then check your BIP353 payment record.

Setup also checks DNSSEC for your saved standard BIP353 payment address. A
verified status is informational: it does not prove that every alias or receiving
wallet is reachable. Outgoing payment validation always runs independently.

Strict DNSSEC validation is the default for new and existing installations.
In Setup, **Allow unsigned BIP353 addresses (not recommended)** permits an
outgoing payment only when the recipient domain itself has an exact,
strongly authenticated unsigned delegation, and the original TXT owner
contains a unique supported offer. The offer itself is **not authenticated**.
Verify it independently with the recipient and explicitly confirm each
payment. BOLT12 Pay re-resolves the address and refuses a changed offer.
This exception is not BIP353-compliant authentication. Bogus, unavailable,
ambiguous, unsigned alias and unproven (including covering NSEC3 Opt-Out)
responses remain blocked; some genuinely unsigned domains will therefore
still be unsupported. No automatic LNURL downgrade is performed. The option
is independent of Compatibility/Privacy receiving mode and cannot change
other wallets' DNSSEC requirements for receiving payments.

##### Cloudflare with an external domain registrar

In the Cloudflare dashboard, select your domain and open **DNS → Settings →
DNSSEC**. Enable DNSSEC and follow the instructions for establishing the chain
of trust with your registrar.

**Using IONOS with Cloudflare?** Contact IONOS customer support to register the
DS record supplied by Cloudflare. See the [official instructions for external
nameservers](https://www.ionos.co.uk/help/domains/using-your-own-name-servers/dnssec-with-external-name-servers/).

##### Provider-specific instructions

| Provider | Official documentation |
|---|---|
| Cloudflare | [DNSSEC setup](https://developers.cloudflare.com/dns/dnssec/) |
| Cloudflare Registrar | [Enable DNSSEC](https://developers.cloudflare.com/registrar/get-started/enable-dnssec/) |
| IONOS | [DNSSEC setup](https://www.ionos.co.uk/help/domains/dns-pro/setting-up-and-managing-dnssec/) · [External nameservers](https://www.ionos.co.uk/help/domains/using-your-own-name-servers/dnssec-with-external-name-servers/) |
| INWX | [DNSSEC setup](https://kb.inwx.com/en-us/3-nameserver/131-wie-richte-ich-dnssec-fur-meine-domain-ein) |
| Namecheap | [DNSSEC with custom DNS](https://www.namecheap.com/support/knowledgebase/article.aspx/9722/2232/managing-dnssec-for-domains-pointed-to-custom-dns/) |
| GoDaddy | [Register a DS record](https://www.godaddy.com/help/add-a-ds-record-23865) |
| OVHcloud | [DNSSEC setup](https://docs.ovhcloud.com/en/guides/web-cloud/domains/dns-dnssec) |
| Porkbun | [Hosted DNSSEC](https://kb.porkbun.com/article/216-how-to-enable-porkbuns-cloudflare-dnssec) · [External nameservers](https://kb.porkbun.com/article/93-how-to-install-dnssec) |
| Amazon Route 53 | [Enable DNSSEC signing](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/dns-configuring-dnssec-enable-signing.html) |

Availability may depend on your domain extension and hosting plan. When changing
DNS providers or nameservers, follow their DNSSEC migration instructions to avoid
DNS resolution failures.

BOLT12 Pay validates outgoing BIP353 payments locally. Enabling DNSSEC at your
DNS provider protects your own published BIP353 addresses; your local payment
validation settings cannot change another wallet's validation requirements.
If your provider does not support DNSSEC, you can still share direct BOLT12
offers or use LNURL independently.

---

#### Recommended Setup (Simple)

BOLT12 Pay can serve both BIP353 and LNURL from the same domain.

When an address entered in the Pay console resolves through both BIP353/BOLT12
and LNURL, its preview marks BOLT12 as available and the console asks which
payment method to use before starting the payment. Addresses with only one available method use that payment path.
If BIP353 resolution is unavailable and the current preview already identifies
the address as LNURL, no additional payment-method picker is required.
Ordinary LNURL payments do not wait for optional BIP353 discovery or require
unnecessary DNSSEC confirmations. Explicitly selected BIP353 payments retain
strict validation. A failed BOLT12 payment is never automatically retried through LNURL.

For most users this is the recommended configuration:

```text
Cloudflare Zone:
yourdomain.com

BOLT12 Address:
bolt12@yourdomain.com

LNURL Address:
sats@yourdomain.com

LNURL Base Domain:
yourdomain.com

LNURL Base URL:
https://yourdomain.com
```

Advantages:

- simpler setup
- cleaner Lightning addresses
- fewer DNS records
- easier Cloudflare configuration
- less maintenance

---

#### Optional: Dedicated LNURL Subdomain

Advanced users may choose to host LNURL on a separate subdomain:

```text
Cloudflare Zone:
yourdomain.com

BOLT12 Address:
bolt12@yourdomain.com

LNURL Address:
sats@pay.yourdomain.com

LNURL Base Domain:
pay.yourdomain.com

LNURL Base URL:
https://pay.yourdomain.com
```

Reasons to use a dedicated subdomain:

- separate branding
- separate infrastructure
- advanced routing setups
- compatibility testing

This setup is optional and not required.

---

#### Cloudflare Zone Domain

When configuring Cloudflare automation, the Zone Domain must always be your root domain.

Correct:

```text
yourdomain.com
```

Incorrect:

```text
pay.yourdomain.com
```

The Cloudflare Zone is the parent domain that contains all DNS records.

---

#### Real-world Example

```text
Cloudflare Zone:
alex71btc.com

BOLT12 Address:
bolt12@alex71btc.com

LNURL Address:
sats@alex71btc.com

LNURL Base Domain:
alex71btc.com

LNURL Base URL:
https://alex71btc.com
```

---

#### Common Mistakes

❌ Cloudflare Zone = pay.yourdomain.com

✅ Cloudflare Zone = yourdomain.com

---

❌ LNURL Base URL = http://yourdomain.com

✅ LNURL Base URL = https://yourdomain.com

---

✅ Using the same domain for BIP353 and LNURL is fully supported

✅ A dedicated LNURL subdomain is optional

---

### 🔔 Nostr

BOLT12 Pay has two separate Nostr features:

1. An **Identity** connects an alias to a Nostr public key. It can publish a human-readable NIP-05 identity and make the alias's LNURL Lightning Address able to receive NIP-57 Zaps.
2. **Notifications** tell you about settled Zaps through encrypted Nostr direct messages.

BIP353 addresses can resolve BOLT12 Offers, but they do not currently support the Nostr Zap flow. Nostr Zaps therefore use the LNURL Lightning Address.

#### 1. Create a NIP-05 identity and enable Zaps

##### Create the Lightning Address

1. Open the BOLT12 Pay **Console**.
2. In **Alias Manager**, create a Lightning Address alias, for example `zap`.
3. Save the alias. Its address will look like `zap@yourdomain.com`.

##### Add the Nostr Identity

1. Open the authenticated admin page at `/pay`.
2. Expand **Nostr / Identity**.
3. Enter the same alias from the Console — for example `zap` — in **Lightning Address Alias**.
4. Enter the public key of the Nostr profile that should receive the Zaps. You can use an `npub1...` key or a hexadecimal public key.
5. Add one or more relays if needed, enable **NIP-05** and **Zap / Nostr**, then click **Save identity**.

With **NIP-05** enabled, the same `zap@yourdomain.com` name is published as a verifiable Nostr identity that can be entered in a Nostr client's NIP-05 field. With **Zap / Nostr** enabled, its LNURL Lightning Address is also connected to that profile and can receive NIP-57 Zaps. Enter the Lightning Address in the **Lightning Address** or **Zap address** field of your Nostr client.

##### Load or edit the Identity later

The app finds a saved Identity by its alias. First enter the alias — for example `zap` — in **Lightning Address Alias**, then click **Load identity**. BOLT12 Pay will show the saved public key, relays, and whether NIP-05 and Zap support are active. You can then edit the settings and save them again.

Typing the alias before clicking **Load identity** is required. If the field is empty, BOLT12 Pay does not know which saved Identity to open.

#### 2. Enable encrypted Zap notifications

Notifications are optional and separate from making the Lightning Address zappable. They are sent as encrypted Nostr direct messages and work with any Nostr client that can receive and decrypt them.

1. On the `/pay` page, expand **Zap Notifications**.
2. In **Notification nsec**, enter the private `nsec1...` key of the same Nostr profile in which you entered the Lightning Address above.
3. Click **Initialize Zap Notifications**. BOLT12 Pay validates and encrypts the notification key and automatically creates the internal app signer if it does not already exist.
4. Compare the displayed notification `npub` with the public key saved under **Nostr / Identity**. They must match.

BOLT12 Pay now sends an encrypted direct message to that Nostr profile when a Zap is settled. Notification DMs use the relays saved with the Identity; the public Zap receipt separately uses the relays requested by the paying Nostr client. You can change the notification relays at any time by loading the Identity, editing its relay list, and saving it again. No additional inbound port is required.

For security, the saved Notification `nsec` is never displayed or loaded back into the input field. To replace it later, enter the new `nsec1...` key and click **Save new notification nsec**. The existing app signer remains unchanged.

The internal app signer is a separate Nostr key pair used to sign Zap receipts. Its private key (`nsec`) is encrypted and never displayed. If you need to identify the signer, click **Show app signer** to reveal only its public `npub`.

If the app signer is faulty or compromised, open **Show app signer** and click **Regenerate app signer**. After confirmation, BOLT12 Pay replaces only the internal signer key pair; the Notification `nsec` remains unchanged. The public signer `npub` changes, and the old signer is no longer used for future Zap receipts.

The Notification `nsec` and the private app-signer key are encrypted with AES-256-GCM before they are written to `/data/config/secrets.json`. Fresh installations use a persistent, owner-only app key included in the app backup. An existing LND-encrypted store needs the original node until verified deactivation or removal migrates the store to the local key. Selecting Phoenixd alone leaves the encryption provider unchanged.

If an existing secret store still uses LND encryption, it remains tied to the
original node until migration. Moving that store directly to another LND identity
prevents decryption. The app then offers **Reset encrypted Nostr keys**. After
confirming the reset, enter the Notification `nsec` again; BOLT12 Pay creates the
new app signer automatically.

> **Keep the Notification nsec you enter secret.** It gives full control over that Nostr identity. Encryption protects the stored file, but a running node with access to LND must still be trusted. Never paste the nsec into support chats, logs, screenshots, Tunnel settings, or public configuration files. If you do not want your main profile key on the server, use a dedicated Nostr profile for notifications.

---
#### 🔌 Nostr Wallet Connect (NWC)

BOLT12 Pay supports Nostr Wallet Connect (NWC), allowing compatible clients such as Amethyst, Primal and Damus to connect to your LND or Phoenixd wallet. Each connection remains bound to the wallet selected when it was created. The internal app signer is generated automatically on first NWC creation; a personal notification `nsec` and Zap notification setup are not required.

##### Create an NWC connection

1. Open the BOLT12 Pay `/pay` page.
2. Scroll down and expand **NWC / Zap Wallet**.
3. Click **Unlock NWC** and enter your password.
4. Enter a descriptive **Connection Name**, e.g. `Amethyst on Android`.
5. Select a **Relay URL**. The default is `wss://relay.getalby.com/v1`. You can also use your own compatible Nostr relay.
6. Configure the spending limits:
   - **Max payment per invoice (sat):** Maximum amount allowed for a single payment.
   - **Budget period:** Time period for the spending budget.
   - **Budget (sats):** Total spending allowance for that period.
7. Choose the permissions you want to allow: `get_info`, `get_balance` and/or `pay_invoice`.
8. Click **Create NWC connection**.
9. Copy the generated NWC connection URL and import it into your compatible wallet client.

**Important: Set a spending budget!**

The default budget is **0 sats**. A connection with a zero spending budget cannot make outgoing payments or send Zaps, even if balance queries work.

For Zap-enabled clients, enable `pay_invoice` and configure an appropriate nonzero budget and per-invoice limit.

**Security:** Treat the generated NWC connection URL like a password. Never share it publicly. Use separate connections and limited budgets for different clients.

##### Troubleshooting: Multiple NWC connections in Amethyst

When using multiple NWC wallet connections in the same Amethyst instance, balance requests may occasionally get stuck loading, even though Lightning payments still work.

This behavior has been observed when connecting multiple BOLT12 Pay instances (e.g., one on Umbrel and another on StartOS) through the same Nostr relay.

**Workaround:** When creating the NWC connections in BOLT12 Pay, select a **different Nostr relay for each connection**. For example:

- **BOLT12 Pay on Umbrel:** `wss://relay.getalby.com/v1`
- **BOLT12 Pay on StartOS:** Your own Nostr relay

Both connections can then be used simultaneously in Amethyst.

If a connection remains unresponsive after changing the configuration, remove the affected wallet connection from Amethyst, close the app and reopen it after a short wait.

The underlying cause has not yet been confirmed and may involve how Amethyst or the relay handles multiple NWC connections.

---

### Android Companion

**Android push notifications require a UnifiedPush distributor app**, such as
[ntfy](https://unifiedpush.org/users/distributors/ntfy/) or Sunup, installed
on the phone. The public ntfy.sh server or a self-hosted ntfy server alone
is not sufficient. The Companion detects a missing distributor during pairing
and displays an installation hint.


The optional **BOLT12 Pay Companion** lets Android hand BOLT11 invoices,
BOLT12 offers, Lightning Addresses and Amethyst BIP321 links to your existing
self-hosted BOLT12 Pay instance. The Companion never starts a payment
automatically: it opens the normal BOLT12 Pay payment screen, where the target
and amount can be reviewed and the payment must be confirmed explicitly.

Payment notifications are optional and use a UnifiedPush distributor selected
by the user. BOLT12 Pay encrypts every notification for the paired device. The
Lightning payload contains the amount and method and may contain a bounded, sanitized
genuine BOLT12 payer note or Lightning Address/LNURL comment. Android displays
comments only when the persistent **Show payment comments** switch is enabled;
it is off by default. Lightning payment hashes and technical memos are not sent.
On-chain notifications include the TXID, network, wallet type, amount and stage,
and open read-only history details after login. No Google/Firebase service is
built into the Companion.
See [Android payment notifications](docs/android-payment-notifications.md) for
setup, privacy and reliability details.

On Android, the mobile BOLT12 Pay page offers the signed APK for download. The
Companion is available in German, English, Spanish, French and Polish and keeps the configured server
address during normal app updates.

The Companion includes a native QR scanner with zoom controls, pinch-to-zoom,
torch and tap-to-focus. Its fiat currency can be selected independently of the
web application. Re-pairing preserves the configured public HTTPS address.

[Download the latest Android Companion release](https://github.com/Alex71btc/lndk-pay/releases/latest/download/bolt12-pay-companion.apk)

SHA256 checksum of signed Companion **1.2.2** (version code 21), bundled with
BOLT12 Pay v0.4.4:

```text
22f13fd79799ca4c332cc4cb73734d53d801d171d105fb36d25e3cee3d2aa7a6  bolt12-pay-companion.apk
```

Verify the downloaded file on Linux:

```bash
sha256sum bolt12-pay-companion.apk
```

Compare the output with the checksum above. Signed Companion updates preserve
the configured server address and existing pairings.

---

### Payment target discovery

Wallets and automated clients can inspect a public alias without guessing which
payment methods it supports:

```text
GET /.well-known/bolt12-pay/<alias>
```

The versioned response distinguishes reusable BOLT12 offers, Lightning
Addresses and LNURL-pay, including amount limits, comments and Zap support.
Displayed and server-rendered QR codes also expose a stable machine-readable
type. See [Payment target discovery](docs/payment-target-discovery.md) for the
schema and compatibility rules.

---

## Security and privacy

Use a strong app password and HTTPS for remote administration. Operators choose
whether to use local access, a VPN or a reverse proxy. Keep public payment
endpoints reachable by wallets. Cloudflare Access is optional; the
[short access note](#recommended-setup-cloudflare-access) explains the boundary.

BIP353 payments use local DNSSEC validation; LNURL payments validate the returned
BOLT11 invoice before submitting it to the selected backend. A failed or uncertain
payment is not automatically repeated through another payment method. Check
Lightning History before retrying an uncertain outgoing payment.

Keep Nostr private keys, NWC URLs, backend credentials and Companion pairing codes
out of screenshots and support requests. Notification encryption does not conceal
delivery metadata from relays or push providers. Public DNS records, aliases and
shared offers can identify a receiving wallet after you hide its page.

For deployment details, see [trusted proxy configuration](docs/wp6.4a-trusted-proxy.md),
[cookie security](docs/wp6.4b-cookie-security.md) and
[Android notification privacy](docs/android-payment-notifications.md#data-flow-and-privacy).


---

### Cloudflare Access Control settings (optional)

Cloudflare Access can add an identity check before someone reaches the Wallet
Manager or Lightning Address Manager through your public domain. This is
particularly useful on StartOS when publishing the app through a Tunnel.
On Umbrel, an Umbrel login may already protect administrative access, depending
on the publishing setup. Check the actual public URL before deciding whether
to add this extra layer. BOLT12 Pay's own password remains in use.

For example, use two **Self-hosted** Access applications on `yourdomain.com`:

| Application | Destination | Policy |
| --- | --- | --- |
| **BOLT12 Pay — Public** | `yourdomain.com` (empty Path field) | **Bypass → Include → Everyone** |
| **BOLT12 Pay — Admin** | `yourdomain.com/pay*`, `yourdomain.com/app*`, `yourdomain.com/admin*` | **Allow → Include → Emails → `admin@yourdomain.com`** |

Create these under **Zero Trust → Access controls → Applications** and select
a login method, such as an identity provider or email one-time PIN. The more
specific admin application takes precedence over the public domain application.
Attach the Bypass policy only to the public application: putting **Bypass /
Everyone** in the admin application would remove its Cloudflare login check.

This browser-page example leaves the API protected by BOLT12 Pay's own
authentication. If you also protect `/api/*` with Cloudflare Access, first
configure the public protocol and Companion exceptions in the
[step-by-step guide](docs/cloudflare-access-control.md#optional-also-protect-the-api).
Putting all API calls behind an interactive login would interrupt receiving
payments and native Companion requests.

The [complete example](docs/cloudflare-access-control.md) explains the policy
fields, current paths, optional API protection and a check in a private browser
window. It uses example domains and email addresses only.

### 🔒 Access Control

Admin:

- `/pay`
- `/pay-login`

Public:

- LNURL
- payment callbacks
- public pages

---

### Privacy cleanup of a removed Lightning backend

Removing an integration remains reversible by default. In Setup, **Retained backend data** lists removed LND and Phoenixd integrations. Select the correct wallet and use **Permanently delete local data**, then confirm with the current app password. The action is scheduled, not performed while wallet workers are running. Restart the app normally to finish; the pending action can be cancelled before restart. A completed action cannot be undone without an independent backup.

This deletes backend-owned SQLite history, offers, address mappings, wallet metadata, queued notifications, aliases, pending zap data, NWC connections and detached node identity in the live app stores. Shared contacts, Nostr identity, Companion device pairings, shared transport settings and replay protection remain. A minimal keyed alias digest prevents a deleted alias from being silently routed to another wallet by shared LNURL fallback. Removed public receiving addresses must be explicitly configured again. In Cloudflare mode, startup first removes only exactly proven backend-owned BIP353 TXT records, including a locally attributable standard address. Unproven, changed or foreign records and manual DNS require operator review. Remote node state, funds, channels, other DNS and Nostr publications, browser-side data, platform logs and independent backups are not erased. Reconnecting a node can import its own transaction history again. No secure physical SSD erasure is promised.

The cleanup requires the standard single-instance app deployment and an idle removed backend. It refuses unresolved outgoing payments, ambiguous ownership, unexpected database schemas, and app-local migration snapshots under `data/backups/`; move such snapshots to secure external storage first if you want to retain them. It will not remove external LND credentials or mounts. An interrupted cleanup is retried before background workers start. If that retry fails, app startup remains blocked rather than using partly cleaned state. Cancel a scheduled cleanup before rolling back to a version that does not understand the cleanup journal.

For Cloudflare failure diagnosis and safe retry, see
[cleanup recovery](docs/rc12-backend-dns-cleanup.md#sichere-wiederherstellung-bei-cloudflare-fehlern).
Do not delete or reset an `applying` journal to force the app to start.

---

### Backups and upgrades

Back up the complete BOLT12 Pay app data, including its database, configuration
and persistent encryption keys, using your platform's backup mechanism. Keep
backups private and separate from the server. An app-data backup does not replace
the backup and recovery procedure for your LND or Phoenixd wallet.

Read the [release notes](CHANGELOG.md#044) before upgrading. Existing receiving
addresses, wallet bindings, NWC connections and Companion pairings are retained.
Database migration snapshots are described under
[history and fiat](#historical-fiat-values-and-csv). Local privacy cleanup does not
erase independent backups or remote node state. Observe its rollback and recovery
instructions before changing versions.


---

## 🧱 Architecture

- **LND + bundled LNDK** or **Phoenixd** → Lightning payments and wallet access
- **FastAPI + SQLite** → wallet bindings, transaction history, configuration and payment state
- **BIP353 / LNURL / BOLT11** → receiving addresses and wallet compatibility
- **Nostr** → identity, Zaps, encrypted notifications and NWC
- **Web app / Android Companion** → payments, wallet management and notifications

The app manages existing backend wallets. It does not create an independent
Bitcoin wallet or replace backend custody, channel management or wallet backups.
The current Nostr integration uses configured external relays; an optional
integrated relay belongs to the [roadmap](#development-roadmap).

Existing technical references remain available in [architecture notes](docs/architecture.md),
[LNDK runtime notes](docs/lndk-runtime-base.md),
[Onion Messenger diagram](docs/arch-onionmessenger.png) and
[onion-message flow diagram](docs/arch-onionmessageflow.png).


---

## 🧾 License

MIT

See [LICENSE](LICENSE).
