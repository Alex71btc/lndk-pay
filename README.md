# ⚡ BOLT12 Pay

[![Available on Umbrel](https://apps.umbrel.com/api/app/bolt12-pay/badge-dark.svg)](https://apps.umbrel.com/app/bolt12-pay)

[![Available on StartOS](https://img.shields.io/badge/StartOS-Community%20Registry-purple)](https://marketplace.start9.com/?registry=https:%2F%2Fcommunity-registry.start9.com%2F&id=bolt12-pay)

Self-hosted Bitcoin and Lightning payments, wallet management and Nostr identity.
Connect to your existing **LND node** and use an integrated, modified fork of
[LNDK](https://github.com/lndk-org/lndk) for BOLT12 offer creation and payments,
including amountless offers. Alternatively, connect to an external
[Phoenixd](https://github.com/ACINQ/phoenixd) backend, or use both backends.
An optional integrated [Khatru](https://pkg.go.dev/fiatjaf.com/nostr/khatru) relay
provides self-hosted Nostr Wallet Connect.

This guide covers **BOLT12 Pay v0.4.5** for Umbrel, StartOS and standalone Docker.
See the [changelog](CHANGELOG.md#045) for release notes. The new version is
a release candidate until its security checks, packaging and publication are complete.

> **Important upgrade notice since v0.4.3 — BIP353 and DNSSEC**
>
> Strict DNSSEC validation is now the default for outgoing BIP353 payments.
> If a previously working BIP353 address stops working after upgrading,
> check whether the recipient's domain supports DNSSEC.
> For eligible unsigned domains, open **Setup → DNS and publication**, select
> **Allow unsigned BIP353 addresses (not recommended)** and use **Save DNSSEC exception**.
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

## ✨ Features

- ⚡ Create and pay BOLT12 Offers, BOLT11 invoices and Lightning Addresses
- 📇 Dedicated Lightning Address Manager for wallet-bound BIP353 and LNURL addresses, alternative offers and public homepage settings
- 🛡️ Local DNSSEC validation, LNURL invoice integrity and explicit unsigned-domain compatibility
- 🔗 LNURL-pay fallback, LNURL-auth and LNURL-withdraw
- 👛 Wallet Manager with Lightning and on-chain balances, channel liquidity for active LND integrations, sats, BTC and fiat display
- 📥 Receive dialog for BOLT11, BOLT12/BIP353, LNURL and on-chain payments
- 📊 Lightning History and On-chain History, wallet filters and CSV exports
- 💱 Historical fiat valuations with cached spot, minute, hourly and daily price references, expandable rate details and persistent provenance
- 💬 Incoming BOLT12 payer notes and LNURL comments in Lightning History
- 🪪 Nostr identity, NIP-05 verification, Zaps and encrypted Zap notifications
- 🔌 Nostr Wallet Connect (NWC) with editable per-connection permissions, spending budgets and wallet history
- 📡 Optional integrated Khatru relay with pair-scoped NWC access, relay management, own Zap receipts and configurable encrypted notification delivery
- ⚙️ Guided setup with a shared base domain, individual overrides and atomic configuration saves
- 📱 Installable web app with camera scanning, clipboard input and QR import from images
- 🤖 Android Companion for Lightning links and optional encrypted Lightning/on-chain notifications
- 🌍 English, German, Spanish, French and Polish, switchable without reloading
- ☁️ Optional Cloudflare automation for receiving-address DNS records
- 🔎 Versioned payment-target discovery JSON for wallets and automated clients

---

## Lightning backends

Choose a mode in **Setup**:

| Mode | Requirements | How it works |
| --- | --- | --- |
| **LND + LNDK** | An LND node with active channels | The bundled LNDK supplies BOLT12 support; LND manages the wallet and channels. |
| **Phoenixd only** | A reachable Phoenixd daemon and its API credentials | Phoenixd handles payments and channels. No LND or LNDK connection is needed. |
| **Dual** | Both backends | Switch the active spending wallet in Pay or the Console. |

Both backends support offers, receiving aliases, BIP353, LNURL/BOLT11 and
wallet-bound NWC connections. Phoenixd manages its channels automatically;
its HTTP API does not expose Keysend.

Existing receiving addresses and NWC connections retain their original wallet
when the active spending backend changes. New aliases and connections use the
selected wallet. Existing LND-encrypted Nostr identities still need their
original LND signer; they are never silently replaced in standalone mode.

On a new installation, BOLT12 Pay connects to LND only after you choose
**Add LND**, even if the deployment already provides LND access. A Phoenixd-only
installation can serve public addresses, Zaps and NWC alongside a separate
routing node.

### Manage backend connections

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

## Wallet and payments

The authenticated **Pay** page shows the selected wallet, its balances and
matching **Pay** / **Receive** actions. Use sats, BTC or fiat, choose
Kraken/Coinbase/CoinGecko rates, and hide balances with the eye button. Display
and visibility preferences are remembered per browser.

### Lightning Address Manager

Manage standard receiving addresses, alternative aliases and public BOLT12
offers independently of the active spending wallet. Choose the standard
receiving backend, verify existing DNS publications and configure which
payment targets appear on your public homepage.

The Wallet Manager and Lightning Address Manager provide shortcuts to
additional tools. Channel liquidity is displayed when the LND integration
is active, including dual-backend operation with Phoenixd selected.

### Receive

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

### Pay and history

Paste a payment target, scan it with the camera or import a QR image. Bitcoin
addresses and BIP21 links open the on-chain flow. Combined Bitcoin/Lightning
requests ask which payment method to use. Every payment requires confirmation.

Lightning History and On-chain History offer wallet filters, transaction details,
current and historical fiat values, and CSV export. Incoming BOLT12 payer notes
are stored separately from offer descriptions and remain available after restarts.

LND provides on-chain send/receive, manual UTXO selection and supported CPFP/RBF
fee increases. Phoenixd provides swap-in deposits, splice-out withdrawals and
channel CPFP. Phoenixd fee credit is shown separately from spendable funds.
Use the default mempool.space explorer or configure your own; local HTTPS
explorers support importing their public root CA in **Wallet → Details**.

Payment history migrates automatically during upgrades. Before changing its
schema, the app creates a database/configuration snapshot under
`APP_DATA_DIR/backups/before-wallet-history-v1`.

# 🌍 Before You Start

BOLT12 Pay works best when you already own a domain name.

Recommended:

- a personal domain (for example `yourdomain.com`)
- DNS hosted at Cloudflare
- Cloudflare API Token (optional, for automatic DNS management)

Without a domain you can still:

- create, pay and receive BOLT12 Offers
- use the private wallet and on-chain payment functions locally

Public Alias pages use the Lightning Address/LNURL path without creating a BOLT11 invoice in the background. A visitor can explicitly click **Generate BOLT11 fallback invoice** if an older wallet still needs one. For an alias with a variable amount, the visitor enters the amount first; an alias with a fixed amount uses its configured value. Reloading the page never creates another invoice.

Incoming BOLT12 payer notes appear separately from the offer description in
**Lightning History** and remain available after restarts. Unicode, emojis and
line breaks are preserved without an additional app-level length limit; the
sending wallet and protocol determine what can be transmitted. Notes are rendered
as text, not HTML. With LND, run only one LNDK instance per node to avoid
competing invoice responses.

However:

- BIP353 Lightning Addresses require a domain
- LNURL Addresses require a domain
- Public payment pages require a public domain

## Official app availability

BOLT12 Pay is officially available on:

- Umbrel App Store
- StartOS Community Registry / Marketplace

## Android Companion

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
BOLT12 Pay v0.4.5 (unchanged from v0.4.4):

```text
22f13fd79799ca4c332cc4cb73734d53d801d171d105fb36d25e3cee3d2aa7a6  bolt12-pay-companion.apk
```

Verify the downloaded file on Linux:

```bash
sha256sum bolt12-pay-companion.apk
```

Compare the output with the checksum above. Signed Companion updates preserve
the configured server address and existing pairings.

## Payment target discovery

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

# 🟣 Umbrel Setup

## Quick start

1. Install **BOLT12 Pay** from the Umbrel App Store.
2. Open `https://umbrel.local:8367`. On first launch, BOLT12 Pay opens **Setup**.
3. In **Admin password and remote access**, set an admin password and sign in.
4. Under **Lightning backend**, choose **LND + LNDK**, **Phoenixd only**, or **Dual** and save the backend configuration separately.
5. For public receiving addresses, follow [Set up public addresses](#set-up-public-addresses).

For **LND + LNDK**, install and sync Umbrel's **Lightning Node** app, unlock its
wallet and provide active channels. LND v0.21 and newer include Onion Messaging;
no manual LND configuration is required. **Phoenixd only** needs a reachable
Phoenixd daemon and its API credentials; the Lightning Node app is optional.

If you install Lightning Node after BOLT12 Pay, recreate BOLT12 Pay through
Umbrel so it detects the node, then choose **Add LND** in Setup. Deactivation
stops LND requests and LNDK. An existing read-only LND credential mount remains
until Umbrel recreates the container.

For Cloudflare DNS, use the [zone managed in Cloudflare](#cloudflare-zone-domain).

### Reverse proxy client identity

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


## Cloudflare Tunnel on UmbrelOS 2.0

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

In BOLT12 Pay, enter the public hostname as the **Base domain** if it also hosts your Lightning Addresses.
Setup derives its HTTPS URL. If the hostname wallets call for LNURL differs from the Lightning Address domain,
open **Advanced domain settings**, select **Custom** for **LNURL Base URL** and enter the public Tunnel URL,
for example `https://pay.yourdomain.com`. Wallets need the public address to complete payments.

The screenshots above show the Umbrel and Cloudflare controls. For the BOLT12 Pay fields, use the current
[Setup steps](#set-up-public-addresses).

Cloudflare Access is optional. If you use it, protect only the private admin area. Do not put a Cloudflare login in front of the entire public domain, because wallets cannot click through a login page and payments would fail.

### Trust UmbrelOS 2.0 HTTPS for local `/pay`, `/app` and QR scanner access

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

# 🟢 StartOS Setup

BOLT12 Pay is available in the official Start9 Community Registry for StartOS 0.4.

## Install from Community Registry

Inside StartOS:

1. Open **Marketplace** and switch to **Community Registry**.
2. Search for **BOLT12 Pay** and install it.
3. Run **Create UI Password**, start the service and open its web interface.
4. In **Setup → Lightning backend**, choose **LND + LNDK**, **Phoenixd only**, or **Dual** and configure the backend before setting up public addresses.

For LND, use the official StartOS LND package with its wallet unlocked and
active channels. In Setup, confirm **Add LND** to request access, then confirm
again after the service restart to verify the node. LND v0.21 and newer support
Onion Messaging without manual configuration. LNDK is bundled with BOLT12 Pay.

**Phoenixd only** needs no LND dependency. Configure the reachable Phoenixd
daemon and its API credentials in Setup. Existing installations retain their
saved backend configuration. Removing the LND integration revokes its credential
mount when StartOS rebuilds the service.

[StartOS package repository](https://github.com/Start9-Community/bolt12-pay-startos)

## Remote Access (recommended)

Recommended:

- Cloudflare Tunnel
- Cloudflare Access for admin protection

Public payment endpoints must remain reachable.


---

# 🐳 Standalone Docker — Phoenixd only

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

# 🌐 Domain Configuration (BIP353 vs LNURL)

A single public hostname can serve BIP353, LNURL and NIP-05. The base domain
provides these defaults. Use advanced settings if a protocol or your Cloudflare
zone uses a different domain.

---

## DNSSEC setup for BIP353 addresses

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

### Enable DNSSEC in three steps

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
In **Setup → DNS and publication**, select **Allow unsigned BIP353 addresses (not recommended)** and use **Save DNSSEC exception**. This permits an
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

### Cloudflare with an external domain registrar

In the Cloudflare dashboard, select your domain and open **DNS → Settings →
DNSSEC**. Enable DNSSEC and follow the instructions for establishing the chain
of trust with your registrar.

**Using IONOS with Cloudflare?** Contact IONOS customer support to register the
DS record supplied by Cloudflare. See the [official instructions for external
nameservers](https://www.ionos.co.uk/help/domains/using-your-own-name-servers/dnssec-with-external-name-servers/).

### Provider-specific instructions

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

## Set up public addresses

1. Open **Lightning Address Manager → Setup**. On a new installation, set the admin
   password and sign in first. Start with **Lightning backend**, which opens automatically
   when a backend still needs initial setup. Choose and connect the backend before
   configuring your domains. Backend actions have their own controls.
   The **Compatibility or Privacy?** section directly below the backend is expanded
   on the first visit and remembers your expanded/collapsed preference in the
   current browser. Choose your mode there; **Save setup** applies the selection.
   Compatibility enables the supported LNURL/BOLT11 receiving fallback and Zaps.
   Privacy disables LNURL receiving, including its Zap flow. Changing the mode
   does not erase existing Zap settings.
2. Enter **Base domain**, for example `yourdomain.com`, and the local names of your
   public addresses, for example `bolt12` and `sats`. Check the full addresses shown
   beneath the inputs. Setup derives the BIP353 domain, LNURL domain, LNURL Base URL
   and intended NIP-05 domain.
3. For Cloudflare DNS, open **DNS and publication** and choose **Cloudflare**.
   Check **Cloudflare Zone Name** above **Cloudflare Zone ID**. Edit the name here
   if Cloudflare manages a different zone, then enter the ID for that zone. Use
   **Save setup** for any pending base domain or address changes, then use
   **Save Cloudflare configuration** to save the DNS mode, zone, Zone ID, and any
   newly entered API token. An empty token field keeps the stored token. Use
   **Remove Cloudflare token** to remove it explicitly.
4. Review the full addresses and use **Save setup** to save any remaining
   ordinary settings (including when using Manual DNS or no Cloudflare). Saving
   configuration does not create offers, publish or delete DNS records.
   In **DNS and publication**, use **Check publication status**. If the Cloudflare
   TXT record is missing, choose **Publish standard BIP353 address** and confirm the
   receiving wallet when asked. With Manual DNS, create your TXT record at your DNS
   provider using the name and content shown in Setup. DNSSEC verification remains separate.

Existing installations retain their domains, addresses and URL overrides until
you save changes. Without a saved base domain, Setup suggests one or lists the
different domains already in use. Next to **Base domain**, choose **Use base
domain for all settings** to prepare a shared-domain draft. Setup shows the
affected domains, HTTPS URL and full addresses before you save. In **Advanced
domain settings**, choose **Custom** to override a field or **Existing setting**
to restore its loaded value. Use **Use custom BOLT12 address** or **Use custom
LNURL address** for a complete individual address. The draft retains your
individual address when you temporarily switch back to the automatic address.
**Restore loaded domain and address settings** resets the domain and address
portion of the draft. Review the full addresses before confirming a change, and
keep the old DNS record and HTTPS routing while clients still use the old address.

When an address entered in the Pay console resolves through both BIP353/BOLT12
and LNURL, its preview marks BOLT12 as available and the console asks which
payment method to use before starting the payment. Addresses with only one available method use that payment path.
If BIP353 resolution is unavailable and the current preview already identifies
the address as LNURL, no additional payment-method picker is required.
Invalid DNSSEC proofs require an explicit safety confirmation before using
LNURL. A failed BOLT12 payment is never automatically retried through LNURL.

Example with one shared domain:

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

## Optional: Dedicated LNURL Subdomain

To host LNURL on a separate subdomain, set **LNURL Base Domain** to **Custom**
under **Advanced domain settings**. An inherited **LNURL Base URL** follows the
effective LNURL domain. Choose **Custom** for the URL if the callback uses a
different HTTPS host, port or path. The sections for full addresses also let
you retain a distinct complete address.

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

## Cloudflare Zone Domain

Use the actual DNS zone in your Cloudflare dashboard and the ID that belongs
to that zone. With Cloudflare selected, Setup suggests the base domain as the
zone. If the public BIP353 domain is `pay.yourdomain.com` and Cloudflare manages
it in the `yourdomain.com` zone, enter `yourdomain.com` in **DNS and publication →
Cloudflare Zone Name**. Setup automatically selects **Custom** in **Advanced domain
settings**. Choose **Use base domain** there to restore inheritance. Check that the
saved Zone ID belongs to the zone before publishing. The TXT record still uses
`pay.yourdomain.com` in its DNS name.

---

## Real-world Example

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

## Common Mistakes

❌ Using the public hostname as the Cloudflare Zone Name when it belongs to a different managed zone

✅ Using the zone name and Zone ID shown together in Cloudflare

---

❌ LNURL Base URL = http://yourdomain.com

✅ LNURL Base URL = https://yourdomain.com

---

✅ Using the same domain for BIP353 and LNURL is fully supported

✅ A dedicated LNURL subdomain is optional

---

# 🔔 Nostr

BOLT12 Pay has two separate Nostr features:

1. An **Identity** connects an alias to a Nostr public key. It can publish a human-readable NIP-05 identity and make the alias's LNURL Lightning Address able to receive NIP-57 Zaps.
2. **Notifications** tell you about settled Zaps through encrypted Nostr direct messages.

BIP353 addresses can resolve BOLT12 Offers, but they do not currently support the Nostr Zap flow. Nostr Zaps therefore use the LNURL Lightning Address.

## 1. Configure Nostr identity and Zaps for a Lightning Address

1. In the **Lightning Address Manager**, create or select an LNURL Lightning Address.
2. Click **Nostr identity & Zaps** beside the address. The dialog shows the receiving wallet and any existing Nostr identity. Select a saved identity or enter its public `npub` or hexadecimal key when needed.
3. Select **Enable Zaps**, **Enable NIP-05 identity**, or both. If Zaps need an app signer, choose **Create app signer**. Click **Save** to apply the selected settings.
4. Enter the LNURL Lightning Address in the **Lightning Address** or **Zap address** field of your Nostr client.

The activation uses the address's current wallet and the selected identity's relay settings. A personal `nsec` is only used for the optional encrypted notifications described below. LNURL Zaps require an active LNURL address in Compatibility mode. Use **Privacy settings** in the Lightning Address Manager to open the existing mode settings in Setup.

### Verify NIP-05 from your Nostr client

The dialog shows the selected Lightning Address alias on your configured **NIP-05 domain**, including when you reuse an identity from another alias. Saving **Enable NIP-05 identity** publishes the mapping in BOLT12 Pay. For public verification, route the domain's `/.well-known/nostr.json` over HTTPS to BOLT12 Pay and check the address in your Nostr client's **NIP-05** field.

### Load or edit the Identity later

The app finds a saved Identity by its alias. First enter the alias — for example `zap` — in **Lightning Address Alias**, then click **Load identity**. BOLT12 Pay will show the saved public key, relays, and whether NIP-05 and Zap support are active. You can then edit the settings and save them again.

Typing the alias before clicking **Load identity** is required. If the field is empty, BOLT12 Pay does not know which saved Identity to open.

## 2. Enable encrypted Zap notifications

Notifications are optional and separate from making the Lightning Address zappable. They are sent as encrypted Nostr direct messages. In **Relay Manager → Encrypted Zap notifications**, select external identity relays, integrated and external relays, integrated relay only, or **Disabled**, then save. Disabled stops only these additional direct messages, without deleting keys or changing Zap receipts, NWC or Android Companion. Zaps queued while disabled do not send a direct message after reactivation. Already delivered external messages cannot be recalled.

1. On the `/pay` page, expand **Zap Notifications**.
2. In **Notification nsec**, enter the private `nsec1...` key of the same Nostr profile in which you entered the Lightning Address above.
3. Click **Initialize Zap Notifications**. BOLT12 Pay validates and encrypts the notification key and automatically creates the internal app signer if it does not already exist.
4. Compare the displayed notification `npub` with the public key saved under **Nostr / Identity**. They must match.

When notification delivery is enabled, BOLT12 Pay sends an encrypted direct
message to that Nostr profile after a Zap is settled. External delivery uses the
selected Identity’s relays. To change them, load the source identity shown in
the Zap dialog, edit its relay list and save it. External delivery alone needs
no additional inbound port. Integrated delivery requires the separately
reachable relay client endpoint described below. Public Zap receipts continue
to use the relays requested by the paying Nostr client.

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
## 🔌 Nostr Wallet Connect (NWC)

BOLT12 Pay supports Nostr Wallet Connect (NWC), allowing compatible clients such as Amethyst, Primal and Damus to connect to your LND or Phoenixd wallet. Each connection remains bound to the wallet selected when it was created. The internal app signer is generated automatically on first NWC creation; a personal notification `nsec` and Zap notification setup are not required.

### Create an NWC connection

1. Open the BOLT12 Pay `/pay` page.
2. Scroll down and expand **NWC / Zap Wallet**.
3. Click **Unlock NWC** and enter your password.
4. Enter a descriptive **Connection Name**, e.g. `Amethyst on Android`.
5. Select **Integrated relay** or **Custom external relay** under **Relay type**.
   New installations prefer the integrated relay; creating the first integrated
   connection activates it if needed. If the relay is disabled and existing
   external connections are saved, the form can prefer external delivery.
   For external delivery, enter a compatible **Custom relay URL**. For the
   integrated relay, verify that the displayed address is reachable from your
   Nostr client before creating the connection.
6. Configure the spending limits:
   - **Max payment per invoice (sat):** Maximum amount allowed for a single payment.
   - **Budget period:** Choose a day, week, or month, or explicitly select **No period limit**. The configured per-invoice limit applies in every mode.
   - **Budget (sats):** Invoice principal allowed during the selected period. Routing fees are reported separately.
7. Choose the permissions you want to allow: `get_info`, `get_balance` and/or `pay_invoice`.
8. Click **Create NWC connection**.
9. Copy the generated NWC connection URL and import it into your compatible wallet client.

A periodic budget of **0 sats** blocks new outgoing payments and Zaps. Allowed read methods remain available. When creating or editing a connection with `pay_invoice` and a budget period, enter a positive amount. Unresolved payments continue to count against the budget across restarts and period changes.

### Edit an existing connection

Open **Manage NWC connections** (also available from Relay Manager), unlock
NWC and select **Edit** beside a connection. Change its name, per-invoice limit,
budget period, budget amount or permissions, then save. The connection identity,
wallet, relay address and history remain unchanged; no re-pairing is needed.
New requests use the updated restrictions. Open payment reservations remain
accounted for. Disabling or revoking a connection removes its integrated relay
access without affecting other pairs.

Compatible clients can retrieve paginated wallet history and verified public Zap
metadata for the paired wallet. Zap classification depends on the client and
available proof linking the Zap request to the invoice. Old or unverified Zap
metadata may be unavailable; private/anonymized Zaps are not exposed as public
metadata.

**Security:** Treat the generated NWC connection URL like a password. Never share it publicly. Use separate connections and limited budgets for different clients.

## 📡 Integrated Nostr relay (Khatru)

Open **More tools → Relay Manager** from either manager. The optional relay is
specialized for BOLT12 Pay, not a general-purpose social Nostr relay. It uses
pair-scoped NWC access and bounded event buffers. The status shows uptime,
CPU/RAM, active connections and separate counts for NWC events, own Zap receipts
and encrypted notifications. Active connections include internal workers.

### Configure access for your Nostr client

1. On a fresh installation the relay starts disabled. Choose **Enable integrated
   relay**, or select it when creating a new NWC connection to activate it.
2. The **Internal runtime address** is for the app only. Keep it private. The
   **Local relay address** is the client-facing endpoint; a loopback address
   only works on the machine that hosts it.
3. For remote access, arrange a reachable private endpoint or a TLS-enabled
   WebSocket proxy/tunnel to the platform's separate **relay client listener**.
   Do not route it to the internal runtime/health listener or the app's HTTP port.
   Preserve WebSocket upgrades and complete paths. Exact service names and ports
   depend on the released platform package and your deployment.
4. In Relay Manager or Setup enter the **Public relay address (WSS)**, for example
   `wss://relay.yourdomain.com`. In Relay Manager select **Use public address for
   new NWC connections** if desired and click **Save**. Both pages use the same
   stored WSS setting. Without the checkbox, new links use the private client
   address. Merely saving a WSS address does not configure DNS, a proxy or TLS.
5. Create a connection in Wallet Manager and import the generated complete URI
   or QR code into the client. Existing connections keep their original URLs;
   if the endpoint actually changes, preserve the old routing or deliberately
   create a replacement connection. Do not copy secret NWC access paths into
   screenshots, proxy access logs or telemetry.

The relay can be restarted or disabled from Relay Manager. A manually disabled
relay remains disabled across app restarts. Integrated NWC connections retain
their configuration but cannot communicate while it is off; external NWC
connections use their own relays. Early development/test links created before
pair-scoped access was introduced need a new integrated connection.

### Own Zap receipts and encrypted notifications

**Publish Zap Receipts on own relay** optionally makes recent eligible receipts
for this instance available at the receipt URL shown in Relay Manager
(e.g. `wss://relay.yourdomain.com/zap-receipts`). Receipts contain the original
Zap request and invoice and are public. The option applies to newly created
Zap invoices; it does not backfill old receipts. Anonymous/protected requests
are excluded from the local view. Disabling it cannot recall copies already
received by others. External NIP-57 publication continues independently;
automatic discovery of the optional local receipt endpoint is not included.

For **Encrypted Zap notifications**, configure the optional notification key as
above and select one delivery mode in Relay Manager:

| Mode | Additional encrypted direct messages |
| --- | --- |
| External Identity relays | Send via the selected identity's external relays. |
| Integrated and external relays | Send via both paths. |
| Integrated relay only | Send via the integrated relay only. |
| Disabled | Do not send additional encrypted direct messages. |

Integrated delivery requires a running relay, reachable WSS and a compatible
client supporting NIP-42 authentication for the notification endpoint. Copy the
notification address (e.g. `wss://relay.yourdomain.com/zap-notifications`) and add
it to the recipient account's DM relay list. In Amethyst, allow authentication
for that relay if asked. Primal Android requires external delivery for these
additional DMs. The local view is restricted to the authenticated recipient;
it is not a general chat relay. Disabling notifications preserves keys, native
Zap receipts and Android Companion. An external send already in progress may
still finish; messages queued while disabled are not delivered on reactivation.

### Troubleshooting: Multiple NWC connections in Amethyst

When using multiple NWC wallet connections in the same Amethyst instance, balance requests may occasionally get stuck loading, even though Lightning payments still work.

This behavior has been observed when connecting multiple BOLT12 Pay instances (e.g., one on Umbrel and another on StartOS) through the same Nostr relay.

**Workaround:** If this affects external connections, try the integrated relay
for each instance, or select different compatible external relays. Verify the
client can reach each generated connection endpoint. Existing connections keep
their saved relay addresses, so changing the default alone will not move them.

If a connection remains unresponsive after changing the configuration, remove the affected wallet connection from Amethyst, close the app and reopen it after a short wait.

The underlying cause has not yet been confirmed and may involve how Amethyst or the relay handles multiple NWC connections.

---

# 🔒 Access Control

Admin:

- `/pay`
- `/pay-login`

Public:

- LNURL
- payment callbacks
- public pages

---

# 🧱 Architecture

- **LND + bundled LNDK** or **Phoenixd** → Lightning payments and wallet access
- **FastAPI + SQLite** → wallet bindings, transaction history, configuration and payment state
- **BIP353 / LNURL / BOLT11** → receiving addresses and wallet compatibility
- **Nostr** → identity, Zaps, encrypted notifications and NWC
- **Integrated Khatru relay (optional)** → dedicated client listener, pair-scoped NWC, own Zap receipts and authenticated notification retrieval
- **Web app / Android Companion** → payments, wallet management and notifications

---

## Privacy cleanup of a removed Lightning backend

Removing an integration remains reversible by default. In Setup, **Retained backend data** lists removed LND and Phoenixd integrations. Select the correct wallet and use **Permanently delete local data**, then confirm with the current app password. The action is scheduled, not performed while wallet workers are running. Restart the app normally to finish; the pending action can be cancelled before restart. A completed action cannot be undone without an independent backup.

This deletes backend-owned SQLite history, offers, address mappings, wallet metadata, queued notifications, aliases, pending zap data, NWC connections and detached node identity in the live app stores. Shared contacts, Nostr identity, Companion device pairings, shared transport settings and replay protection remain. A minimal keyed alias digest prevents a deleted alias from being silently routed to another wallet by shared LNURL fallback. Removed public receiving addresses must be explicitly configured again. In Cloudflare mode, startup first removes only exactly proven backend-owned BIP353 TXT records, including a locally attributable standard address. Unproven, changed or foreign records and manual DNS require operator review. Remote node state, funds, channels, other DNS and Nostr publications, browser-side data, platform logs and independent backups are not erased. Reconnecting a node can import its own transaction history again. No secure physical SSD erasure is promised.

The cleanup requires the standard single-instance app deployment and an idle removed backend. It refuses unresolved outgoing payments, ambiguous ownership, unexpected database schemas, and app-local migration snapshots under `data/backups/`; move such snapshots to secure external storage first if you want to retain them. It will not remove external LND credentials or mounts. An interrupted cleanup is retried before background workers start. If that retry fails, app startup remains blocked rather than using partly cleaned state. Cancel a scheduled cleanup before rolling back to a version that does not understand the cleanup journal.

For Cloudflare failure diagnosis and safe retry, see
[cleanup recovery](docs/rc12-backend-dns-cleanup.md#sichere-wiederherstellung-bei-cloudflare-fehlern).
Do not delete or reset an `applying` journal to force the app to start.

---

# 🧾 License

MIT
