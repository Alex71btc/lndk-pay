# ⚡ BOLT12 Pay

[![Available on Umbrel](https://apps.umbrel.com/api/app/bolt12-pay/badge-dark.svg)](https://apps.umbrel.com/app/bolt12-pay)

[![Available on StartOS](https://img.shields.io/badge/StartOS-Community%20Registry-purple)](https://marketplace.start9.com/?registry=https:%2F%2Fcommunity-registry.start9.com%2F&id=bolt12-pay)

Self-hosted Lightning payment and identity server with next-generation BOLT12 support.

---

## ✨ Features

- ⚡ BOLT12 Offers (create & pay)
- 💬 Incoming BOLT12 payer notes in Lightning Activity, saved separately from offer memos
- 🔗 Lightning Address (BIP353)
- 🔄 LNURL fallback
- 🧾 Optional BOLT11 fallback invoices, created only on request
- 🧠 Nostr identity (NIP-05 + Zaps)
- 📱 QR-based payments
- 🤖 Android Companion for BOLT11, BOLT12, Lightning Addresses, Amethyst BIP321 links and optional encrypted payment notifications
- 🔎 Versioned payment-target discovery JSON for wallets and automated clients
- ☁️ Optional Cloudflare DNS automation
- 🌐 Automatic Cloudflare DNS provisioning for BIP353 and LNURL
- 🟢 Available in the official Start9 Community Registry

---

## Lightning backends

- **LND + LNDK:** use an existing LND node with active channels. LNDK supplies
  BOLT12 functionality; LND remains responsible for the wallet and channels.
- **Phoenixd:** connect an existing Phoenixd daemon through
  Setup. The standalone application can create/pay offers, create receiving
  aliases, publish BIP353 DNS records, receive through LNURL/BOLT11, and serve
  wallet-bound NWC connections without an LND/LNDK daemon. Phoenixd manages its
  own channels; its HTTP API does not expose Keysend.

Existing receiving addresses and NWC connections retain their original wallet
when the active spending backend changes. New aliases and connections use the
selected wallet. Existing LND-encrypted Nostr identities still need their
original LND signer; they are never silently replaced in standalone mode.

For a new installation, open **Setup** and choose **LND + LNDK**,
**Phoenixd only**, or **Dual**. BOLT12 Pay does not probe or connect to LND
before you choose **Add LND**, even if the deployment already provides LND
access. New Phoenixd-only installations can use Phoenixd for public
addresses, Zaps and NWC alongside a separate routing node.

**Deactivate** runs the checks for pending operations, preserves all wallet
bindings and migrates any LND-encrypted app secrets to the local wrapping key.
**Resume** verifies the original node. **Remove** can perform the same checks
directly or finish offline after successful deactivation. It removes only the
BOLT12 Pay integration. The LND wallet, channels, Activity, NWC connections
and public address bindings are preserved. **Add LND** reattaches saved LND
bindings only to the verified original node and network. Previously shared
offers and DNS records can continue to identify the wallet they were published
for, even after removal.

### Packaging and isolation

- **StartOS source candidate.** One package and one bundled image. SDK 4.1.0
  uses an optional LND dependency and rebuilds the service with or without
  the read-only LND credential mount when the access request changes.
  In Setup, confirm **Add LND** once to request access and once after the
  restart to verify the node. **Deactivate** stops LNDK and leaves access
  provisioned for Resume. **Remove** revokes the mount on service rebuild.
  Existing installations keep their saved configuration. See the
  [StartOS optional dependency recipe](https://docs.start9.com/packaging/recipe-alternative-deps.html).
- **UmbrelOS 2.0 source candidate.** The existing `alex-bolt12-pay` app entry
  and its data path stay in place. The candidate's `exports.sh` detects an
  installed Lightning Node when Umbrel creates the container; without it,
  Phoenixd-only installation uses an empty read-only directory at `/lnd`.
  Lightning Node is optional in this candidate. After installing Lightning
  later, recreate BOLT12 Pay through Umbrel so its environment and mounts are
  detected again. Deactivation stops LND requests and the integrated LNDK
  process. If LND was mounted, that read-only mount remains until the platform
  recreates the container; the in-app Remove action cannot revoke it.
  The published package still has its previous dependency requirements.
  The candidate allows the exact Companion pairing, subscription and client
  metadata endpoints through Umbrel's gateway; the application still requires
  their one-time pairing capability or device bearer token.
  See the [Umbrel dependency resolver](https://github.com/getumbrel/umbrel/blob/master/packages/umbreld/source/modules/utilities/dependencies.ts),
  [Compose launch path](https://github.com/getumbrel/umbrel/blob/master/packages/umbreld/source/modules/apps/legacy-compat/app-script),
  and [mount settings](https://github.com/getumbrel/umbrel/blob/master/packages/umbreld/source/modules/apps/app.ts).
- **Strict Phoenixd-only alternative.** The
  [standalone Compose file](deploy/docker-compose.phoenixd-only.yml) uses the
  same BOLT12 Pay image with only its dedicated app data volume, no LND
  endpoint or credential mount, and no LNDK process. It listens on loopback.
  Supply `BOLT12_PAY_INITIAL_PASSWORD` through the environment, then run
  `docker compose -f deploy/docker-compose.phoenixd-only.yml up --build -d`
  and open `http://127.0.0.1:8091`.
  Configure an HTTPS reverse proxy when public addresses or Zaps need public
  access. This example uses a fresh volume. For an existing installation,
  first complete deactivation and verify local-key unlock and the saved
  wallet bindings before moving a complete app-data backup.

The local StartOS and Umbrel package changes are in `deploy/packaging/`.
They are based on StartOS `c098176` and Community Store `df06009`, respectively.
For a local StartOS build, pair the patch with this application checkout.
The Umbrel candidate points to the local image tag `bolt12-pay:lifecycle-local`.
Neither candidate updates a published store listing.
See the [release audit](docs/release-audit-v0.4.0.md) for open release gates and
source checks versus platform acceptance.

Old payment history upgrades automatically. Before changing its schema, the
app creates a consistent database/configuration snapshot under
`APP_DATA_DIR/backups/before-wallet-history-v1`. A normal upgrade does not
require users to make or restore a manual backup. See
[integration status and test instructions](docs/phoenixd-prototype-test.md).

---
## Private wallet view (source implementation)

The authenticated Pay page includes balances for the selected LND/Phoenixd
wallet, saved sats/BTC/fiat display preferences, selectable Kraken/Coinbase/CoinGecko
rates with automatic fallback, and on-chain receive/send flows. Lightning Activity
shows current fiat beside sats and historical daily valuations inside transaction
details. LND supports exact manual
UTXO selection; Phoenixd uses swap-in and splice-out. On-chain confirmations are
persisted and bound to the wallet, node, network, recipient, amount and fees.
The eye button masks wallet balances; the wallet heading collapses the whole
panel. Both preferences are remembered per browser and applied before balances
are displayed on the next visit.

This implementation uses the same application sources and assets for Docker,
Umbrel and StartOS. It does not update already published images or marketplace
packages. See [capabilities, validation and remaining live acceptance](docs/wallet-onchain.md).

# 🌍 Before You Start

BOLT12 Pay works best when you already own a domain name.

Recommended:

- a personal domain (for example `yourdomain.com`)
- DNS hosted at Cloudflare
- Cloudflare API Token (optional, for automatic DNS management)

Without a domain you can still:

- create, pay and receive BOLT12 Offers (without Bip 353)
- test BOLT12 functionality locally

Public Alias pages use the Lightning Address/LNURL path without creating a BOLT11 invoice in the background. A visitor can explicitly click **Generate BOLT11 fallback invoice** if an older wallet still needs one. For an alias with a variable amount, the visitor enters the amount first; an alias with a fixed amount uses its configured value. Reloading the page never creates another invoice.

Incoming BOLT12 payer notes appear separately from the offer description in
**Lightning Activity** and remain available after restarts. Unicode, emojis and
line breaks are preserved without an additional app-level length limit; the
sending wallet and protocol determine what can be transmitted. Notes are rendered
as text, not HTML. Only notes received by the updated bundled LNDK can be saved;
notes discarded by an older receiver cannot be recovered retroactively. Run only
one LNDK instance per LND node to avoid competing invoice responses.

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
and open read-only activity details after login. No Google/Firebase service is
built into the Companion.
See [Android payment notifications](docs/android-payment-notifications.md) for
setup, privacy and reliability details.

On Android, the mobile BOLT12 Pay page offers the signed APK for download. The
Companion is available in German, English, Spanish, French and Polish and keeps the configured server
address during normal app updates.

Users of an earlier debug build must uninstall it once before installing the
signed release because the signing certificate changed. Future signed updates
can be installed normally and preserve the saved server address.

[Download the latest Android Companion release](https://github.com/Alex71btc/lndk-pay/releases/latest/download/bolt12-pay-companion.apk)

SHA256 checksum of the previously published signed APK (Companion 1.1.4):

```text
a1f249d2697cfb47566654e361ff57c23a80e0c116c7fe3d46d60c82d0fb0f07  bolt12-pay-companion.apk
```

This source candidate bundles signed Companion **1.2.1** (version code 20):

```text
c1d7439c15efef3644c81b9515f3a573d1a9864d6299ce5bb449d3b17518ee58  bolt12-pay-companion.apk
```

The bundled APK has the same signing certificate as the v0.3.32 release asset.
The latest-release link above continues to point to the published asset until a
release is explicitly approved and published.

Verify the downloaded file on Linux:

```bash
sha256sum bolt12-pay-companion.apk
```

Compare the output with the checksum for the artifact you downloaded. The source candidate and the published release may contain different Companion versions.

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

1. Make sure the Lightning Node app is synced and has at least one active channel.
2. Install **BOLT12 Pay** from the Umbrel App Store.
3. Open `https://umbrel.local:8367`. On first launch, BOLT12 Pay opens the setup screen automatically.

LND v0.21 and newer already include Onion Messaging. No manual LND configuration is required.

When Cloudflare automation asks for the **Zone Domain**, enter the root domain, for example `yourdomain.com` — not `pay.yourdomain.com`.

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

In BOLT12 Pay, enter your public Tunnel address — for example `https://pay.yourdomain.com` — as the **LNURL Base URL**. Wallets need this public address to find your Lightning Address and complete payments.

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

<details>
<summary>Legacy LND v0.20.1 beta</summary>

Only LND ≤ v0.20.1 needs these entries in `Apps → lightning → data → lnd → lnd.conf`:

```text
[protocol]
protocol.custom-message=513
protocol.custom-nodeann=39
protocol.custom-init=39
```

Restart the Lightning Node app after saving. **Remove this entire block before upgrading to LND v0.21 or newer**, then restart LND and perform the update.

</details>

---


# 🟢 StartOS Setup (Recommended)


BOLT12 Pay is available in the official Start9 Community Registry ⚡

Features:

- one-click installation
- StartOS 0.4 support
- integrated LNDK runtime
- BOLT12 Offers
- Lightning Address support
- LNURL fallback

## Install from Community Registry

Inside StartOS:

1. Open Marketplace
2. Switch to Community Registry
3. Search for `BOLT12 Pay`
4. Install 🎉

Repository:

https://github.com/Start9-Community/bolt12-pay-startos

## Requirements

- official StartOS LND package
- onion messaging enabled

## Install LND

https://github.com/Start9Labs/lnd-startos/releases

## Remote Access (recommended)

Recommended:

- Cloudflare Tunnel
- Cloudflare Access for admin protection

Public payment endpoints must remain reachable.


## BOLT12 Pay automatically detects native Onion Messaging support on newer LND versions.

No manual configuration is required.

---

# 🌐 Domain Configuration (BIP353 vs LNURL)

Many setup issues are caused by confusion between:

- Cloudflare Zone Domain
- BIP353 (Lightning Address) Domain
- LNURL Domain

---

## Recommended Setup (Simple)

BOLT12 Pay can serve both BIP353 and LNURL from the same domain.

When an address entered in the Pay console resolves through both BIP353/BOLT12
and LNURL, its preview marks BOLT12 as available and the console asks which
payment method to use before starting the payment. Addresses with only one
available method continue automatically.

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

## Optional: Dedicated LNURL Subdomain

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

## Cloudflare Zone Domain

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

❌ Cloudflare Zone = pay.yourdomain.com

✅ Cloudflare Zone = yourdomain.com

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

## 1. Create a NIP-05 identity and enable Zaps

### Create the Lightning Address

1. Open the BOLT12 Pay **Console**.
2. In **Alias Manager**, create a Lightning Address alias, for example `zap`.
3. Save the alias. Its address will look like `zap@yourdomain.com`.

### Add the Nostr Identity

1. Open the authenticated admin page at `/pay`.
2. Expand **Nostr / Identity**.
3. Enter the same alias from the Console — for example `zap` — in **Lightning Address Alias**.
4. Enter the public key of the Nostr profile that should receive the Zaps. You can use an `npub1...` key or a hexadecimal public key.
5. Add one or more relays if needed, enable **NIP-05** and **Zap / Nostr**, then click **Save identity**.

With **NIP-05** enabled, the same `zap@yourdomain.com` name is published as a verifiable Nostr identity that can be entered in a Nostr client's NIP-05 field. With **Zap / Nostr** enabled, its LNURL Lightning Address is also connected to that profile and can receive NIP-57 Zaps. Enter the Lightning Address in the **Lightning Address** or **Zap address** field of your Nostr client.

### Load or edit the Identity later

The app finds a saved Identity by its alias. First enter the alias — for example `zap` — in **Lightning Address Alias**, then click **Load identity**. BOLT12 Pay will show the saved public key, relays, and whether NIP-05 and Zap support are active. You can then edit the settings and save them again.

Typing the alias before clicking **Load identity** is required. If the field is empty, BOLT12 Pay does not know which saved Identity to open.

## 2. Enable encrypted Zap notifications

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

The encrypted file is tied to the LND node that created it. If you move BOLT12 Pay to a different LND identity, the old keys cannot be decrypted there. The app then offers **Reset encrypted Nostr keys**. After confirming the reset, enter the Notification `nsec` again; BOLT12 Pay creates the new app signer automatically.

> **Keep the Notification nsec you enter secret.** It gives full control over that Nostr identity. Encryption protects the stored file, but a running node with access to LND must still be trusted. Never paste the nsec into support chats, logs, screenshots, Tunnel settings, or public configuration files. If you do not want your main profile key on the server, use a dedicated Nostr profile for notifications.

---
## 🔌 Nostr Wallet Connect (NWC)

BOLT12 Pay supports Nostr Wallet Connect (NWC), allowing compatible clients such as Amethyst, Primal and Damus to connect to your LND or Phoenixd wallet. Each connection remains bound to the wallet selected when it was created. The internal app signer is generated automatically on first NWC creation; a personal notification `nsec` and Zap notification setup are not required.

### Create an NWC connection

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

### Troubleshooting: Multiple NWC connections in Amethyst

When using multiple NWC wallet connections in the same Amethyst instance, balance requests may occasionally get stuck loading, even though Lightning payments still work.

This behavior has been observed when connecting multiple BOLT12 Pay instances (e.g., one on Umbrel and another on StartOS) through the same Nostr relay.

**Workaround:** When creating the NWC connections in BOLT12 Pay, select a **different Nostr relay for each connection**. For example:

- **BOLT12 Pay on Umbrel:** `wss://relay.getalby.com/v1`
- **BOLT12 Pay on StartOS:** Your own Nostr relay

Both connections can then be used simultaneously in Amethyst.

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

- LNDK → BOLT12 Offers
- LND → Lightning backend
- LNURL / BIP353 → compatibility
- Nostr → identity + zaps
- Web UI → admin + payments

---

# 📸 StartOS Community Marketplace

BOLT12 Pay is available in the Start9 Community Registry.

---

# 🧾 License

MIT


### Privacy cleanup of a removed Lightning backend

Removing an integration remains reversible by default. In Setup, **Retained backend data** lists removed LND and Phoenixd integrations. Select the correct wallet and use **Permanently delete local data**, then confirm with the current app password. The action is scheduled, not performed while wallet workers are running. Restart the app normally to finish; the pending action can be cancelled before restart. A completed action cannot be undone without an independent backup.

This deletes backend-owned SQLite activity, offers, address mappings, wallet metadata, queued notifications, aliases, pending zap data, NWC connections and detached node identity in the live app stores. Shared contacts, Nostr identity, Companion device pairings, shared transport settings and replay protection remain. A minimal keyed alias digest prevents a deleted alias from being silently routed to another wallet by shared LNURL fallback. Removed public receiving addresses must be explicitly configured again. In Cloudflare mode, startup first removes only exactly proven backend-owned BIP353 TXT records, including a locally attributable standard address. Unproven, changed or foreign records and manual DNS require operator review. Remote node state, funds, channels, other DNS and Nostr publications, browser-side data, platform logs and independent backups are not erased. Reconnecting a node can import its own transaction history again. No secure physical SSD erasure is promised.

The cleanup requires the standard single-instance app deployment and an idle removed backend. It refuses unresolved outgoing payments, ambiguous ownership, unexpected database schemas, and app-local migration snapshots under `data/backups/`; move such snapshots to secure external storage first if you want to retain them. It will not remove external LND credentials or mounts. An interrupted cleanup is retried before background workers start. If that retry fails, app startup remains blocked rather than using partly cleaned state. Cancel a scheduled cleanup before rolling back to a version that does not understand the cleanup journal.

For Cloudflare failure diagnosis and safe retry, see
[cleanup recovery](docs/rc12-backend-dns-cleanup.md#sichere-wiederherstellung-bei-cloudflare-fehlern).
Do not delete or reset an `applying` journal to force the app to start.
