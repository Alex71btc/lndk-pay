# Cloudflare Access Control settings (optional)

This example adds a Cloudflare identity check in front of the private BOLT12 Pay
web interface. It is optional and does not change application authentication.
The paths below refer to BOLT12 Pay v0.4.4. Use `yourdomain.com` as a placeholder
for the public hostname already configured in your Tunnel and BOLT12 Pay.

## When to use it

On StartOS, this can be a useful extra boundary when publishing the service on
a public domain. On Umbrel, the platform's login may already protect admin
access through the chosen publishing route. Check that public route rather
than assuming a particular gate is present. Both platforms still use the
BOLT12 Pay password; Cloudflare login does not sign you into the app.

The public homepage, alias pages, LNURL callbacks and Nostr discovery must stay
reachable by external wallets without a Cloudflare account. The application
continues to validate requests and apply its own authentication, permissions,
spending limits and rate limits.

## 1. Prepare the login policy

In the Cloudflare dashboard, open **Zero Trust → Access controls → Policies**.
Create a policy using these example values:

| Field | Example |
| --- | --- |
| Policy name | `BOLT12 Pay login` |
| Action | **Allow** |
| Include selector | **Emails** |
| Value | `admin@yourdomain.com` |
| Session duration | For example, **24 hours**; choose what suits your use. |

Use the email address with which you intend to authenticate, not necessarily
your Lightning Address. Select a configured identity provider or enable email
one-time PIN as a login method. OTP is not automatically enabled for every new
Cloudflare organization. Add additional approved administrator addresses only
if needed. Do not choose **Everyone** for the administrator Allow policy.

## 2. Keep the public application reachable

Under **Access controls → Applications → Create new application**, choose
**Self-hosted and private** (older dashboards call this **Self-hosted**).
Add the existing public hostname:

| Field | Example |
| --- | --- |
| Application name | `BOLT12 Pay — Public` |
| Public hostname / Domain | `yourdomain.com` |
| Path | Leave empty: this is the hostname-wide public application. |
| Policy name | `BOLT12 Pay public` |
| Action | **Bypass** |
| Include | **Everyone** |

Save the application. This Bypass means that Cloudflare Access does not ask
public visitors to log in. It grants no BOLT12 Pay permissions and removes no
app password. If this hostname has no Access application or other catch-all
Access rule, it can already be public; this explicit application is the
two-application model shown here, not a requirement for every deployment.

## 3. Add a more specific administrator application

Create another self-hosted application, **BOLT12 Pay — Admin**. Under its
public hostnames/destinations, add all three entries below to the same
application and attach only the **BOLT12 Pay login** Allow policy from step 1.

| Hostname | Path | Purpose |
| --- | --- | --- |
| `yourdomain.com` | `/pay*` | Wallet Manager, app login, payment handoff and Pay manifest. |
| `yourdomain.com` | `/app*` | Lightning Address Manager and Setup. |
| `yourdomain.com` | `/admin*` | Legacy admin redirect and manifest route. |

Select the intended login method and save. Cloudflare applies the more specific
path application instead of the broad public application. A root-level Bypass
in a different application does not remove this more specific check. A
**Bypass / Everyone** policy attached to the admin application itself would.

These are prefix patterns: `/pay*` also matches `/pay-login` and `/pay-intent`.
Do not substitute `/pay/*`, which excludes the bare `/pay` path. Query strings
are not Access paths: `/app?setup=1` is covered by `/app*`. If you publish a
legacy alias whose name begins with `pay`, `app` or `admin`, these broad prefixes
can cover that alias too; use exact admin paths instead when that distinction
is needed.

The protected pages are private, outgoing-payment and administration interfaces.
They are separate from the public receiving endpoints below. Names such as
`/api-offer` or `/decode-offer` from older examples are not a current admin route
inventory. In v0.4.4, for example, offer actions use `/api/create-offer`,
`/api/decode-offer` and `/api/pay-offer`.

## Optional: also protect the API

The example above adds Cloudflare login to browser pages. Its API still relies
on the application's own password/session and existing security checks.

To extend the same Cloudflare boundary to administrative API requests, add
`yourdomain.com/api/*` to **the same Admin application**, so its existing
Cloudflare session applies to browser API calls. Keep public API operations
reachable by setting the following public exceptions before saving this change:

| Public path pattern | Why it must work without interactive Cloudflare login |
| --- | --- |
| `/api/lnurl/*` | LNURL address encoding and invoice callbacks used by senders and Zaps. |
| `/api/qr/*` | QR images on public receiving pages. |
| `/api/alias/*/bolt11-fallback` | Explicit public BOLT11 fallback-invoice button. |
| `/api/companion/*` | Native device pairing, subscription maintenance and capability reports; the app validates pairing/device tokens. |
| `/api/info` | Existing public receiving information. |
| `/api/health` | Existing health endpoint. |

In current Cloudflare dashboards, open the Admin application, then
**Destinations → Public path overrides → Manage public paths**. Add the patterns
for `yourdomain.com`, select **Apply**, and save the application together with
its API destination. Overrides skip Cloudflare Access checks for those paths.
They do not grant any application permissions.

If your dashboard does not offer public path overrides, the established
alternative is a separate **Public protocols** self-hosted application with
those same hostname/path entries and **Bypass → Include → Everyone**. These
more specific API entries must win over the Admin application's `/api/*`.
Use one exception method and verify its effective matching.

Do not bypass `/api/*`, `/api/alias/*` or `/api/admin/*` as a shortcut. Those
families also contain private operations. Login/session API endpoints can stay
behind the Admin application's Cloudflare check; Companion device requests use
the distinct `/api/companion/*` endpoints above. Revisit this list when updating
the app; it is a v0.4.4 example, not a permanent inventory of future routes.

## What stays public

The browser-page example leaves the following on the public application. They
are outside `/api/*`, so an API-only extension does not cover them either:

| Public route | Purpose |
| --- | --- |
| `/`, `/links`, `/alias/<alias>` and legacy alias links | Public receiving pages. |
| `/.well-known/lnurlp/<alias>` | Lightning Address/LNURL discovery. |
| `/.well-known/nostr.json` | NIP-05 discovery. |
| `/.well-known/bolt12-pay/<alias>` | Payment-target discovery. |
| `/assets/*`, `/icon.svg`, `/service-worker.js`, `/pwa-install.js`, `/public.webmanifest` | Shared public page and PWA resources. |
| `/bolt12-pay-companion.apk` | Companion download offered by the app. |

Do not put the entire receiving domain behind the administrator Allow policy.
Keep the existing verified HTTPS Tunnel/origin settings. Cloudflare protection
applies to the Cloudflare route; it does not add a gate to a separate LAN,
VPN or directly exposed origin URL. Keep the origin from being unintentionally
reachable through a second public route. A hostname-wide origin setting that
requires an Access JWT for every request can also block the intentionally
public receiving routes; it needs its own path-aware deployment design.

## Check the result

Use a fresh private browser window, without an existing Cloudflare session:

1. Open `https://yourdomain.com`: the public receiving page should appear without
   Cloudflare login. Open a public alias and check that its QR image loads.
2. Open `/pay`, `/pay-login` and `/app?setup=1`: Cloudflare should request your
   approved identity. Afterward, BOLT12 Pay still requires its app login.
3. If you extended protection to `/api/*`, verify a private API such as
   `/api/wallet/overview` is gated too. Check LNURL metadata/callbacks from an
   external wallet and the public BOLT11 fallback button. These checks do not
   require sending a payment.
4. If you use the Companion, verify pairing and subscription registration over
   mobile data as well as browser handoff/notification links. A device's own
   network requests cannot complete an interactive Cloudflare login.

An HTML Cloudflare login page where a wallet expects LNURL JSON indicates an
incorrect Access match or missing public exception. Correct that route's
Access mapping; do not remove BOLT12 Pay authentication to solve it. If you
decide against this optional layer, revert the Access application changes;
the application's own login and payment validation remain in place.

## References

- [Cloudflare: self-hosted public applications and public path overrides](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/)
- [Cloudflare: application paths and precedence](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/app-paths/)
- [Cloudflare: Allow and Bypass policies](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/)
- [Cloudflare: one-time PIN login](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/one-time-pin/)
- [BOLT12 Pay: public API inventory and enforcement](../app/backend/app.py)
- [Return to the README](../README.md#cloudflare-access-control-settings-optional)
