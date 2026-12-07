# WP6.4b – Session cookie transport policy

All Pay, CSRF and NWC browser cookies use the same transport decision at login,
CSRF reissue, NWC unlock, NWC lock and logout. Pay/NWC are HttpOnly and SameSite
Lax; the CSRF cookie remains JS-readable and SameSite Strict. All three are
host-only and use Path=/; no broad Domain is set. Logout revokes the presented
Pay and NWC UI sessions and expires all three cookies. NWC connections and
companion pairings are not reset. No-store headers apply to login/unlock/lock
and logout. Existing cookie names remain compatible.

## Deployment modes

* **Configured HTTPS address (WP6.4c):** if the existing Lightning Address
  base URL (`lnurl_base_url`, or its environment fallback) uses HTTPS, require
  Secure cookies on that exact hostname regardless of port, native transport,
  or forwarded scheme. This is a cookie policy floor, not proof of TLS or
  permission to trust a proxy. The ingress must preserve the browser Host and
  reject/redirect cleartext before credentials are submitted. Other hostnames
  retain their previous policy. For local HTTP use a distinct hostname or IP.
  This is automatic for matching configured HTTPS URLs, including existing
  installations, without new settings. A receiving URL on a different host,
  an empty URL or an HTTP URL does not configure the admin hostname. A proxy
  that rewrites Host needs an explicit HTTPS-only or trusted scheme policy.
  Exact hostname matching is intentional: no zone-wide, suffix, or forwarded
  host trust. Ports cannot isolate cookies. Mixed HTTP and HTTPS on the same
  configured hostname is HTTPS-only for cookies by design.

* **HTTPS-only reverse proxy / Cloudflare Tunnel / platform:** set
  `PAY_UI_COOKIE_SECURE=true` in the app container, and ensure the ingress
  rejects or redirects cleartext requests before accepting credentials. This
  explicitly forces Secure on all three cookies and needs no trusted IP list.
  The flag does not create TLS, redirect HTTP, or encrypt the proxy-origin hop.
  Secure cookies will not work on normal direct HTTP origins.
* **Native TLS:** the server's actual ASGI HTTPS scheme enables Secure without
  needing configuration. The production Uvicorn entrypoint keeps
  `--no-proxy-headers` from WP6.4a; custom launchers must do the same.
* **Mixed direct HTTP and HTTPS proxy access:** only if the proxy path is
  demonstrably isolated, optionally set `BOLT12_PAY_TRUSTED_SCHEME_PROXIES`
  to exact IPs of the *immediate* proxy that sets the external browser scheme.
  This is a separate allowlist from `BOLT12_PAY_TRUSTED_PROXIES`. The scheme
  proxy must strip all incoming X-Forwarded-Proto fields and replace them with
  exactly one literal `http` or `https`, verified across the entire ingress
  path. Missing, duplicate, malformed or multi-valued fields on an explicitly
  trusted peer result in Secure cookies, never an HTTP downgrade. Never trust
  a shared gateway, loopback or proxy address that direct clients can use.
* **Local HTTP only / unknown proxy:** default `PAY_UI_COOKIE_SECURE=false`
  (automatic mode, not a forced downgrade) and empty proxy lists preserve
  LAN/loopback HTTP. Unknown proxy headers are ignored even if Origin, Forwarded or CF-Visitor
  is present. The configured HTTPS hostname floor above applies independently.
  If HTTPS terminates at an unknown proxy and the hostname is not configured,
  the app cannot determine its external scheme; configure HTTPS-only force mode
  or a verified scheme proxy before using remote admin.
  Plain HTTP is not safe for remote administration or on an untrusted LAN.

Restart the app after editing container environment variables. Use different
hostnames for HTTP and HTTPS origins if both are needed: cookies are not
isolated by port. Do not rely on a browser's special localhost exception.
HTTPS-only force mode takes precedence over any forwarded scheme. Invalid
proxy entries are rejected at startup. Existing StartOS packaging already
sets PAY_UI_COOKIE_SECURE=true in its start-script patch; the actual current
package and Umbrel ingress must still be verified before release. Do not
assume that HTTPS at Cloudflare or Umbrel automatically sets Secure at origin.

## Transition / limitations

On an authenticated secure admin page, reissue cookies with Secure, preserving
valid CSRF values and the original server-side session deadlines. Expired or
invalid sessions are not renewed. This does not undo earlier cleartext
exposure. For an HTTP-to-HTTPS migration, log out, enable HTTPS-only access and
log in again via HTTPS; restart also invalidates the old in-memory sessions.
If the browser retains old cookies, clear site data and log in again. NWC
unlock is a UI session only; no persistent device or connection is removed.
HTTP deletion cannot be relied on to remove a previously Secure cookie;
logout over the same HTTPS origin. No cookie flag is a substitute for verified
transport, session validation or CSRF checks.

## Acceptance

- Unit and actual TCP proxy tests: all cookie attributes, direct HTTP, native
  TLS scheme, explicit HTTPS force, trusted proxy, duplicate or forged scheme
  headers, and no implicit client-IP-to-scheme trust.
- Real handler tests: login, CSRF refresh, NWC unlock/lock, logout, upgrade
  without extending expiry; invalid session not reissued.
- Before release: inspect Set-Cookie flags and confirm login, refresh, writes,
  lock and logout through standalone Docker, Umbrel app-proxy/Cloudflare and
  StartOS; test local HTTP separately, verify platform ingress configuration,
  and record any package environment changes. No platform default is changed
  by this patch because the deployment ingress has not yet been verified.

References: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie
and https://uvicorn.dev/settings/.

## WP6.4c platform acceptance gates

StartOS packaging snapshot in `deploy/packaging/startos-backend-lifecycle.patch`
contains `PAY_UI_COOKIE_SECURE=true`. Keep it for HTTPS-only UI access; the
current released package, certificate-trusted LAN HTTPS, and any plaintext
interface still need live verification. StartOS documentation describes TLS
termination and optional forwarded headers, not automatic trust of every
container peer: https://docs.start9.com/packaging/interfaces.html.

Umbrel 2.x supports HTTP and HTTPS on the same app port:
https://umbrel.com/support/basics/accessing-your-umbrel-over-https.
A common local hostname with both schemes is not covered automatically by
this new hostname floor unless the operator has explicitly configured that
hostname as HTTPS-only. The actual ingress peer isolation, Host preservation
and scheme sanitization must be established before choosing a mixed-scheme
package policy. Do not blanket-trust a Docker bridge, choose proxy IPs by
private address range, or force Secure across all Umbrel versions.

Acceptance remains incomplete until real package tests verify HTTPS cookies,
local HTTP where supported, NWC unlock, logout and normal UI writes. No change
to external package repositories or live services is made by this patch.
