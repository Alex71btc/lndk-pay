# Payment target discovery

BOLT12 Pay exposes a small, versioned JSON document so wallets, agents and
other automated clients do not have to infer the supported payment method from
a page or QR image.

This is a BOLT12 Pay extension, not a BOLT, BIP, LNURL specification or NIP.
Clients should check `schema` and `version` and ignore unknown fields.

## Endpoint

```http
GET /.well-known/bolt12-pay/<alias>
Accept: application/json
```

The endpoint is public because it describes an already public payment target.
Responses may be cached for 60 seconds. A missing or disabled alias returns the
same error used by the corresponding LNURL alias lookup.

The LNURL-pay metadata for the same alias includes `bolt12PayDiscovery` with
the discovery URL. Older LNURL clients safely ignore this additional field.

## Version 1 example

```json
{
  "schema": "bolt12-pay/payment-target-discovery",
  "version": 1,
  "identifier": "alice@example.com",
  "description": "Tips for Alice",
  "addresses": {
    "lightning": "alice@example.com",
    "bip353": "alice@example.com"
  },
  "methods": [
    {
      "type": "bolt12_offer",
      "reusable": true,
      "offer": "lno1...",
      "amount": {
        "fixed_msat": null,
        "min_msat": 1000,
        "max_msat": null
      },
      "payer_note": {
        "supported": true,
        "max_chars": null
      },
      "zap": { "supported": false }
    },
    {
      "type": "lightning_address",
      "reusable": true,
      "address": "alice@example.com",
      "resolves_to": "lnurl_pay",
      "amount": {
        "fixed_msat": null,
        "min_msat": 1000,
        "max_msat": 1000000000
      },
      "comment": { "supported": true, "max_chars": 120 },
      "zap": { "supported": true, "nostr_pubkey": "..." }
    },
    {
      "type": "lnurl_pay",
      "reusable": true,
      "endpoint": "https://pay.example.com/.well-known/lnurlp/alice",
      "amount": {
        "fixed_msat": null,
        "min_msat": 1000,
        "max_msat": 1000000000
      },
      "comment": { "supported": true, "max_chars": 120 },
      "zap": { "supported": true, "nostr_pubkey": "..." }
    }
  ],
  "qr": {
    "primary": { "type": "bolt12_offer", "value": "lno1..." },
    "bolt11_fallback": {
      "type": "bolt11_invoice",
      "reusable": false,
      "generated_on_demand": true,
      "endpoint": "/api/alias/alice/bolt11-fallback"
    }
  }
}
```

Unavailable values are `null`; unavailable methods are omitted from `methods`.
`fixed_msat`, `min_msat` and `max_msat` are always millisatoshis when present.
A `bolt11_fallback` is an invoice creation endpoint, not a reusable invoice.

## QR type signal

The QR PNG endpoint returns an `X-BOLT12-Pay-QR-Type` response header. HTML QR
containers and server-rendered QR images expose the same value through
`data-payment-type`.

Version 1 type values are:

- `bolt12_offer`
- `bolt12_invoice`
- `bolt12_invoice_request`
- `bolt11_invoice`
- `lnurl`
- `payment_address`
- `unknown`

The visible badge remains the primary signal for people. The header and data
attribute are the stable signal for software.

## Security properties

Discovery is read-only and grants no authentication or payment authority. It
does not expose LND credentials, NWC secrets, Companion tokens, payment history,
memos or payer notes, and it does not make outbound requests. Alias names must
be supplied explicitly; there is no listing endpoint. The response deliberately
omits the running server version to reduce unnecessary fingerprinting.

The advertised BOLT11 fallback and the public LNURL-pay callback (including
zaps) share one process-local invoice admission budget. Defaults per rolling
60 seconds are 3 requests per client/receiving name, 30 per receiving name,
12 per client across names, and 120 across the installation. Names are
normalized and clients are identified by the explicit trusted-proxy policy;
rotating wildcard names or protocols does not reset the shared budget. A
maximum of eight public backend invoice calls may be in flight, with no waiting
queue. HTTP 429 includes Retry-After and no-store headers. Failed attempts
consume the admitted budget; private wallet and NWC invoice creation is not
subject to this public budget. The limiter resets on process restart and assumes
the supported single app process. Clients behind an untrusted proxy share its
IP budget; configure trusted proxies only according to the documented trust
contract, never simply to increase quotas.

Operators can adjust the rolling window and limits through
`PUBLIC_ALIAS_INVOICE_RATE_LIMIT_WINDOW_SECONDS`,
`PUBLIC_ALIAS_INVOICE_RATE_LIMIT_MAX_REQUESTS`,
`PUBLIC_ALIAS_INVOICE_GLOBAL_RATE_LIMIT_MAX_REQUESTS` (per receiving name),
`PUBLIC_INVOICE_CLIENT_RATE_LIMIT_MAX_REQUESTS`, and
`PUBLIC_INVOICE_TOTAL_RATE_LIMIT_MAX_REQUESTS`.

Public LNURL Zap requests additionally have fixed application-level limits:
16 KiB of decoded UTF-8 JSON, 64 tags, 32 fields per tag, and one nonempty
`relays` tag with at most 16 raw relay URLs (512 UTF-8 bytes each). Oversized
or malformed requests are rejected before signature verification and invoice
creation; duplicate relay URLs are only queued once. The signed request and
its original description bytes remain unchanged. These limits apply to new
requests, not existing pending Zap receipts. The reverse proxy should also
apply its own request-target size limit; the app receives decoded query data.

Zap receipt processing has its own fixed bounds on new work: 256 open jobs
(including reserved capacity for invoices being created), a maximum of four
concurrent relay publications, 16 relay attempts per publication pass, a
20-second timeout per attempt and a 60-second overall publication budget.
Acknowledgements are limited to 64 frames of up to 64 KiB, with four
queued messages per connection. Cancellation waits for connection teardown.
The worker starts at most 16 jobs per pass and does not start another after
its 60-second scheduling budget; an already running job may finish later.
The queue admission limit applies only to new Zap invoices. If the durable
receipt job cannot be saved, the invoice is not returned to the requester.
The ordinary LNURL and NWC invoice paths are unchanged. Legacy large relay
lists are retried in bounded batches; unattempted receipt relays are tried
first and failed ones rotated. At least one accepting relay is still enough
for the existing receipt success policy.

The active configuration retains terminal Zap jobs for up to seven days,
with at most 128 terminal entries (oldest completion first); legacy terminal
entries without a completion timestamp are dated at first maintenance.
This is a retention policy for the receipt/notification work queue, not for
financial transaction history, NWC claims or budget reservations. Open jobs,
failed publications, backend outages and unresolved settlement evidence are
not evicted to make room. Local invoice expiry alone is not proof of an unpaid
invoice: verify the original backend first, including recovery of legacy
clock-only expiry marks. If outstanding work reaches capacity, new Zap
requests fail closed until the existing work is resolved. Old oversized
queues are not truncated blindly. The single-process assumption applies to
admission and worker scheduling; a restart preserves the durable jobs and
rebuilds the in-memory retry schedule. No additional polling timer is needed.

## Public QR resource limits

The public PNG endpoint and embedded SVG receiving cards share two rendering
workers per application process, with at most four additional waiting jobs.
Payloads are
limited to 4096 UTF-8 bytes; the actual QR capacity may be smaller depending
on encoding. Invalid/oversized payloads return HTTP 422 (legacy oversized
receiving cards are skipped); saturated renderers return HTTP 503 with
`Retry-After: 1`. A cancelled HTTP request does not release its worker slot
until rendering actually finishes. PNG resolution, QR error correction, and
quiet zones are unchanged. These limits do not replace proxy-level request
size or traffic controls.
