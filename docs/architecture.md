# BOLT12 Pay Architecture

## Overview

The project combines two separate Lightning payment flows in one app:

1. BOLT12 primary flow
2. LNURL fallback flow

## Payment paths

### BOLT12 primary flow

- frontend calls backend
- backend uses `lndk-cli`
- `lndk-cli` talks to LNDK over gRPC
- LNDK talks to LND

Relevant paths:

- `LNDK_CERT_PATH=/secrets/lndk-tls-cert.pem` on Umbrel
- `LNDK_MACAROON_PATH=/secrets/admin.macaroon`

### LNURL fallback flow

- wallet calls `/.well-known/lnurlp/<username>`
- wallet calls `/api/lnurl/callback/<username>?amount=...`
- backend creates a BOLT11 invoice over LND REST
- wallet pays BOLT11 invoice

Relevant paths:

- `LND_TLS_CERT_PATH=/secrets/tls.cert`
- `LND_MACAROON_PATH=/secrets/admin.macaroon`

### Registered Lightning addresses

The Lightning Address Manager stores LNURL-only and combined addresses in the
existing `aliases` configuration. Each registration stores its receiving backend
ID. The active wallet selector is used at creation time and has no effect on
later invoice routing. A legacy record that lacks a backend ID retains its LND
binding. Standalone creation needs the installation's HTTPS LNURL configuration.
A first setup in No DNS mode can leave the BIP353 fields empty.
BIP353/offer publication is a separate action. The existing Nostr identity
settings are independent. There is no database or configuration migration.

LNURL metadata and callbacks look up registered names before applying the
existing explicit environment map and wildcard rules. An unavailable registered
backend stops resolution for that name. Deleting a standalone address retires the
name so the wildcard cannot receive its old payments. Unrelated names follow the
existing wildcard configuration. Public page rendering is separate from LNURL
resolution.

### Address privacy

The public alias page switch writes the same value to the existing `listed`
and `payment_page_enabled` fields. On read, either old field being false keeps
the address private. A missing field retains the old public behavior. Both
are set to false on new records. The global `address_privacy` settings in Setup are
seeded only when creating a configuration. Existing configurations retain the
public directory and their environment-defined wildcard mode until saved
explicitly. Upgrade requires no rewrite of existing settings, aliases or data.

The public directory requires both the global directory and the public alias
page switch. Direct Payment Pages and optional discovery use the per-address
switch. Unlisted direct LNURL lookups still share the identifier and payment
parameters required by wallets, with a generic description. BIP353 records,
direct NIP-05 lookups and zap settings preserve their own publication rules.
Bulk NIP-05 responses omit addresses hidden from the public directory.

Disabling the wildcard blocks unknown names in the legacy resolver while
retaining configured standard addresses and the explicit LNURL environment
map. Registered names always resolve to their own wallet. Deleting any
registered address retires the name and prevents a wildcard fallback.

## DNS / BIP353 modes

The app should support three modes:

### Basic mode

- BOLT12 works
- LNURL works
- no DNS automation

### Manual DNS mode

- app shows the TXT record name and value
- user sets the BIP353 record manually at their DNS provider

### Cloudflare mode

- app stores Cloudflare credentials
- app creates TXT records automatically

## Config direction

Long-term app settings should move from environment variables into:

`/data/config.json`

This allows:

- first-run setup wizard
- optional Cloudflare integration
- setup restart from admin UI
- easier Umbrel app UX

## Goal

Umbrel Community App with:

- public BOLT12 pay page
- LNURL fallback
- optional BIP353 DNS automation
- admin UI
- self-hosted Lightning identity/payment endpoint
