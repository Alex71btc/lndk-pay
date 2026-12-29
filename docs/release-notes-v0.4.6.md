# BOLT12 Pay v0.4.6

BOLT12 Pay can now receive several payments through one reusable AMP invoice, move a wallet connection to a different Nostr relay and publish a verified address proof with an external signer. Android Companion 1.2.3 labels AMP receipts in all five languages.

## Before updating

Back up the complete application data directory, including SQLite data, configuration and encryption material, using a consistent platform backup. Keep wallet backups separately. Preserve the existing single-worker configuration and trusted HTTPS proxy. Leave the admin interface protected. An existing installation does not need new wallet credentials, Nostr keys or NWC connections.

Use the platform update for your installation once available. The target versions are Docker and Umbrel 0.4.6 and StartOS 0.4.6:0. The modified LNDK base remains unchanged. Platform availability can differ from the GitHub release date.

## Addresses and relay setup

- Review the detected base domain, suggested Cloudflare zone and derived addresses. StartOS can provide a primary URL hint with the matching wrapper. Saving remains explicit.
- Use the existing HTTPS origin for the integrated relay when WebSocket forwarding is available, or keep a separate endpoint. Setup and Relay Manager can verify public access automatically. A successful relay probe alone does not establish wallet compatibility.
- For manual BIP353, copy the DNS name and TXT value, then check public DNS from the address card. The last confirmed result survives a restart and is tied to the exact name and offer. Address offers also appear in Generated Offers.
- Manage shared Nostr identities and address-specific Zap and NIP-05 options without changing unrelated addresses.

## Wallet connections

Choose an NWC backend separately from the active wallet. Change the relay, permissions and limits together in one save. The stored configuration can still be waiting for runtime activation. Existing connection keys, spending, reservations and history are retained. Update the client with the new URI after a relay change. Never share that URI.

For about a minute after switching, replay protection restricts payments and most other operations. Authorized balance and information requests can resume earlier after activation. Never retry a payment whose outcome is uncertain. Some external relays restrict subscriptions. Multiple Amethyst connections on the Alby relay may require separate relays.

NWC management now locks after 15 minutes of inactivity by default. Review the setting if you used the retired NWC_SESSION_TTL variable. Manual-only locking does not extend the parent Pay session. QR codes have a larger white border. Extremely long connection strings can still exceed scanner limits.

## Payments and history

- Choose LND for native AMP. Create fixed or variable reusable invoices under **Receive → BOLT11**. Ordinary amountless BOLT11 creation works with LND and Phoenixd.
- Each completed AMP set appears separately in History, fiat accounting and CSV. Initial backfill is silent. New sets can trigger individual alerts. Ordinary amountless invoices now use the actual received amount when supported by reliable settlement evidence.
- Outgoing AMP attempts are journaled before handoff. If the Set-ID is unknown after interruption, the result may remain unresolved. Check the original LND node and do not send again on the strength of a pending entry.
- ZEUS interoperability was demonstrated. Phoenix Wallet Android compatibility remains unresolved. Phoenixd is not an AMP backend. AMP with blinded paths is restricted upstream. An expiry date is not a guaranteed receiver-side revocation for an already used invoice. AMP via NWC, LNURL or Zaps is outside this version.

## Nostr identities and private Zap messages

Sign in with a browser extension or pair a remote signer by QR, deep link or bunker link across both managers. Sign-in remains separate from administrative access. Confirm the selected identity before publishing or removing a public proof. NIP-05 proofs use a proposed NIP-39 extension. Visibility varies by client and relay. Removing a proof cannot erase all historical copies. External account proofs are available in the expert section.

For unattended encrypted Zap DMs, authorize a dedicated NIP-46 signer separately. It needs public-key lookup, NIP-04 encryption and kind 4 signing and sees the message plaintext. Compatibility depends on signer capabilities and permissions. Disconnection or an unavailable signer can prevent a DM without stopping independent payment notifications. A saved personal notification key can be removed separately.

## Android Companion 1.2.3

Install the signed APK over 1.2.2 without uninstalling. Existing pairing and settings were preserved in practical testing. Incoming AMP notifications retain the amount, backend and History link. Pushes use whole sats and truncate fractional amounts. See History for full precision. External push delivery cannot be guaranteed exactly once.

```text
8d595d4be209dde46f074a71bfa40cec798b7bc0230b51c1898c4347fcff4736  bolt12-pay-companion.apk
```

## Recovery

If an upgrade must be reversed, stop writes first. Reconcile outstanding payments and any activity since the backup. Restore a matching application version and complete, consistent backup in isolation before resuming service. A backup may predate spent budgets, revoked credentials or payment records. Never restore stale state into an active wallet or rely on an in-place database downgrade.
