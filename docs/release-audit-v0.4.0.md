# BOLT12 Pay v0.4.0 - Release Validation

## Security and reliability

This release includes a dedicated security and reliability review
covering authentication, API access, CSRF protection, backend isolation,
payment confirmation, NWC budget accounting, on-chain transactions,
credential handling and privacy cleanup.

Identified issues were addressed through targeted corrections and
regression tests.

Payment outcomes are handled conservatively. Uncertain payments
may retain budget reservations or prevent further operations until
their outcome can be verified.

## Validation results

- 772 application tests passed.
- 11 root and PWA tests passed.
- All three migration scenarios from v0.3.32 passed.
- SQLite integrity and preservation of existing wallet bindings,
  identities, NWC connections and Companion pairings verified
  using synthetic migration fixtures.
- All five language catalogs validated.
- Android Companion 1.2.1 release unit tests, lint and signed
  release build passed.
- Bundled APK contents and signing certificate verified.
- Linux amd64 and arm64 container builds passed.
- Both container smoke tests and dependency consistency checks passed.

## Dependency security

Docker Scout reported no critical vulnerabilities on either
architecture.

CVE-2024-23342 remains listed for the transitive ecdsa dependency.
The reviewed BOLT11 decoding path uses this dependency for public
key operations, not private key signing. No affected private key
operation was identified in the reviewed application path.

## Deployment

Back up application data before upgrading.

Platform-specific packaging and real installation checks are
validated separately. Automated tests and dependency scans do not
constitute a guarantee of absolute security.

Please report security concerns through the responsible disclosure
process described in SECURITY.md.
