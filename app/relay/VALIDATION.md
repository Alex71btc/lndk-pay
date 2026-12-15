# WP2a – Validated Khatru Relay Foundation

Validation date: 2026-12-12

## Accepted technical baseline

- Khatru commit: 26892fc52a80fd86b66ae1fdf8976881c51da5db
- Module: fiatjaf.com/nostr v0.0.0-20261109232600-26892fc52a80
- Go: 1.26.12
- govulncheck: 1.11.0
- brotli: 1.2.7
- compress: 1.20.2
- fasthttp: 1.70.0
- x/net: 0.64.0
- x/crypto: 0.60.0
- x/sys: 0.50.0

## Validation results

- Native protocol tests: PASS
- External WebSocket smoke test: PASS
- Go vet: PASS
- Race test: PASS
- Source vulnerability scan: No vulnerabilities found
- AMD64 binary scan: No vulnerabilities found
- ARM64 binary scan: No vulnerabilities found
- Static AMD64 and ARM64 builds: PASS

## Resource measurements

- Idle RSS: 7872 KiB
- RSS after synthetic history response: 16996 KiB
- Synthetic history: 1000 transactions
- Encrypted response: 574812 bytes
- CPU time: 0.02 seconds
- Persistent event storage: 0 bytes
- Shutdown exit code: 0

## Upstream maintenance

Local clone: ~/nostrlib-upstream
ngit: ~/.local/opt/ngit-3.3.0/bin
HTTPS and Nostr Git returned identical HEAD commits.
Six Nostr relays and four Git servers responded.
Independent signature verification was not performed.

## Remaining restrictions

Local prototype only. No public exposure.
Production authorization is not implemented.
ARM64 runtime validation remains pending.
Amethyst and Primal compatibility remains to be tested.
Long-running resource behavior remains to be measured.
WP1c security review remains mandatory before integration.

Earlier reports describe historical prototype states.
No production integration or Khatru fork.
