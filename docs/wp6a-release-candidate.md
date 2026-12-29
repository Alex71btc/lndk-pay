# WP5c / WP6a – v0.4.6 release handover

29 December 2026. Prepared locally, not published. Signed base 4b32fcadd218a2fce72fcc9f087842c218a46c58 on feat/v0.4.6-wp1a. The release commit and new multi-platform image digest are pending. See [release notes](release-notes-v0.4.6.md) for user-facing changes and recovery guidance.

## Source and platform inventory

Git comparison from v0.4.5.1 (f4ad53002bee04090acc509954fedf5d60207a90) through the signed base found 17 commits, 185 changed files. This includes the post-release documentation on main, independent wallet selection, domain setup, relay ingress and diagnosis, BIP353 proof persistence, NWC reassignment and locking, outgoing and incoming native AMP, Nostr publication and interactive and unattended signing. WP5 adds Android AMP wording. WP6 aligns cache URLs, documentation, release packaging and the version-bound test assertion. The app Compose build default now uses the same existing LNDK pin as the Dockerfile. The historical broken HTML backup is excluded from Docker, not deleted.

Read-only GitHub branch and manifest inventory, GitHub latest releases and Docker Hub tag metadata were checked. No matching open package PR appeared in the first 100 open PRs queried. Marketplace rollout was not verified. The bundled preflight helper could not be retrieved. Direct Git, GitHub and registry checks were used instead.

| Repository | Remote reference | Observed state |
|---|---|---|
| [App](https://github.com/Alex71btc/lndk-pay) | main 9f79e4e4349e94cdacede0607217a0e1e7907130 | GitHub v0.4.5.1, development worktree based on the signed checkpoint above |
| [Community](https://github.com/Alex71btc/umbrel-community-store) | master 89b617c83d8f31c1b776691fa879486c80a526ce | 0.4.5.1, local bolt12-pay-v0451-community at same revision |
| [Official Umbrel](https://github.com/getumbrel/umbrel-apps) | master 373ae2df7b32cbf4b1bf93c42ef995f100fe71fe | 0.4.5.1, local update-bolt12-pay-0.4.5.1 at 2882a1107650b5b0c49fd5852a1ce0f63b017786 |
| [StartOS Community](https://github.com/Start9-Community/bolt12-pay-startos) | main f599c8c05de8000e3a4cbbc8f6de7f14af9809af | 0.4.5.1:0, release v0.4.5.1_0. Uses the app image directly. |
| [StartOS fork](https://github.com/Alex71btc/bolt12-pay-startos) | main b5837ed42a5f5bc08eb79a76eeb0e2efa53c59f8 | Older build layout. Do not base packaging on this branch. |

Local StartOS update-bolt12-pay-0.4.2 (e90845b726313318df7a201fe34c725b46535e24) has 15 local entries and a historical upstream gitlink 9e9a6c5e34ca1f1bccac9f91bae2c96e2d381184. The separate 0.4.5.1 packaging checkout at f503fa1ff748ef6ae4d933606337d0d00243cc06 has no upstream gitlink. Preserve both. The sibling v046-repository checkout and older lndk-pay checkout also have unrelated changes. Do not stage, reset or switch them.

## Immutable references

- Both Umbrel packages and official StartOS currently pin `alex71btc/bolt12-pay:0.4.5.1@sha256:1e2810c8951b25f24fa0f9e1211d294789df7578a3c977cb84ce7ee56d7b01b9`. Registry amd64 digest `sha256:6d1c6f54acbf50b61fe1ce2a65d178a783775de9626ed28a894970034c7c2cec`, arm64 `sha256:aafd030dd3711a11ce64f3952286fd3ab24d5ab11ae34d9396ef8c3089877e2c`.
- Retain `alex71btc/lndk:bolt12-pay-0.4.3-multiarch@sha256:d6d032f646ed3296017b1456dba121017fbff61168c64e4ced2d894c1ed463aa`. Registry amd64 `sha256:79e30a9a1d75f888541c0e0d74a7e230a1a710f39bd7f931e627a618a5369ce4`, arm64 `sha256:f88fa414de3a79077939958861aeae17c3af62efa485e48fe3f190c925248edf`.
- Android 1.2.3 / 22, same certificate, APK SHA-256 `8d595d4be209dde46f074a71bfa40cec798b7bc0230b51c1898c4347fcff4736`. Existing signed candidate copied byte for byte. No Android build or repeated Companion tests.

## Evidence and remaining gates

- Prior acceptance stands. See [WP4b](wp4b-final-nostr-security-review.md), [WP4c](wp4c-final-development-checkpoint.md), [WP2d](wp2d-amp-final-acceptance.md) and [WP5b](wp5b-android-companion-amp-integration.md). No confirmed critical/high issue in the scoped review. The overlapping 99 and 130 test runs are distinct runs, not additive. Keep one worker, trusted HTTPS/proxy boundaries and separate signer permissions. Three historical pending AMP entries remain untouched.
- Host checks passed for six PWA/cache cases, eight upgrade/configuration, budget, ownership and legacy notification cases, and four HTTP/management/public-page cases. Five import errors were resolved with the existing isolated Argon2 path. One stale test expected shared-offer-tools revision 4 instead of 5. Its exact assertion was updated and passed. Host FastAPI TestClient emitted a deprecation warning. The six web catalogs contain 2,405 keys per language across five languages.
- Isolated processes ran the 0.4.5.1 database initializer, 0.4.6 upgrade and restart, and old-code readback. Verified configuration and synthetic identity, notification policy, NWC metadata and opaque envelope bytes, budget usage, device row, offer, history, SQLite integrity and new AMP tables. This fixture does not test real credential decryption or rollback after new writes. Restore consistent backups with payment reconciliation. Do not blindly downgrade.
- Dockerfile, Python requirements, relay module and LNDK sources unchanged since the previous release. PyPI release metadata for the six exact requirements pins returned no non-withdrawn advisories at inspection. This does not cover floating packages, transitive dependencies, operating system or Go binaries. No dependency update made.
- Local Docker access denied. Candidate image build, image runtime checks and critical/high scan are mandatory outstanding gates. Record actual image ID, platform, resolved packages and scanner result. Stop for any new finding, skipped check or failure. Floating dependencies require rechecking both final images.
- No new node, real payment or platform test run. Keep real LNDK acceptance, native private LAN/Tailscale checks and large-history resource limits visible. Check Umbrel LND 0.21 native onion messaging, StartOS LND 0.20.1 legacy transport and install/upgrade persistence on the actual packages before claiming support for those builds.

## Sequence after explicit approval

1. Run local image acceptance, review results and sign only the verified tree. Verify parent, signature and status. Push the development branch only after authorization.
2. Review main divergence and integrate through the approved path. Recheck the exact source tree and record the release SHA. Build the app for linux/amd64 and linux/arm64 from app/, never rebuild LNDK or Android. Verify both architectures, scan, then publish the authorized 0.4.6 manifest and record its immutable index and child digests. Do not substitute the local image ID.
3. At the approved release SHA prepare the signed v0.4.6 tag and GitHub release with the English notes and exact signed APK named bolt12-pay-companion.apk. Verify published bytes before announcements.
4. Pin the same new application digest in Umbrel Community 0.4.6 first, test, then prepare the official package from refreshed master. Retain the official proxy allowlist and platform variables.
5. Base StartOS 0.4.6:0 on refreshed Community main in a separate clean checkout. Use its actual SDK and Dockerfile pattern. Review deploy/packaging/startos-primary-domain.patch against the wrapper. Check both architecture packages, local update and CI before submission. Verify marketplace visibility independently. No publication is authorized by this record.
