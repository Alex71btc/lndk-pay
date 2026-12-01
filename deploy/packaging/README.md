# Platform packaging candidates

These are local source candidates. They do not update a store, an image digest,
a version number or a release. The target release is v0.4.0, subject to the
[release audit and explicit approval](../../docs/release-audit-v0.4.0.md).

| Candidate | Apply to | Base | Runtime |
| --- | --- | --- | --- |
| `startos-backend-lifecycle.patch` | `Start9-Community/bolt12-pay-startos` | `c098176` | SDK 4.1.0; optional LND credential mount; app-managed loopback LNDK |
| `umbrel-community-backend-lifecycle.patch` | `Alex71btc/umbrel-community-store` | `df06009` | Optional Lightning detection in `exports.sh`; app-managed loopback LNDK |

Use an isolated checkout of the matching packaging base. Check applicability
with `git apply --check /absolute/path/to/the.patch`, then apply locally.
For StartOS, pair `upstream/app` with the audited application working tree;
applying the wrapper patch alone leaves the old application submodule in place.
For Umbrel, build the audited `app/Dockerfile` as `bolt12-pay:lifecycle-local`.
The Dockerfile copies the integrated LNDK server and its matching CLI from the
same pinned multi-architecture runtime image. Do not start a second LNDK process
against the same data directory.

StartOS fresh installations start without an LND dependency. Legacy updates
retain LND. Add requests platform access and then verifies the node after the
container rebuild; Remove revokes the mount on a rebuild. No LND credentials
are needed for Phoenixd-only operation.

Umbrel fresh installations can run without Lightning. At container creation,
`exports.sh` selects either an installed LND directory or the app's empty
`data/lnd-unavailable` directory. Detection does not authorize connecting to LND:
Setup still requires an explicit Add. After installing Lightning later,
recreate BOLT12 Pay through Umbrel to refresh its environment and mounts.
An existing LND mount cannot be revoked by an app setting. Stop LND use through
Deactivate/Remove; use a container without that mount for filesystem isolation.

The Umbrel gateway passes only the exact native Companion endpoints
`/api/companion/pair`, `/api/companion/subscription` and `/api/companion/client`
in addition to the pre-existing public receiving routes. Pairing still requires
an expiring one-time capability; subscription and metadata operations require
the device bearer token. No `/api/*` wildcard is added. StartOS exposes the
app's HTTP interface; the app's session, CSRF and device authentication apply.

`umbrel/bolt12-pay/` and `deploy/docker-compose.umbrel.yml` contain older
installation examples. They are not the optional-LND release candidate.

Before a store release, build and test the actual amd64/arm64 images and
x86_64/aarch64 StartOS packages, install/update through the platform, and verify
the real gateway and mount lifecycle. Replace the local Umbrel image tag with
the validated release digest only after release approval. Existing package
version placeholders and release notes must also be finalized at that point.
