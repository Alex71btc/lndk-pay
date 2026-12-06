# BIP353 DNSSEC validation – developer notes

## WP6.3e.2: trust anchors and exact-RRset proof

The runtime resolver uses the Debian `dns-root-data` package's
`/usr/share/dns/root.key`, in the application image, not a file in the mutable
wallet data directory. A missing, empty, malformed or unsupported root anchor
must fail closed; an anchor for a non-root name is not accepted. The package
and image supply chain is the source of trust, not the format check itself.
The Docker build checks that the packaged anchor and libunbound can initialize
without network access by the validator.

This is a release-managed trust-anchor strategy. There is no RFC 5011 tracking
or online trust-anchor download in the short-lived worker. Do not copy root
keys from an unverified DNS response, accept the remote AD bit, or automatically
switch to a weaker resolver on error. Keep the system clock accurate.

Before each release, refresh the Debian base image and package indexes; build
both architectures without relying on cached package installation layers.
Record the installed versions of `dns-root-data` and `libunbound8` and the
root anchor file hash; compare the root DS key tags and digests against the
current IANA trust anchor publication at https://www.iana.org/dnssec/files.
Account for the IANA key's validity dates and rollover status (not every
published key is necessarily active). Run the native offline DNSSEC suite
and a live read-only signed BIP353 lookup from both images. Never use a real
payment for this check. Publish updated images in advance of root rollovers;
operators need to install maintained releases. An outdated image may stop
resolving BIP353 if its root anchors no longer establish trust. There is no
automatic recovery from obsolete anchors in this implementation.

## WP6.3e.3: strict payment resolution

Every secure TXT resolution (including the negative result that permits a
legacy-name lookup) now also requires an independently checked strong
signature chain. Native libunbound validation remains mandatory. The additional
policy checks the exact TXT and CNAME RRsets and authenticated DNAME suffix
rewrites, including their DNSKEY and DS paths. For authenticated negative
responses it requires the returned NSEC/NSEC3 and SOA RRsets to have strong
signature paths; libunbound remains responsible for the actual DNS denial,
zone-cut and alias semantics. A missing proof is not an authenticated absence.

WP6.3e.4 adds positive wildcard TXT/CNAME support: require a strong
expanded signature and a strong same-zone NSEC or NSEC3 interval covering
the next closer name, in addition to the native secure result (RFC 4035
section 5.3.4 and RFC 5155 section 8.8). Reject Opt-Out covering proofs,
missing proof data, and unsupported or excessive NSEC3 hashing parameters.
The NSEC3 SHA-1 name hash is not a SHA-1 signature. This conservative policy
may still reject otherwise valid DNSSEC responses; test real-world wildcard
and negative-answer compatibility before release. The policy accepts SHA-256 and SHA-384
DS digests only (BIP353 also permits SHA-1 DS digests). No compatibility mode
or insecure payment confirmation is enabled yet. The exact unsigned delegation
helper is not part of payment authorization.

Before release, run the native tests in both target images and verify live
signed BIP353 resolution and DNSSEC negative answers without payments. Test
root anchor refresh and multi-zone alias paths, including wildcard behavior.

Sources: https://bips.dev/353/ and
https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound-anchor.html.
