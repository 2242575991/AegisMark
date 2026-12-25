# Security policy

The current supported release is 0.3.x. This is an early research/engineering release, not an independently audited security product. See [THREAT_MODEL.md](docs/THREAT_MODEL.md) for the precise contracts.

## Reporting

After the maintainer publishes on GitHub, use that repository's **Security → Report a vulnerability** private reporting feature if enabled. On other hosts, use the maintainer's published private security contact. No private reporting endpoint exists in this local-only bootstrap, and no unverified contact address is invented here. The publication checklist requires configuring a private channel before public deployment.

If no private channel is available, open a minimal public issue requesting a private contact, without sensitive details. Do not include live keys, private images/source, personal data or an operational exploit. A report should identify the affected version, expected versus observed behavior, environment and a minimal harmless fixture. No response-time SLA is promised before real maintainers are assigned.

## Handling

Maintainers should acknowledge reports privately, confirm scope, agree on disclosure timing, implement and review a focused fix, document affected versions and publish an advisory when appropriate. Rotate exposed keys and remove secrets from artifacts. Do not treat a small pilot p-value as authentication or a legal ownership decision.

Known intended limitations include replayable provenance assertions, short code losing evidence after header removal, Unicode sanitization, lossy destruction of LSB packets, coarse-feature-preserving edits and limited crop registration. These are documented boundaries; reports of behavior exceeding the stated contracts are welcome.

Ed25519 public verification requires a trusted full public key distributed independently of the artifact being verified. Embedded keys and eight-hex fingerprints alone do not establish publisher identity. Keep signing private keys separate from embedding secrets and release directories. Studio accepts only loopback connections, checks Host/Origin, limits request bodies and decoded inputs, and does not store uploads or secrets on disk. Its public demonstration secret must not be used for real releases.
