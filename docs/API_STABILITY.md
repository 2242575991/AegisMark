# AegisMark 1.11.0 API stability contract

v1.11.0 adds `fleet-benchmark run`, `fleet-benchmark compare` and `incident trace`.
All eleven earlier contracts remain byte-identical. See [v1.11 additions](schemas/v1.11-additions.json)
and the [EN/中文 guide](FLEET_BENCHMARK_AND_INCIDENT_TRACE.md) for metric and trust scope.

v1.10.0 adds `release-graph build`, `release-graph verify` and `trust simulate-rotation`.
The ten earlier frozen schemas remain byte-identical; see the
[v1.10 additions](schemas/v1.10-additions.json) for full signatures and wire schemas.

v1.9.0 adds `chain build`, `chain verify` and `gate compare`, plus
`aegismark.custody_chain` and `aegismark.gate_compare`. All nine earlier contracts
remain byte-identical. The [v1.9 additions](schemas/v1.9-additions.json) freeze
full inherited signatures and bounded Draft 2020-12 wire schemas. See the
[EN/中文 guide](CUSTODY_CHAIN_AND_GATE_COMPARE.md) for trust and waiver scope.

v1.8.0 adds `trust audit`, `bundle pack-airgap` and `bundle verify-airgap`, plus
`aegismark.trust_audit` and `aegismark.airgap_bundle`. All eight v1.0–v1.7
contracts remain byte-identical. See [v1.8 additions](schemas/v1.8-additions.json)
and the [EN/中文 guide](TRUST_AUDIT_AND_AIRGAP_BUNDLE.md). Explicit audit epochs
and severity gates are deterministic. Release inventories require external
Ed25519 trust, reject revoked witnesses and replay subject equivalence.

v1.7.0 adds `redact-proof create/verify/cosign` and `repro-check`, plus
`aegismark.redacted_proof` and `aegismark.repro_check`. All seven v1.0?v1.6
contracts remain byte-identical. See [v1.7 additions](schemas/v1.7-additions.json)
and the [EN/中文 guide](SELECTIVE_DISCLOSURE_AND_REPRODUCIBILITY.md).
Root endorsements use external keyring/pin trust; revoked signers reject.
Equivalence normalizes only explicitly allowed timestamp/host-path fields and
never suppresses payload, signature, digest, watermark or schema evidence.

v1.6.0 adds `attest cosign`, `attest verify-quorum` and `policy matrix`, plus
the `aegismark.quorum` and `aegismark.policy_matrix` modules. All six v1.0–v1.5
frozen contracts remain byte-identical. See the [v1.6 additions](schemas/v1.6-additions.json)
and [EN/中文 witness quorum and policy matrix guide](QUORUM_AND_POLICY_MATRIX.md).
Threshold trust honors revocation even with explicit pins; owner and role
constraints use external policy. Matrix evidence is verified once per entry and
retains its existing scope. No older callable, command or field is removed.

v1.5.0 adds `dataset stream-sign/stream-verify/profile`, `capsule inspect` and
`graph export --format html`, plus `aegismark.dataset_stream` and additive
capsule/graph callables. See the [v1.5 additions](schemas/v1.5-additions.json)
and [EN/中文 streaming and HTML guide](STREAMING_DATASET_AND_LINEAGE_HTML.md).
All five v1.0–v1.4 frozen contracts remain byte-identical. Canonical row equality,
byte equality, signature validity, external trust and evidence scope stay
separate verdicts. The older materializing dataset APIs retain their signatures
and semantics; the new JSONL APIs bound lines and schema metadata explicitly.

v1.4.0 adds `capsule pack/verify`, `sbom diff`, `sbom attest-intoto` and
`graph export`, plus the `aegismark.capsule`, `aegismark.graph` and additive
`aegismark.sbom` governance callables. Capsule, SBOM drift/DSSE and lineage
output protocols are specified in [v1.4 additions](schemas/v1.4-additions.json)
and the [EN/ZH capsule, SBOM governance & lineage guide](CAPSULE_AND_SBOM_GOVERNANCE.md).
All four frozen v1.0, v1.1, v1.2 and v1.3 contract files remain byte-for-byte
preserved. No old CLI option, SDK signature, JSON field or exit-code meaning is
changed.

v1.3.0 adds `dataset sign/verify/watermark/detect`, `policy check` and
`audit-diff`, plus the `aegismark.dataset`, `aegismark.policy` and
`aegismark.audit_diff` SDK modules. Dataset and governance output protocols are
specified in [v1.3 additions](schemas/v1.3-additions.json) and the
[EN/ZH dataset and policy guide](DATASET_AND_POLICY.md). All three frozen v1.0,
v1.1 and v1.2 contract files remain byte-for-byte preserved. No old CLI option,
SDK signature, JSON field or exit-code meaning is changed.

v1.2.0 adds `stream sign/verify`, `attest export-intoto/verify-intoto` and the
`aegismark.stream` / `aegismark.attest` SDK modules. The executive HTML renderer
extends the existing HTML format without changing JSON, SARIF, JUnit or Markdown.
Both frozen v1.0.0 and additive v1.1.0 contracts remain in force. New wire formats
and callable exports are specified in [v1.2 additions](schemas/v1.2-additions.json)
and the [streaming / DSSE guide](STREAMING_PROVENANCE.md).

AegisMark follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html)
from 1.0.0. This contract covers the documented Python SDK, CLI, versioned JSON
protocols and bundled Studio API. It preserves each modality's stated scope:
watermark identity, exact byte/member integrity and publisher trust remain
separate claims. A stable release does not promise survival of every media edit.

The original [v1.0.0 contract](schemas/v1-contract.json) is retained without
removing or rewriting entries. [v1.1 additions](schemas/v1.1-additions.json)
record four new log commands, JUnit output, and proof SDK exports. Legacy
`TransparencyLog.prove` still returns its original five fields. New proof
exports are separate envelopes with `schema_version: 1`, `proof_type`,
`hash_algorithm: sha256` and explicit leaf/root/path fields. Inclusion verification
accepts both formats. New `audit_directory` output adds public trust-store counts;
existing fields and seven status meanings remain unchanged.

## Version policy

- Patch releases fix compatible defects, improve diagnostics and update supported
  dependencies. A verifier can reject input previously accepted through a bug.
- Minor releases can add commands, optional keyword arguments, output fields,
  capabilities and rules. Existing supported invocations and field meanings stay
  compatible. Readers must tolerate unknown output fields; signed protocol
  objects retain their strict canonical schemas.
- Removing or renaming a public symbol/flag, changing a default's meaning,
  requiring a new argument, or incompatibly changing a wire protocol requires a
  major release. A dependency's security fix can narrow supported environments;
  that exception is called out in release notes.

## Python SDK

`aegismark.__all__` explicitly exports `__version__`. Operations are imported
from their documented subpackages. The exports of `audio`, `bundle`, `code`,
`crypto`, `ecc`, `image`, `office`, `pdf`, `report`, `sbom`, `trust` and `vector`,
plus the documented `audit`, `inspect` and `doctor.run_diagnostics` entry points,
are recorded in [the machine-readable v1 contract](schemas/v1-contract.json).
It freezes 100 callable signatures and 13 export lists. Existing positional and
keyword names, parameter kinds and defaults are preserved through v1.x. New
optional keyword-only parameters are compatible. Methods are also recorded for
the watermark, codec, keyring, checkpoint and transparency-log classes.

Private names beginning with `_`, benchmark internals, HTML/CSS structure,
human-readable messages and undocumented implementation helpers are outside
this guarantee. Public exception classes retain their `AegisMarkError` ancestry.
Normal imports do not execute user source or configure logging.

`Keyring.from_json(bytes)` creates a validated read-only memory snapshot with
`path=None`; persistence methods reject mutation. File-backed instances retain
their existing semantics. `parse_log_bytes` and `verify_log_bytes` never
interpret input as a filename. The latter accepts in-memory policy/checkpoint
objects. Existing `verify_log` continues to discover a sibling checkpoint.

## Frozen v1.x CLI

The [v1 contract](schemas/v1-contract.json) records all 56 parser paths,
including parent command groups: flags/aliases, positional arguments, choices,
defaults, argument types and requiredness. Compatibility tests check every path.
Existing flags and defaults are frozen; optional additions are allowed.

| Command family | Preserved interface |
|:--|:--|
| Root | `--version`, `--help` and all existing command names |
| Image/tamper/source/text | Input/output, owner, asset, timestamp, strength, rotation and secret options |
| PDF/Office/SVG/audio | Existing embed/extract/verify operations, key, format and receipt options |
| Inspector | `inspect ARTIFACT`, `--json`, `--c2pa-jsonld`, `--receipt`, `--keyring`, key/profile options |
| Directory audit | `audit-dir DIRECTORY`, `--format json/html/markdown/sarif`, `--output`, `--workers`, repeatable `--exclude`, key/profile options, all three `--fail-on-*` flags |
| Trust/log | Existing init/add/list/rotate/revoke and append/verify/prove/checkpoint flags |
| Other tools | Existing SBOM, bundle, repository/media, benchmark, report and Studio options |
| Diagnostics | `doctor`, optional `--json`; success 0, failed readiness 1 |

Existing command exit statuses remain 0 for success, 1 for a verification or
selected compliance failure, and 2 for input/I/O/configuration errors. Directory
inspection errors take precedence and return 2. `doctor` records probe failures
in its report and returns 1; argparse usage errors retain standard exit 2.
`audit-dir --format sarif` changes representation, not compliance flags.

## Wire formats and schemas

| Format | v1 guarantee |
|:--|:--|
| Inspection JSON | `schema_version: 1`, detected modality/format, raw receipt, verification scope, signature/key/content verdicts and `verification_passed` retain meaning |
| Audit JSON | `schema_version: 1`, `auditor_version`, `path_base: audit-directory`, relative paths, `summary`, `files`; existing seven statuses and deterministic ordering remain stable |
| SARIF | SARIF `version: 2.1.0`; five baseline rule IDs, levels and `aegismark/v1` partial fingerprint algorithm are documented in [SARIF.md](SARIF.md). Additional rules may be introduced in a minor release |
| Doctor JSON | `schema_version: 1`, `version`, Boolean `ready`, `checks` with `name`, `status` (`passed`/`failed`) and details or error; additional probes/fields can be added |
| Studio trust JSON | `schema_version: 1`, `keyring`, `key_count`, `log`, `inclusion`, `proof_valid`, `authenticated`, `verification_passed`, `verification_scope`, `limitations`. Keyring-only validation never authenticates policy distribution |
| Compact watermark | Existing 21-byte payload layout, version, compact IDs and HMAC validation remain readable; no silent wire-layout changes |
| Receipt envelopes | Existing modality statement kinds, schema/version fields, signature domains, canonical UTF-8 JSON, byte/member digest scopes and HMAC-SHA256/Ed25519 algorithms remain verifiable |
| Keyring/log | Keyring `schema_version: 1`, exact key-record rules, canonical JSONL entry fields, domain-separated SHA-256 Merkle construction and checkpoint signature message remain unchanged |
| Inclusion proof | `entry_hash`, zero-based `index`, `tree_size`, leaf-to-root `proof`, `merkle_root`; root and size must refer to the same retained checkpoint |

Schemas and canonical encodings are defined by [algorithms](ALGORITHMS.md),
[Office/audit](OFFICE_AUDIT.md), [trust/transparency](TRUST_TRANSPARENCY.md),
[PDF/inspection](PDF_INSPECT.md) and the protocol implementations tested by
round-trip and invalid-input fixtures. The JSON-LD exporter remains
C2PA-inspired AegisMark vocabulary; it does not create a C2PA manifest.
Trust is never inferred solely from an embedded public key. Unknown/revoked
policy keys fail enforced verification; historically rotated keys retain their
documented warning. No keyring file or retained checkpoint authenticates itself.

## Deprecation policy

A documented public API can be deprecated only with a replacement and migration
guide in the changelog. Keep it functional for at least two minor releases and
six months, whichever is longer, and remove it no earlier than the next major
release. Deprecation warnings belong to explicit deprecated usage, never normal
imports or supported commands. Human-readable text may improve without a
deprecation period; integrations should consume JSON, SARIF and exit statuses.
Security fixes that close unintended acceptance are described with migration
impact and regression evidence.

## Release verification

All release gates must pass: Ruff lint/format, mypy, the complete pytest suite,
sdist and wheel build, and `python -I scripts/smoke_wheel.py` against the built
wheel. Tests validate SARIF using a vendored official OASIS schema, run actual
doctor probes, freeze SDK/CLI contracts, and exercise the trust workspace over
loopback HTTP. Studio DOM/API evidence explicitly distinguishes its modeled DOM
from rendered-browser inspection. No GitHub upload or publication is implied
by these local checks.
