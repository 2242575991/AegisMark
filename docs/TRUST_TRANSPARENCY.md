# Publisher trust, rotation and checkpointed transparency (v0.9.0)

AegisMark separates signature consistency, local publisher policy and content
integrity. An embedded Ed25519 key can verify a signature without establishing
who controls that key. The operator authenticates a publisher's full public key
out of band, then adds it to a protected local keyring. Labels and owners are
operator annotations, not identity certificates or proof of legal ownership.
The implementation uses stdlib and the existing `cryptography` dependency.

## Keyring and lifecycle

```bash
aegismark keygen --private-key private.pem --public-key public.pem
aegismark trust init --keyring trust.json
aegismark trust add --keyring trust.json --public-key public.pem --label release-2026 --owner Publisher --timestamp 1798329600
aegismark trust list --keyring trust.json
aegismark inspect signed.pdf --keyring trust.json --json
aegismark audit-dir assets --keyring trust.json --fail-on-unverified --output audit.json
```

`trust init` refuses to overwrite an existing policy. The canonical JSON file
has exactly `schema_version: 1` and a `keys` array sorted by `key_id`. Each record
contains `key_id`, `label`, `owner`, `algorithm: "Ed25519"`, `public_key_pem`,
`status` and `created_at`. The identifier is the first 16 lowercase hex characters
of SHA-256 of canonical SPKI PEM bytes, including the terminal LF. It differs
from the legacy receipt's eight-character SHA-256(SPKI DER) fingerprint. Neither
identifier replaces comparison of the full public key.

Public input is normalized to canonical SPKI PEM; private keys, other algorithms,
concatenated PEM blocks and trailing data are rejected. Stored PEM must already
be canonical. Timestamps are integer UTC Unix seconds in `[0, 2**32 - 1]`.
Optional fields are omitted when absent. Duplicate JSON fields, IDs, unknown
schema fields, invalid transitions, cycles and inconsistent predecessor links
are rejected. No private key is persisted in a keyring.

| Status | Trust state | Existing receipt verification | Signing guidance |
|:--|:--|:--|:--|
| `active` | `trusted-active` | Passes policy, subject to signature/content checks | Current signing key |
| `rotated` | `trusted-rotated` | Historically trusted; warning included | Use its active successor for new signing |
| `revoked` | `revoked` | Fails policy, including historical receipts | Do not use |
| Absent | `untrusted-unknown` | Fails an enforced policy | Authenticate and register the full key first |

Create a replacement pair, then use the old ID returned by `trust list`:

```bash
aegismark keygen --private-key next-private.pem --public-key next-public.pem
aegismark trust rotate --keyring trust.json --key-id OLD_KEY_ID --public-key next-public.pem --label release-next
aegismark trust revoke --keyring trust.json --key-id OLD_KEY_ID --reason "operator revoked this key"
```

Rotation atomically marks the active predecessor `rotated`, records `rotated_at`,
and inserts an active successor with `supersedes_key_id` and the same creation
time as the rotation event. Its label and owner default to the predecessor's.
Only an active known key can rotate. Active and rotated keys can be revoked;
`revoked_at` and a nonempty `revocation_reason` are required. Revocation preserves
any rotation history. Keys cannot be reactivated, re-added or rotated backwards
in time. Existing signing APIs do not consult the keyring: the rotated-key warning
is operational guidance, not a technical signing prohibition.

`inspect` and `audit-dir` accept `--keyring` in addition to `--public-key`.
When both are supplied, both policies must pass. An explicit pin cannot override
revocation or unknown-key policy. This applies to PDF, Office, SBOM, bundle,
audio and detached image/source Ed25519 receipts. HMAC channels still require
their secret; trusting an Ed25519 audio receipt does not recover its watermark.
Without `--keyring`, previous verification behavior and report structure remain
unchanged. `inspect` returns 1 for unverified evidence. Audits classify valid
signatures from revoked/unknown keys as `unverified`; `--fail-on-unverified`
returns 1. Configuration/input errors return 2. JSON and JSON-LD retain trust
states and rotated-key warnings.

Programmatic entry points are `Keyring.init_keyring(path)`, `Keyring(path)`,
`add_key(pem, label, owner, created_at=...)`, `rotate_key(old_id, new_pem,
timestamp=...)`, `revoke_key(id, reason, timestamp=...)`, `resolve_key(pem_or_id)`
and `evaluate_trust(pem)`. Records are frozen snapshots. Changes use `atomic_write`
and failed writes leave the in-memory policy unchanged. A stale loaded snapshot
refuses to overwrite newer disk bytes. Use one serialized writer; this check is
not a cross-process locking protocol.

## Receipt log and hashes

A transparency entry has exactly `index`, `timestamp`, `artifact_path`, `modality`,
`receipt_sha256`, `owner`, `asset_id`, `key_id`, `prev_entry_hash`, `entry_hash`.
Indices start at zero and must be contiguous. The first previous hash is 64 zeros.
Each entry hash is SHA-256 of `b"AegisMark/transparency-entry/v1\0"` followed by
compact, sorted, UTF-8 JSON of every entry field except `entry_hash`. Each line
is canonical JSON followed by exactly one LF. No empty lines, duplicate fields,
extra fields, nonfinite numbers or partially written final lines are accepted.

The CLI hashes the exact receipt file bytes, including whitespace, and accepts
receipt files up to 2 MiB (matching the existing Office receipt limit). It infers the
signer ID from the receipt's full Ed25519 key, and defaults owner/asset fields from
the receipt statement. `--modality`, `--owner`, `--asset-id`, and `--key-id` allow
explicit metadata; an explicit ID must still match an embedded Ed25519 key.
Receipts without an embedded key require an explicit key identifier. Appending
does not verify the receipt signature, artifact binding or ownership. Authenticate
the artifact separately with `inspect` before treating logged metadata as evidence.

For example, starting with a signed PDF, extract its embedded receipt:

```python
import json
from pathlib import Path
from aegismark.inspect import inspect_artifact

receipt = inspect_artifact("signed.pdf")["receipt"]
Path("receipt.json").write_text(json.dumps(receipt), encoding="utf-8")
```

```bash
aegismark log append --log receipts.jsonl --artifact signed.pdf --receipt receipt.json
aegismark log verify --log receipts.jsonl
aegismark log prove --log receipts.jsonl --index 0 --output proof.json
aegismark log checkpoint --log receipts.jsonl --signing-key private.pem
aegismark log verify --log receipts.jsonl --keyring trust.json
```

`TransparencyLog(path).append(...)` accepts the explicit entry metadata and
computes index, predecessor and entry hashes. It validates the existing log and
retained sibling checkpoint prefix before writing. Writes atomically replace the
snapshot with the exact previous bytes plus one new line; this is logical
append-only behavior, not OS-enforced immutable storage. A log is limited to
64 MiB, entries/checkpoints to 16 KiB, and keyrings to 4 MiB. Text metadata is
bounded to 1024 UTF-8 bytes per field. Serialize writers and read a quiescent
snapshot. There is no network service or automatic replication.

## Merkle inclusion proofs and checkpoints

Leaves are `SHA256(0x00 || entry_hash_bytes)` and internal nodes are
`SHA256(0x01 || left_digest_bytes || right_digest_bytes)`. The binary tree splits
at the largest power of two smaller than its size (the RFC 6962 tree shape).
Unpaired subtrees are carried without duplicating leaves. The empty root is
SHA-256 of empty bytes. A proof lists only sibling digests from leaf to root;
position and tree size determine their directions.

```python
from aegismark.trust.transparency import (
    TransparencyLog,
    compute_merkle_root,
    generate_inclusion_proof,
    verify_inclusion_proof,
)

entries = TransparencyLog("receipts.jsonl").entries
proof = generate_inclusion_proof(entries, 0)
root = compute_merkle_root(entries)
assert verify_inclusion_proof(entries[0]["entry_hash"], 0, len(entries), proof, root)
```

That example checks internal consistency. To establish inclusion in a trusted
history, take **both root and tree size from the same authenticated checkpoint**,
not from untrusted proof metadata. The verifier rejects invalid bounds, malformed
hashes and missing/extra sibling nodes. It returns a boolean and does not
authenticate publisher identity, an artifact's current bytes or the supplied root.

Checkpoints contain exactly `tree_size`, `merkle_root`, `timestamp`,
`signer_key_id` and `signature_b64`. Unsigned checkpoints use null for the last
two fields. Signed checkpoints use the same 16-character PEM-derived identifier
and a canonical base64-encoded 64-byte Ed25519 signature over
`b"AegisMark/transparency-checkpoint/v1\0"` plus canonical JSON of all checkpoint
fields except the signature. The public key is supplied independently, never
trusted merely because it appears in an artifact.

`log checkpoint` writes `LOG.checkpoint.json` by default; `--output` chooses
another destination. `log verify --checkpoint saved.json --public-key public.pem`
or `--keyring trust.json` verifies a retained signed anchor. A sibling checkpoint
is auto-discovered when no explicit anchor is passed. Signed anchors fail without
a trusted verification key. An unsigned or missing checkpoint cannot satisfy an
explicit key/keyring requirement. An externally trusted unsigned checkpoint can
check a retained digest/size, but provides no signer authentication.

`verify_log(path, checkpoint=..., public_key=..., keyring=...)` verifies all entry
schemas, hashes and predecessor links, then checks that the retained checkpoint
matches the corresponding prefix. It returns a structured verdict rather than
raising for corrupt evidence. A newer log may extend that prefix: `anchored` is
true, `uncheckpointed_entries` gives the suffix length, and `tail_protected` is
true only when the anchor covers the current entire log. New checkpoints may
advance the prefix; the creation method refuses rollback below an existing
sibling anchor. This is a local prefix check, not a compact Merkle consistency
proof protocol.

## Offline Studio workspace (v1.0.0)

The ninth bilingual tab, **Trust & Transparency / 信任库与透明日志**, accepts
keyring JSON, canonical JSONL, an optional independently retained checkpoint,
an optional pinned Ed25519 public key and an optional inclusion index/proof.
Files can be loaded or pasted. Demo data uses an ephemeral public test key;
the private key is never returned. Results and proofs can be inspected as JSON
and verification results downloaded. All operations run offline without CDNs.

`POST /api/trust/verify-log` takes a JSON object with these optional fields:

| Field | Contract and bound |
|:--|:--|
| `keyring` | JSON object or JSON text; 256 KiB; same strict v1 key-record/rotation validation |
| `log_jsonl` | UTF-8 JSONL text; 1 MiB, at most 2048 entries; existing 16 KiB per-entry limit |
| `checkpoint` | JSON object/text; 16 KiB; same signed/unsigned checkpoint protocol |
| `public_key_pem` | One Ed25519 SPKI PEM; 4096 UTF-8 bytes |
| `index` | Nonnegative integer; generates a proof at that index |
| `proof` | Proof JSON object/text; 16 KiB; required entry hash, index, tree size, siblings and root |
| `demo` | Boolean; `true` must be the only field and generates public illustrative inputs |

The route rejects bodies above 2 MiB before reading them, duplicate JSON fields,
nonfinite values, malformed schemas, out-of-bounds indexes and unknown request
fields. The existing loopback Host, same-origin, no-cache and CSP controls apply.
Filenames inside records are inert text; this route never opens paths or saves
uploads. `Keyring.from_json`, `parse_log_bytes` and `verify_log_bytes` share the
file engine's validation without filesystem access.

A keyring without a log returns `verification_scope: keyring-structure-only`
and `authenticated: false`; syntax validation cannot authenticate policy
distribution. An empty JSONL log is valid but has no inclusion indexes.
A log without a checkpoint can pass chain validation while remaining
unauthenticated. A supplied key/policy requires a signed checkpoint for log
verification. A revoked/unknown signer or a conflicting full-key pin fails.

When the log extends a valid checkpoint, generated proofs use its retained
prefix, so the proof root and size match that checkpoint. A supplied proof must
agree with the uploaded log's entry, root and tree size as well as verify its
Merkle path. Results separate `log`, `inclusion`, `proof_valid` and overall
`verification_passed`/`authenticated`. Invalid evidence can return HTTP 200 with
a false verification verdict; malformed input returns HTTP 400 JSON, and an
oversized HTTP body returns 413. No result asserts receipt-content authenticity
or immutable storage solely because a log's structure is valid.

## Honest threat boundaries

- Deleting/reordering interior entries, modifying fields and breaking hashes or
  predecessor links are detected. A retained checkpoint additionally detects
  removal of its covered tail and recomputed history below its root.
- Without a retained checkpoint, deleting a complete tail leaves a valid shorter
  chain. Uncheckpointed suffixes have the same limitation. Removing or replacing
  both local log and local checkpoint defeats local rollback detection: retain
  and authenticate checkpoints independently, and require them explicitly.
- Signatures authenticate a known key, not clock accuracy, event chronology,
  legal ownership, absence of omitted events or a globally unique history. A
  compromised log signer can sign conflicting views. No gossip, witnesses,
  public consensus, consistency proofs or trusted timestamp authority is provided.
- Protect and distribute the keyring itself. Replacing it can change policy.
  A compromised keyring administrator can authorize a different key. Revocation
  intentionally rejects all signatures from that key; self-declared receipt
  timestamps do not provide a safe pre-compromise exception.
- These checks use established SHA-256/Ed25519 implementations and establish
  protocol consistency and configured trust. They do not add encryption or make
  the underlying watermark channels indelible.
