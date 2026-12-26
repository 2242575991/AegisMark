# Office provenance and directory auditing (v0.8.0)

## Office package contract

`aegismark.office` supports DOCX, XLSX and PPTX OPC ZIP packages using Python's
`zipfile` and `xml.etree.ElementTree` plus the existing AegisMark crypto layer.
It does not add a runtime dependency or invoke Office. Detection uses package
relationships and main-part content types, independently of the filename.
Macros, legacy binary Office, encrypted ZIP members and unrelated ZIP formats
are unsupported. Packaging checks do not constitute full OOXML schema validation.

Embedding adds `aegismark/provenance.json` and a single explicit override with
content type `application/vnd.aegismark.provenance+json`. It rewrites only
`[Content_Types].xml`; every other original XML, relationship, media and custom
member retains its uncompressed bytes. ZIP member order, metadata and archive
comment are retained where supported by `zipfile`, but are outside the signed
binding. Recompression and member reordering therefore remain verifiable.

The version-1 receipt uses existing `sign_statement(..., "office")` domain
separation with exactly one HMAC-SHA256 secret or Ed25519 private PEM. Its signed
statement contains:

| Field | Meaning |
|:--|:--|
| `schema_version`, `kind`, `format` | Integer `1`, `office`, and `docx`/`xlsx`/`pptx` |
| `owner`, `asset_id`, `timestamp` | Nonempty UTF-8 identities and unsigned 32-bit UNIX epoch |
| `members` | Name-sorted records of every original member's name, byte size and SHA-256 |
| `inventory_sha256` | SHA-256 of canonical JSON `{"members": [...]}` |
| `original_content_types_b64` | Canonical Base64 of the exact original content-types bytes |

The newly added receipt is the only member excluded from the original inventory.
Verification restores the original content-types bytes for inventory comparison,
checks their signed digest, and requires the current stream to equal the precise
deterministic augmented version. All original member names, sizes and hashes
must match. Added, removed and modified parts are reported separately. Structural
damage to a marked main part can still be inspected using the receipt's claimed
format as a detection hint; this does not establish signature or content trust.

`extract_office` is blind: no original document or signing key is required to
recover the receipt. Raw recovered claims remain untrusted until verification
passes. Ed25519 can check embedded-key signature consistency without a key pin,
but `key_trusted` and `verification_passed` require a separately trusted full
public key. HMAC requires the shared secret, and every secret holder can issue
new attestations. Wrong keys and invalid signatures cannot pass verification.

```python
from aegismark.office import embed_office, extract_office, verify_office

marked = embed_office(
    "original.docx",
    secret=b"high-entropy-secret",
    owner="Publisher",
    asset_id="release-document",
)
receipt = extract_office(marked)["receipt"]
evidence = verify_office(marked, secret=b"high-entropy-secret")
assert evidence["verification_passed"]
```

Use `signing_key=private_pem` instead of `secret` for Ed25519, then
`verify_office(marked, public_key=trusted_public_pem)`. The same functions support
XLSX and PPTX. `make_minimal_docx`, `make_minimal_xlsx`, `make_minimal_pptx` and
`make_minimal_office` generate deterministic fixtures. The presentation includes
its slide, layout, master, theme and internal relationships.

Already marked packages are rejected on embedding to avoid silently replacing
provenance history. A complete removal of receipt and content-type evidence is
indistinguishable from an originally unsigned package. Office save operations
can rewrite member bytes and invalidate the binding. Existing OPC digital
signatures may be invalidated by the content-types change. This provenance
channel is not an Office digital signature, trusted timestamp or ownership ruling.

Limits are 64 MiB compressed, 128 MiB expanded, 32 MiB per member, 4,096 members
including provenance, 1 MiB content types and 2 MiB receipt. Identities are at most
1,024 UTF-8 bytes. Duplicate/case-aliased member names, traversal-shaped names,
symbolic links, DTD/entities and ambiguous content types are rejected. No ZIP
member is extracted to disk and no relationship target is opened or fetched.

## CLI, inspection and Studio

```bash
aegismark office embed --input original.docx --output marked.docx --owner "Publisher" --secret-file key.txt
aegismark office extract --input marked.docx
aegismark office verify --input marked.docx --secret-file key.txt
aegismark office embed --input original.pptx --output signed.pptx --owner "Publisher" --signing-key private.pem
aegismark office verify --input signed.pptx --public-key public.pem
aegismark inspect signed.pptx --public-key public.pem --c2pa-jsonld
```

CLI embedding protects input/key paths and writes output atomically. Blind
`extract` succeeds when a receipt is recoverable; `verify` succeeds only with
trusted matching content. Invalid inputs return 2, failed verification returns 1.
`AEGISMARK_SECRET` or `--secret-file` avoids putting a secret on the command line.

The universal inspector exposes ten modalities: image, SVG, WAV audio, PDF,
source/text, SBOM, bundle, DOCX, XLSX and PPTX. Office uses
`verification_scope: office-package-members`. JSON-LD retains the receipt, trust
states and `inventory_sha256` digest scope. It remains an AegisMark vocabulary
inspired by C2PA, not a C2PA/JUMBF manifest.

Studio's eighth bilingual tab supports all three formats, generated demos,
upload/download, blind extraction, exact member verification and optional PEM
keys. `/api/office/embed`, `/api/office/extract` and `/api/office/verify` accept
`office_b64` (optionally a Base64 data URI). Embedding accepts `owner`, `asset_id`,
`timestamp`, `secret` or `signing_key_pem`. Verification accepts `secret` or
`public_key_pem`. Demo requests set `demo: true` and `format`. Uploads are limited
to 8 MiB and remain in memory. Shared Studio limits and same-origin checks apply.

## Directory auditor

`audit_directory(root, secret=..., public_key=..., workers=4, excludes=(...))`
recursively snapshots sorted paths and uses 1–32 worker threads. It preserves
content-based modality detection, key trust and verification scope from the
inspector. Source is parsed, never executed. Input should remain quiescent during
inspection; this is not a filesystem snapshot or concurrent-writer transaction.

Reports contain relative POSIX paths, no timestamps, and no worker-dependent
values. Identical content at the same relative paths produces identical JSON,
HTML and Markdown with serial or parallel inspection. JSON includes per-file
raw inspection evidence, status counts, all-ten-modality coverage, verified
coverage and a compliance summary. HTML escapes untrusted text and embeds the
same JSON without external loads; Markdown escapes table separators and markup.

| Status | Interpretation |
|:--|:--|
| `verified` | Inspector passed under the row's stated verification scope |
| `tampered` | Detected provenance has inconsistent content, invalid structure or rejected signature; a wrong HMAC key can also cause rejection |
| `unsigned` | No usable watermark/attestation was detected with the supplied inspection parameters |
| `unverified` | Evidence lacks required key trust, or a key-dependent channel cannot be examined without its secret |
| `error` | Read, parser, size-limit or inspection error; not relabeled as unsigned |
| `unsupported` | Unsupported artifact format |
| `skipped` | Symbolic link/junction, special file or auxiliary audio receipt checked with its WAV |

Verified coverage is verified rows divided by supported rows; empty directories
report zero coverage. Unsupported/skipped rows remain visible but are outside
that denominator. `compliant` requires no unsigned, tampered, unverified or error
rows. Identity-only image/source or blind audio results retain their limited
scope; a verified row is not automatically an exact-content assertion.

SBOMs use document binding unless a separate inventory verification is performed.
Bundles check their own parent directory inventory. WAV sidecars are checked with
their audio and not counted as unsigned source. Symlinks and Windows reparse
points are never followed. `.git`, `.venv`, `venv`, `__pycache__`, `.pytest_cache`,
`.mypy_cache` and `.ruff_cache` directories are excluded by default. Repeated
`--exclude` globs are recorded in the report; `**/` also matches root-level paths.

```bash
aegismark audit-dir assets --secret-file key.txt --public-key public.pem --workers 4 --output audit.json
aegismark audit-dir assets --secret-file key.txt --format html --output audit.html
aegismark audit-dir assets --secret-file key.txt --format markdown --output audit.md
aegismark audit-dir assets --secret-file key.txt --exclude "drafts/**" --fail-on-tampered --fail-on-unsigned --fail-on-unverified
```

Reports go to stdout unless `--output` is provided; output-file runs also print
the JSON report. Error rows or invalid input return exit 2. Each enabled
`--fail-on-tampered`, `--fail-on-unsigned` or `--fail-on-unverified` flag returns
exit 1 for its respective status; otherwise auditing returns 0. Unknown formats
and skipped files do not trigger these flags. Review coverage before treating a
directory as fully attested. An output file inside the audit directory is
excluded from audit rows, but writing it can still alter a signed bundle's
inventory: keep reports outside signed input trees.
