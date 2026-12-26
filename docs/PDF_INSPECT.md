# PDF provenance and universal inspection — v0.7.0

Version 0.8.0 also adds DOCX/XLSX/PPTX, expanding inspection to ten modalities,
and parallel directory audits. See [OFFICE_AUDIT.md](OFFICE_AUDIT.md) for the
current Office protocol and audit status/exit-code contracts. The PDF protocol
and seven original modality scopes below continue to apply.

`aegismark.pdf` uses only Python's standard library and the existing AegisMark
signature implementation. Runtime requirements remain NumPy, SciPy, Pillow and
cryptography. No PDF parser, renderer or JSON-LD network service is required.

## Append-only PDF protocol

`make_minimal_pdf(text)` deterministically creates a one-page PDF 1.4 with a
Helvetica content stream and correct lengths and object/xref offsets. This
fixture helper accepts printable ASCII; embedding has no document-text encoding
restriction because it never reads or rewrites page streams.

```python
from aegismark.pdf import embed_pdf, extract_pdf, make_minimal_pdf, verify_pdf

original = make_minimal_pdf("Original document")
marked = embed_pdf(original, "demo-secret", "Publisher", "asset-1", 1700000000)
assert marked.startswith(original)
assert verify_pdf(marked, "demo-secret")["verification_passed"]
receipt = extract_pdf(marked)["receipt"]  # untrusted until key verification
```

The complete original PDF is the byte prefix of the output. The appended region
begins with `%AEGISMARK-PROVENANCE-V1`; canonical UTF-8 JSON is Base64-encoded into
96-character PDF comment lines, followed by `%AEGISMARK-END-PROVENANCE-V1` and an
incremental cross-reference revision. Classic xrefs use an object-zero free
entry. Xref streams add a single self-indexed stream object. `/Prev` links the
previous xref. `/Root`, `/Info`, `/Encrypt` and `/ID` references/values are retained.
Page trees, compressed streams and encrypted content are untouched. Hybrid
references remain reachable through the previous trailer.

The signed `statement` contains exactly `schema_version=1`, `kind="pdf"`, `owner`,
`asset_id`, unsigned 32-bit UNIX `timestamp`, `body_sha256` and `body_size`.
Default asset ID is the original SHA-256. Owner and asset are nonempty strings
of at most 1024 UTF-8 bytes. Files, including the appended revision, are capped
at 64 MiB. An explicit timestamp makes HMAC/Ed25519 output reproducible for a
fixed key, identity and input. The timestamp is an issuer assertion.

Signing uses `sign_statement(..., "pdf")`: exactly one HMAC secret or Ed25519
private PEM. The existing domain-separated protocol signs the canonical envelope
including algorithm and embedded Ed25519 public key. Full HMAC-SHA256 tags are
used. Ed25519 verification requires the caller to pin the entire trusted key;
an embedded key establishes signature consistency only.

Verification requires a trusted signature, matching original length/digest,
canonical signature Base64 and exact equality with the reconstructed incremental
revision. This rejects byte changes in the original content, signature, comments,
whitespace, xref and final footer, as well as truncation and appended bytes.
Tests change each byte of both HMAC and Ed25519 fixtures. Re-embedding creates a
new revision that binds the complete preceding file, including earlier receipts.

The reader scans trailer COS objects, not a complete document object graph. It
supports classic and stream xrefs, escaped names, strings, arrays, dictionaries,
comments and indirect references, and rejects malformed/unsupported trailers.
It is not a full PDF conformance validator, XMP editor or PDF digital signature
implementation. It does not evaluate document scripts. Viewer behavior and
original PDF certification/DocMDP policies must be evaluated separately; an
append-only edit can be disallowed by an existing certification policy.

Optimizers, print-to-PDF and metadata sanitizers may remove the mark. Verification
of a completely stripped mark fails just as verification of an unmarked PDF does:
their histories cannot be distinguished from the remaining bytes alone. Pinning
a trusted key is essential; an arbitrary third party can create its own mark.

The revision structure follows the incremental update and trailer sections of
the [Adobe PDF 1.7 reference, §§3.4.4–3.4.7](https://opensource.adobe.com/dc-acrobat-sdk-docs/pdfstandards/pdfreference1.7old.pdf)
and the [PDF Association syntax reference](https://pdf-issues.pdfa.org/32000-2-2020/clause07.html).

## Inspector and JSON-LD contracts

`inspect_artifact(path, secret=None, public_key=None, ...)` detects formats by
magic bytes or parsed JSON/XML/source structure. It never trusts extensions or
imports/executes the inspected source. XML DTD/entity declarations are rejected;
unsupported binary artifacts raise a clear input error. JSON-LD generation is
deterministic for a report and requires no network access.

| Modality | Detection | Verification scope |
|:--|:--|:--|
| Image | PNG/JPEG magic | Authenticated blind identity; exact bytes with a supplied Ed25519 artifact receipt |
| SVG | SVG XML root, including namespaces | Normalized artwork binding with metadata; identity only for coordinate-only recovery |
| WAV | RIFF and WAVE magic | Blind identity; exact PCM with a supplied or adjacent `.aegismark.json` receipt |
| PDF | `%PDF-` header | Exact original bytes and complete provenance revision |
| Source/text | Python syntax/header, UTF-8 text or ordinary JSON | Authenticated Python/zero-width identity; optional exact artifact receipt |
| SBOM | CycloneDX/SPDX JSON structure | Signed SBOM document; `--input-dir` additionally checks the complete file inventory |
| Bundle | `statement.kind="aegismark-bundle"` | Signed inventory and actual files; root defaults to manifest parent, overridden by `--input-dir` |

Human output includes modality, format, SHA-256, scope and trust state. `--json`
returns the full report. `--c2pa-jsonld` exports JSON-LD 1.1 with an inline context,
Schema.org/PROV identity and timestamps, typed AegisMark digest/signature claims,
the unmodified raw receipt (`@json`) and the original verification states.
The artifact ID is `urn:sha256:<whole-file digest>`. The signed content digest
has a separate scope, such as `body_sha256` or `pcm_sha256`. Unverified claims
stay unverified; neither export nor an embedded key establishes trusted identity.
This is an AegisMark vocabulary inspired by provenance assertions, **not a
C2PA/JUMBF manifest, C2PA validator, interoperability certification or legal
ownership proof**.

CLI exit codes are 0 for verified evidence, 1 for absent/untrusted/changed evidence
and 2 for input errors. Keyless `pdf extract` returns 0 for a parsed receipt while
keeping `verification_passed=false`. Other CLI verification requires trust.

## Local Studio, dashboard and Pages

Studio adds the seventh bilingual PDF tab and `/api/pdf/embed`, `/api/pdf/extract`
and `/api/pdf/verify`. Uploads are Base64 PDF bytes capped at 8 MiB, processed only
in memory. HMAC uses `secret`; API Ed25519 embedding uses `signing_key_pem` with
an empty/absent secret and verification pins `public_key_pem`. Private keys are
never returned. PDF downloads are links; uploaded PDFs are not embedded in an
active iframe/object viewer. Existing loopback, origin and request limits apply.

Live benchmark records contain both authentication modes across unchanged,
body-edited, trailer-edited, stripped, appended and wrong-key PDFs, plus inspection
and JSON-LD checks across all seven modalities. Negative controls are expected
rejections, not successful recoveries. Temporary fixtures are removed. The offline
dashboard and Pages portal display those measured results; legacy records show
`n/a` for absent evidence. Static Pages do not run watermark operations.
