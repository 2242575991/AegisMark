# AegisMark v0.7.0 local release verification

Verified on 2026-12-26 using repository `.venv`, Python 3.12.3 and Windows 11.
The release adds append-only PDF provenance, universal inspection and
C2PA-inspired JSON-LD without changing the four runtime dependency families.

## Required release gates

| Command using `.venv/Scripts/python.exe` | Observed result |
|:--|:--|
| `-m ruff check .` | Passed |
| `-m ruff format --check .` | Passed; 97 files |
| `-m mypy aegismark` | Passed; 43 source files |
| `-m pytest -q` | **915 passed**, no failures or skips; 273.54 seconds |
| `-m build` | Passed; v0.7.0 wheel and sdist |
| `-I scripts/smoke_wheel.py dist/aegismark-0.7.0-py3-none-any.whl` | Passed |

The [quality-gates JSON](verification/v0.7.0-quality-gates.json) records exit
codes, durations, interpreter/platform, source SHA-256 values, local Studio
verification and Pages evidence. Tests use a basetemp inside `.venv/release-tmp`.
Detailed logs and disposable validation PDFs remain ignored under
`build/wave9-quality/`. Build emits the existing setuptools warning about the
TOML license table and exits successfully.

## PDF and inspector evidence

- PDF tests change every byte of both HMAC-SHA256 and Ed25519 fixtures and require
  rejection, covering original content and the complete appended revision.
  Tests also exercise altered identity/digest fields, forged/malformed receipts,
  noncanonical signature encoding, wrong/missing/pinned keys, stripping,
  truncation, appended bytes, nested revisions and resource limits.
- COS tests cover classic xrefs, compressed/uncompressed xref streams, indirect
  references with comments, escaped names, legal integer/line-ending variants,
  literal/hex strings and retained document/encryption/ID references.
- An independent installed PyMuPDF 1.28.2 reader opened five generated document
  profiles: classic xrefs, xref streams, AES-256 encryption, encrypted xref
  streams and previous incremental revisions. All marked documents opened
  without repair and retained identical text, metadata and rendered page pixels.
  The [reader record](verification/v0.7.0-pdf-reader-checks.json) preserves these
  results. This reader was used only for independent validation and is absent
  from package imports, required tests and runtime dependencies.
- Inspector tests recover all seven modalities with misleading extensions,
  exercise absent/wrong/pinned keys, SBOM document versus file inventory scopes,
  modified/added/missing bundle files, existing Ed25519 artifact receipts,
  exact PCM sidecars and source that must never execute.
- JSON-LD checks retain raw receipts and verification states, map issuer/asset,
  typed timestamps, scoped digests and signature fields, and tolerate malformed
  untrusted claims without promoting them to verified evidence. The export uses
  an AegisMark vocabulary and does not claim C2PA/JUMBF compliance.

## Studio, dashboard and Pages

Real loopback HTTP tests cover PDF demo/uploads, HMAC/Ed25519 keys, blind
extraction, exact verification, modified/stripped documents, field validation
and the seventh bilingual tab. The zero-dependency Node DOM/API regression
also passed PDF demo/verification and wrong-key rejection alongside existing
audio controls and bilingual behavior. Its loopback server was stopped.
This was a modeled DOM/API check, not a rendered-browser visual inspection.

Regenerated live evidence records **12/12 PDF expectations**, **7/7 inspector
verifications** and **7/7 preserved JSON-LD receipt/trust states**. PDF expectations
include intended rejection of altered, stripped, appended and wrong-key inputs.
The existing image result remains 57/60, with 9/9 rotation-aware recovery; those
failures remain visible. Existing audio and bundle expectations remain 12/12 and
8/8. The refreshed offline dashboard is 1,514,793 bytes with PDF and inspector
tables. Disposable document fixtures and private keys are not persisted in it.

`scripts/build_pages_site.py --output-dir _site` rebuilt the bilingual portal,
dashboard copy, `.nojekyll` and SHA-256 site manifest. Pages tests check commands,
actual failed/successful measurements, explicit `n/a` for missing evidence and
absence of external resource loads. `_site/` remains ignored and unpublished.

## Distribution and local delivery

The [package-inspection JSON](verification/v0.7.0-package-inspection.json)
confirms required PDF/inspector modules, packaged Studio HTML and `py.typed`,
new source tests/protocol guide, the unchanged runtime requirements and absence
of keys, caches or temporary artifacts. The isolated `-I` smoke test imports
every AegisMark module directly from the built wheel, checks package metadata,
exercises all seven modalities and JSON-LD, both PDF signing modes and tamper
rejection. Installed dependency packages are reused; the editable checkout is
not used for AegisMark imports.

The source manifest explicitly includes release/Pages scripts and tests. Release
records are included by the final packaging refresh. Local artifacts are
`dist/aegismark-0.7.0-py3-none-any.whl` and `dist/aegismark-0.7.0.tar.gz`.
Delivery is a clean local commit on `main` with the requested author. No push,
git tag or publication is performed.

See [PDF_INSPECT.md](PDF_INSPECT.md) for protocol, capacity, trust and certification
limits. Original-byte preservation does not guarantee existing PDF certification
policies permit incremental edits; absent and completely stripped provenance
cannot be distinguished from remaining bytes alone.
