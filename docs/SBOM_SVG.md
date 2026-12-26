# SBOM attestation and SVG provenance (v0.5.0)

## Repository SBOMs

Generate a source-file inventory without importing or executing repository code:

```powershell
aegismark sbom generate --input-dir release --output source.cdx.json --format cyclonedx --name example --component-version 1.2.3 --timestamp 1700000000
aegismark sbom generate --input-dir release --output source.spdx.json --format spdx --name example --component-version 1.2.3 --timestamp 1700000000
aegismark sbom attest --input-dir release --input source.cdx.json --output signed.cdx.json --issuer "Example Publisher" --signing-key issuer.pem --artifact art/marked.svg --timestamp 1700000000
aegismark sbom verify --input-dir release --input signed.cdx.json --public-key issuer-public.pem
```

Use `aegismark keygen --private-key issuer.pem --public-key issuer-public.pem`
to generate an Ed25519 pair. HMAC-SHA256 is also supported: replace the signing
and verification key arguments with `--secret-file key.txt` or provide
`AEGISMARK_SECRET`. Secrets and private keys are never serialized into the SBOM.
Public verification requires the full independently trusted Ed25519 public key;
an embedded key alone never passes verification.

The formats are [CycloneDX 1.5 JSON](https://github.com/CycloneDX/specification/blob/1.5/schema/bom-1.5.schema.json)
and [SPDX 2.3 JSON](https://github.com/spdx/spdx-spec/blob/v2.3/schemas/spdx-schema.json).
CycloneDX stores `aegismark:attestation` in a standard `properties` name/value
entry; SPDX uses an `OTHER` annotation whose comment begins with
`aegismark:attestation:`. Unsupported top-level extension fields are not added.
The [schema validation record](verification/v0.5.0-sbom-schemas.json) records the
official schema digests and checks of unsigned, HMAC and Ed25519 examples.
Schema validation was a development check; the SDK adds no schema dependency.

`attest` also augments existing documents in these two versions, retaining their
packages, component versions, dependencies and third-party properties/annotations.
Its signed statement binds the complete canonical SBOM digest, full issuer string,
UTC timestamp, sorted relative file paths, SHA-256 and byte lengths, exclusions,
and explicitly declared watermarked-artifact digests. Existing local file entries
must match the scanned files before signing. `--artifact` is an issuer declaration
binding exact bytes, not an assertion that a watermark was successfully extracted.

This generator inventories source files and one named application/package; it
does not resolve transitive dependencies, discover installed packages, infer
versions from ranges, or determine licenses. Version defaults to `NOASSERTION`.
Augment a dependency-resolver SBOM to retain a fuller dependency graph.

With explicit timestamp/name/version and identical files, generated and attested
JSON is reproducible, including signatures. JSON whitespace and key order may
change without invalidating verification; component versions, hashes and file
lists are authenticated. Actual removed, changed and added repository files fail
verification and are listed separately. Files outside the supplied root are never
loaded from attested path strings. Symlinks and Windows junctions are rejected.
Unreadable scan directories cause failure.

Default scan omissions: VCS directories, virtual environments, `node_modules`,
Python/tool caches, `build`, `dist`, `.secrets`, `.egg-info`, `.env`, and files
ending in `.key`, `.pem`, or `.pyc`. Additional `--exclude GLOB` values are signed.
These are intentional coverage limits. The CLI automatically excludes its SBOM
input/output and explicit key-file paths when those reside inside the root.
Keep release inputs immutable during scanning; this is a filesystem snapshot
inventory, not an atomic filesystem transaction.

## SVG metadata and decimal coordinates

```powershell
aegismark svg embed --input art.svg --output marked.svg --owner "Example Publisher" --asset-id diagram-1 --secret-file key.txt --timestamp 1700000000
aegismark svg embed --input art.svg --output structural.svg --owner "Example Publisher" --asset-id diagram-1 --secret-file key.txt --structural
aegismark svg extract --input structural.svg --secret-file key.txt
aegismark svg verify --input structural.svg --secret-file key.txt
```

The SDK exports `embed_svg`, `extract_svg`, `verify_svg` and `svg_capacity` from
`aegismark.vector`. Metadata is a non-rendering SVG `<metadata>` element containing
RDF and a JSON provenance statement. A domain-separated full 256-bit HMAC binds
the issuer, authenticated 21-byte payload and normalized artwork SHA-256. The
payload carries its timestamp and compact owner/asset identifiers. Whitespace
between XML elements and attribute order are normalized; visible text and text
tails are bound. Foreign metadata is retained during embedding.

`--structural` additionally encodes the same compact payload in the parity of
168 scalar coordinates at six decimal places. Eligible attributes are path `d`,
polygon `points`, and rect `x/y/width/height`. Arc radii, angles and boolean flags
are untouched. Unit-bearing lengths, geometry inside definitions/clipping/masks,
and coordinates outside ±10^9 are not carriers. The largest scalar perturbation
is 1.5×10⁻⁶ SVG user units; large transforms can amplify it. Small artwork can use
metadata alone; requesting a structural channel with insufficient capacity fails
explicitly before writing output.

XML indentation, namespace-prefix changes, attribute reordering and removal of
metadata preserve the structural payload. Coordinate rounding/optimization,
rescaling, path conversion, carrier reordering and artwork edits may destroy it;
there is no geometry-normalization or deliberate-removal guarantee. Structural
recovery uses the existing compact 48-bit HMAC payload, with the same identifier
collision and shared-key trust limitations as other compact watermark channels.

The result separates `authenticated` from `content_matches`. Metadata gives a
normalized artwork binding; stripped metadata gives `content_matches: null` even
when the structural identifiers authenticate. `verification_passed` accepts an
authenticated structural identifier without asserting artwork integrity. Use a
trusted SBOM or release receipt for exact-byte integrity. Metadata with an invalid
signature never silently falls back to a structural result. `svg extract` reports
authenticated identifiers; `svg verify` additionally rejects an artwork digest
mismatch when metadata is present.

CLI exit codes remain 0 for success, 1 for absent/tampered evidence, and 2 for
invalid input. DTDs/entities, malformed XML, non-SVG roots and SVG input exceeding
256 KiB are rejected. SVG uploads are displayed as inert source text in Studio,
never injected as executable markup. The local Studio exposes
`/api/svg/embed`, `/api/svg/extract`, and `/api/svg/verify`, plus a fifth bilingual
SVG tab and an optional coordinate checkbox. The offline audit includes five
live SVG cases; these are separate from its 60 image measurements.
