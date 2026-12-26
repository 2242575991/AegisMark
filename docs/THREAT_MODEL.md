# Threat model and evidence semantics

AegisMark supplies authenticated **issuer assertions** in several carriers. Integrators must keep provenance, content integrity, statistical detection and legal authorship separate.

## What the APIs establish

- A successful HMAC check establishes that a payload is consistent with the shared verification/issuance key. Every verifier with that key can also issue payloads. This shared-key channel alone supplies no public verification key or third-party identity enrollment.
- Ed25519 receipts and signed manifests bind exact artifact/release SHA-256 to a signed watermark assertion. A separately pinned full public key enables verification without the embedding secret. An embedded public key proves signature consistency only; publisher enrollment and trusted timestamps remain external.
- The robust image channel identifies a surviving payload after some incidental signal changes. It does not bind the complete current image to the issuer's original pixel bytes.
- TamperGuard authenticates stored coarse features, coordinates, dimensions and an image nonce. It localizes feature changes and missing/invalid block packets at block resolution.
- Python transformations preserve parsed execution structure and literal values, with mandatory AST/compile checks. No arbitrary source is run by the library or CLI.
- Document and code payloads identify an assertion present in a carrier, not the full visible contents of that carrier.

## Assumptions and deployment

Use high-entropy keys, authenticated distribution, restricted access, key rotation and verifier request limits. HKDF separates functions but is not a password KDF. The compact 48-bit tag trades authentication margin for image capacity. Treat IDs as registry lookup hints and retain full asset hashes and release metadata in a separately trusted registry. Timestamp values are not independently trusted time.

Watermarks can be copied, removed or destroyed; authenticated payload replay/transplant to another carrier is outside the robust provenance channel's content-binding contract. Compromised keys permit valid issuance. TamperGuard nonce consistency rejects isolated foreign packets but does not make a completely copied image distinguishable from its source. Cropping, formatting and Unicode sanitization can remove evidence.

The separate pilot's exact binomial tail is conditional on independent fair bits. Natural-image structure and coefficient dependence can violate that model. Correcting the number of planned registration hypotheses controls that search's comparisons under the model; it does not calibrate an arbitrary deployment corpus. Report controls and corpus scope with results. A handful of negative tests cannot establish a <10⁻⁶ empirical false-positive rate.

## Known practical limits

| Situation | Result / intended response |
|:--|:--|
| Short Python file, header removed | Full structural payload may be absent; inspect `code_capacity()` |
| Formatter normalizes all quotes | Structural bits may disappear |
| Zero-width sanitization | Document channel disappears |
| Source introspects its own lines/source bytes | AST equivalence does not imply identical introspection |
| Markdown code blocks / shaping-sensitive Unicode | Invisible markers may affect copying, parsing or shaping; use opt-in handling |
| Flat/clipped or very small image | Lower redundancy, greater distortion or explicit embedding failure |
| Arbitrary rotation/resampling/crop offset | Bounded registration may fail |
| JPEG after TamperGuard | Many packets can fail; store protected images losslessly |
| Mean-preserving block edits | Coarse-feature authentication can miss them |
| Alpha-only changes | Alpha is deliberately excluded from both image channels |

Images and source files are untrusted input. The CLI performs local reads/writes only, with atomic replacement of output files. It makes no outbound requests during watermark operations. Respect Pillow's input-size protections and your deployment's file-size, memory and runtime limits. Embedding changes source formatting and inserts invisible document symbols: preserve original releases and license notices in your normal version-control workflow.

## v0.3.0 local Studio and CI

Studio binds to 127.0.0.1 and restricts Host/Origin, JSON bodies (16 MiB), image pixel counts (1,048,576), source bytes (256 KiB) and Markdown paragraphs (128). Requests operate in memory and do not execute uploaded Python. Image robustness transforms and the optional splice are deliberate demonstrations; TamperGuard still requires lossless storage. The prefilled secret is public. Source limits and same-origin checks reduce local input exposure; the service is intended for a single user's local demos.

Public-key repository verification requires both the signature and exact artifact index, including copied binary files. Dual verification also checks HMAC and recoverable watermarks. Secret-only checks retain their provenance-after-edits semantics and do not certify exact release integrity. User-supplied exclusions intentionally reduce the checked scope. CI must obtain its trust key from a publisher-controlled channel independent of the release checkout. Private signing keys are never needed by the verifier. The issue seeder performs no network I/O by default; only explicit `--apply` invokes authenticated `gh` to create issues and missing labels.

## v0.6.0 audio and bundle boundaries

Audio packets use full HMAC-SHA256 or Ed25519 plus the existing compact payload
and ECC. A pinned full public key is required for Ed25519 extraction; both modes
also require the spreading secret. Blind extraction authenticates an identifier,
not the entire signal. Exact-PCM receipts bind sample bytes and format while
allowing RIFF metadata changes. A complete WAV file hash in a bundle additionally
binds the container. Mild noise/scaling can preserve a watermark while failing
the exact receipt. Cropping, resampling, time shifts, codec loss or significant
signal edits are outside the robustness contract. SNR is not a perceptual test.

Bundles sign every included regular file and the declared exclusion policy.
Verification authenticates/pins the manifest before scanning; modified, missing
or added included assets fail verification. Standard key/build/VCS exclusions
remain outside its scope. Scan a quiescent release directory and keep SDK signing
keys outside the asset tree or explicitly excluded. PDF is attested as opaque
bytes; its metadata is not parsed or modified. A signer attests a provenance
claim, without proving legal ownership or third-party SBOM assertions.

## v0.5.0 SBOM and SVG boundaries

SBOM statements bind both canonical document content and the scanned file set.
Generation inventories files and a named application/package; dependency resolution
and license inference remain external. An explicitly declared watermarked artifact
is an issuer assertion about exact bytes, not a successful-extraction certificate.
Exclusions reduce coverage and are signed. The CLI omits its own SBOM and key paths.
Default key/cache/build omissions and filesystem snapshot limitations are documented
in [SBOM/SVG usage](SBOM_SVG.md). Verification requires the supplied HMAC secret or
an independently trusted Ed25519 public key; an embedded key alone is insufficient.

SVG metadata uses a full 256-bit HMAC and normalized artwork digest. Coordinate
recovery uses the existing compact 48-bit authenticated identifier, with no artwork
integrity claim when metadata is missing (`content_matches: null`). XML formatting
and metadata removal are covered, while geometry changes, precision reduction and
carrier reordering may erase structural evidence. Coordinate perturbations are
bounded in SVG user units, so transforms can magnify them. DTDs/entities are
rejected, and Studio displays uploaded SVG as inert text without executing markup.

The expanded 60-case image benchmark records failures alongside successes. Its
rotation cases compare ordinary extraction with a fixed bounded search, without
using the true angle as a hint. Measured recovery on three synthetic fixtures
does not establish general geometric or adversarial robustness.
