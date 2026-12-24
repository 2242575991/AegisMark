# Threat model and evidence semantics

AegisMark supplies authenticated **issuer assertions** in several carriers. Integrators must keep provenance, content integrity, statistical detection and legal authorship separate.

## What the APIs establish

- A successful HMAC check establishes that a payload is consistent with the shared verification/issuance key. Every verifier with that key can also issue payloads. There is no public verification key, nonrepudiation or third-party identity enrollment.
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
