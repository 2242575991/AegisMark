# Protocol and algorithms / 协议与算法

Version 1 is an application format built from established components. No new cryptographic primitive or theoretical watermarking guarantee is claimed. The original contributions are the integrated implementation, explicit evidence API, bounded crop registration, distinct robust/fragile profiles and reproducible multimodal evaluation.

## Authenticated 21-byte provenance

All integers use network byte order. A frame is exactly 21 bytes:

| Byte offset | Length | Field |
|--:|--:|:--|
| 0 | 2 | ASCII `AM` |
| 2 | 1 | Version `0x01` |
| 3 | 4 | Unsigned UNIX epoch seconds |
| 7 | 4 | SHA-256(owner UTF-8) prefix |
| 11 | 4 | SHA-256(asset name UTF-8) prefix, or random ID |
| 15 | 6 | HMAC-SHA256(authentication key, preceding 15 bytes) prefix |

Verification checks length and uses `hmac.compare_digest` before accepting fields. The epoch ranges from zero through 2³²−1. Four-byte IDs require a trusted full-hash/name registry for collision handling. A name identifies what the issuer asserted; it is not independently established identity.

HKDF uses SHA-256, fixed public salt `AegisMark/HKDF/v1`, and separate info labels for payload authentication, pilots, permutations and tamper authentication. The RFC 5869 extract/expand construction separates keys; it does not stretch a weak password. Carrier indices are ordered by keyed HMAC scores over their 64-bit indices. No NumPy/random PRNG is used for security-sensitive placement. Key-dependent placement is not a promise of invisible or undiscoverable coefficient locations. [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) and [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) specify the established components.

## Extended Hamming and interleaving

The SEC-DED code is **Hamming(8,4)**, not ordinary Hamming(7,4). Positions are one-based:

| Position | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|:--|:--|:--|:--|:--|:--|:--|:--|:--|
| Meaning | p1 | p2 | d0 | p4 | d1 | d2 | d3 | overall parity |

The three Hamming parity checks produce a syndrome in 0…7. Nonzero syndrome with odd overall parity corrects one bit. Zero syndrome with odd parity corrects the eighth bit. Nonzero syndrome with even parity rejects a detected two-bit error. Higher-order errors are not guaranteed to be detected; the final MAC remains mandatory.

Each encoded bit is repeated an odd number of times, then the stream is arranged in 16 rows and read by columns. Decoding reverses the interleaver and combines repeated votes. Image votes are weighted by distance from a QIM decision boundary; fully missing 16×16 crop blocks have zero weight. All 16 nibbles, every single-bit position and all pairs of errors for a reference word are tested.

The image repetition factor is the largest odd value ≤11 fitting the available carrier budget. Text/header frames use 3; the independent random-error stress tests use 31. There is no guarantee of recovering an arbitrary 15–25% error pattern. Report the repetition, distribution, seed and actual recovery when making an empirical claim.

## Blind image signal path

1. Load RGB/RGBA/L/LA, preserving dimensions and alpha. Compute `Y = .299 R + .587 G + .114 B` or use the grayscale channel.
2. Retain the largest complete 16×16 pixel block region. Orthonormal Haar LL is `(a+b+c+d)/2` for each 2×2 cell. Other Haar bands are unchanged.
3. Apply orthonormal type-II DCT to 8×8 LL blocks. Use zero-based coefficient positions `(1,2), (2,1), (2,2), (1,3)` as four scalar carriers. SciPy's [dctn documentation](https://docs.scipy.org/doc/scipy/reference/generated/scipy.fft.dctn.html) describes the transform and normalization.
4. Keyed carrier order disperses 96 pilot bits followed by repeated/interleaved SEC-DED payload bits. For bit `b`, coefficient `c`, spacing `Δ`, set:

   ```text
   q = 2 * round((c / Δ - b) / 2) + b
   c_marked = Δ * q
   ```

   Even lattice indices carry zero and odd indices carry one. Default Δ=28 in orthonormal DCT units.
5. Inverse DCT gives a changed LL band. Its difference contributes half as much to each pixel of the original 2×2 Haar cell. Add that luminance difference to all three RGB channels, preserving chrominance before clipping and rounding. Alpha is unchanged.
6. Reproject at most four times to compensate for quantization/clipping, checking blind extraction after each pass. Fail explicitly if verification does not converge. This profile may not work on every severely clipped or flat carrier.

Extraction recomputes only the received image's LL/DCT and reads `round(c/Δ) mod 2`. Confidence is `max(0, 1−2*abs(c/Δ−round(c/Δ)))`. There is no original-image subtraction, host-coefficient storage, or metadata side channel.

There are `4 * floor(W/16) * floor(H/16)` coefficient slots. One 21-byte Hamming payload takes 336 bits before repetition. Thus capacity requires `96 + 336*r` slots; a 512×512 image selects r=11 and uses 3792 of 4096 slots.

## Crop registration and statistics

The first hypothesis uses the received geometry. The bounded search additionally tries nearby enclosing multiples of 16/64/128/256/512, within 25% growth in each dimension. Placements are centered, aligned to the start, or aligned to the end of each axis. An explicit reference-size hint permits up to 50% growth and provides no original pixels. This handles the benchmark's real center/edge crops; it is not arbitrary geometric registration.

For each hypothesis, only fully observed 16×16 blocks contribute. Let n be the number of observed pilot bits and k their matches to the separately generated keyed pilot. Compute exactly before float conversion:

```text
p = sum(comb(n, j), j=k..n) / 2**n
p_corrected = min(1, H * p)
```

H counts every planned geometric hypothesis, including those skipped after early success. When `allow_rotation=True` is requested, H additionally sums across exact `90°/180°/270°` transposes, horizontal flip, and all configured small-angle inverse rotations (both same-canvas and parity-aligned unexpanded canvases), recording `recovered_transform`. The Bonferroni adjustment does not require independence between hypotheses. The binomial null **does** assume independent fair pilot observations. Real image correlations can violate it. Detection requires both payload authentication and `p_corrected < 1e-6`; this conditional test is not an empirical certification of a population error rate or a probability of true authorship. Code/text have no independent pilot and therefore return `p_value: null`.

## Independent semi-fragile block channel

TamperGuard partitions the entire canvas into balanced blocks close to 32×32 pixels. Each block has sixteen 4×4-grid cell means from luminance after clearing the two low pixel bits. Means are quantized in steps of four intensity units. A packet contains a shared per-image four-byte random nonce, sixteen feature bytes and a six-byte HMAC over dimensions, coordinates, block size and packet body. Bits are repeated three times when capacity allows, otherwise once, in keyed LSB positions (blue for RGB, luminance for grayscale). Alpha is excluded.

Detection verifies the packet, compares stored and current features with tolerance one, and rejects nonce outliers. Connected block components become bounding boxes; mask coverage determines the area ratio. This is feature authentication, not full pixel authentication: small shifts can pass and mean-preserving changes can be missed. Lossy recompression destroys packet bits. All pixels, including nondivisible edges, belong to authenticated blocks.

## Python and document channels

Python safe string tokens are evaluated with `ast.literal_eval`; strings are respelled using escaped single/double quotes to encode zero/one. f-strings and bytes are excluded. The full payload needs 336 eligible literals. An additional base64url header stores a triply repeated ECC frame. It is placed after shebang/encoding lines. Mandatory `ast.dump(ast.parse(...), include_attributes=False)` equality and `compile()` validation gate every output. The SDK never imports or executes supplied source. Line tables, introspection, formatting, comment tools and type-checker directives are not an execution-equivalence guarantee.

Markdown uses U+200B/U+200C/U+200D/U+FEFF as a two-bit alphabet. An eight-symbol sync prefix precedes 504 encoded symbols. At least three complete frames are spread over word boundaries; longer documents receive paragraph-local frames. Each frame authenticates the same provenance payload, not the visible document. Truncation succeeds only if one complete frame remains. Zero-width sanitization or existing shaping characters can remove/interfere with the channel; source text is never normalized on embedding.

## Ed25519 receipt protocol (v0.3.0)

`cryptography` supplies Ed25519 key generation, signing and verification. Private keys use unencrypted PKCS8 PEM; public keys use SubjectPublicKeyInfo PEM. The display fingerprint is the first eight lowercase hex characters of SHA-256 over public SPKI DER. Verification compares full SPKI DER against a supplied trusted key, never just the fingerprint.

A receipt contains `schema_version: 1`, `modality`, `owner`, `owner_id`, `asset_id`, `timestamp_utc`, `artifact_sha256`, `watermark_payload_hex`, `public_key_fingerprint`, `public_key_pem`, and `ed25519_signature_b64`. Excluding the signature field, serialize sorted JSON using `separators=(",", ":")`, `ensure_ascii=False`, `allow_nan=False`, UTF-8, then sign `b"AEGISMARK-ED25519-RECEIPT-V1\x00" + canonical_json`. The signature is standard Base64. IDs and UTC timestamp must agree with the embedded payload fields. Artifact signing requires an already authenticated watermark and a matching owner; verification can additionally re-extract that exact payload with the embedding secret.

Repository signatures use a receipt with modality `repository` and a fresh authenticated repository-level payload, with the asset prefix (or `repository`) as asset name. Batch media directory signatures (`image-batch-embed --signing-key`) analogously use modality `media_batch` over `media_provenance_manifest.json` (which records per-image PSNR, SSIM, and before/after SHA-256 digests under domain-separated `media-manifest/v1` HMAC). Its artifact digest is SHA-256 of canonical manifest JSON including the existing HMAC block, excluding only `ed25519_attestation`. The manifest contains an `artifacts` index of all copied regular files and their exact release hashes; the Python/Markdown `files` entries retain the existing watermark and AST metadata. HMAC covers manifest fields excluding `authentication` and `ed25519_attestation`. Public-only verification authenticates the manifest and compares its complete artifact index. Dual verification requires both authentication methods and exact integrity. Secret-only checks continue to report recoverable provenance after incidental edits.

An embedded public key proves signature consistency only. Establish issuer identity by distributing/pinning a full public key independently. The short IDs/fingerprint and issuer-declared timestamp do not establish identity, trusted time, or legal ownership. Signatures bind the released bytes; they do not improve the watermark's signal robustness.

## Studio measurement semantics

Studio HTTP uses `ThreadingHTTPServer` and JSON/Base64 in-memory inputs. Image embedding returns SDK PSNR/SSIM and the existing 20× luminance residual. Extraction reports raw coded-bit BER against a caller-supplied authenticated payload, or against the re-encoded recovered authenticated payload when no reference is supplied. `ber_reference` states which comparison was used; BER is null when neither reference nor authenticated recovery exists. Cropped geometric erasures are excluded and `coverage` is reported separately. Neither residual nor BER uses original pixels for blind recovery. The tamper demo changes an aligned rectangle, then computes the actual SDK mask and red overlay. API demos call the same code paths as uploads.
