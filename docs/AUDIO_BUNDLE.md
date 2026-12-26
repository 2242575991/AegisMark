# WAV audio and unified provenance bundles (v0.6.0)

The audio and bundle SDKs reuse the existing crypto/ECC modules. They add no
runtime dependency: PCM parsing uses stdlib `wave`, transforms use NumPy, and
Ed25519 uses the existing `cryptography` package.

## Audio CLI

```bash
aegismark audio embed --input input.wav --output marked.wav --owner "Publisher" --secret-file key.txt --asset-id recording-01 --timestamp 1700000000
aegismark audio extract --input marked.wav --secret-file key.txt
aegismark audio verify --input marked.wav --secret-file key.txt
```

The default receipt is `marked.wav.aegismark.json`. Verification automatically
uses an adjacent receipt; `--receipt proof.json` selects another one. Without a
receipt, verification reports `verification_scope: provenance` and
`content_matches: null`. With one, it reports `verification_scope: exact-pcm`.
Successful extraction alone never asserts exact audio integrity.

For Ed25519, add `--signing-key private.pem` at embed time and `--public-key
public.pem` when extracting/verifying. Generate keys with `aegismark keygen`.
The spreading secret is still required: public-key authentication does not
publish the keyed carrier layout. No embedded/self-selected public key is trusted.
HMAC uses `--secret`, `--secret-file` or `AEGISMARK_SECRET`. Use high-entropy
keys; the existing HKDF separates domains and does not stretch passwords.

All commands emit JSON. Exit status is 0 for success, 1 for absent/invalid
evidence, and 2 for input/profile/I/O errors. CLI embedding preserves the source
and refuses outputs that alias source/key/receipt paths.

## Audio protocol and capacity

| Property | v1 contract |
|:--|:--|
| Container | Uncompressed WAV, signed 16-bit little-endian PCM, mono or stereo |
| Rates | 8,000–192,000 Hz; no resampling during embedding |
| Maximum WAV | SDK 32 MiB; Studio upload 8 MiB, JSON request 16 MiB |
| Transform | Non-overlapping 1024-sample real FFT frames |
| Carriers | 16 groups × 16 keyed mid-band bins, bipolar spread projection |
| Strength | 0.02–0.6; default 0.18; match it on extraction |
| Packet | 89 bytes: `AW`, version, algorithm, existing 21-byte provenance, 64-byte authentication area |
| Authentication | Full 32-byte HMAC-SHA256 plus 32 zero bytes, or 64-byte Ed25519 |
| ECC | Existing Hamming(8,4), repetition 3, depth-16 interleaving, weighted votes |
| Minimum samples | 273408 per channel, about 6.2 s at 44.1 kHz; 34.2 s at 8 kHz |
| Output | Same rate, channels and sample count; unmodified tail after carriers |

The packet signature binds the version, algorithm, compact payload, rate,
channel count, sample count and strength. Scale is estimated from unmodified
frequency bins; gentle common amplitude changes preserve the QIM lattice.
Both channels contribute weighted decisions for stereo. Frames with near-silent
channels (RMS below 4 PCM units), insufficient capacity and clipping are rejected
before an embedding result is returned. PCM quantization is checked by extracting
the finished waveform. Explicit asset ID and timestamp make output deterministic.
SNR is measured against the input PCM; identical quantized samples use a finite
300 dB ceiling so the JSON report remains standards compliant.

Receipts use the existing domain-separated structured-statement signatures and
bind the full owner, packet, PCM SHA-256, rate, channel/sample counts and strength.
PCM hashes exclude RIFF metadata; re-containerization with unchanged PCM passes
the receipt. Bundle hashes cover complete WAV file bytes, including RIFF chunks.

Measured synthetic test noise survives ±10% amplitude scaling and seeded
additive noise with sigma 5/15 PCM units. The dashboard records actual results
and SNR for its stated fixture. These are controlled regression cases, not a
speech/music corpus, a listening test, or a guarantee of inaudibility. Cropping,
time shifts, resampling, lossy codecs, substantial edits, or silent sections can
erase the watermark. Surviving robust identifiers can be copied; exact signed
receipts/bundles are needed to bind content to the issuer's assertion.

## Audio SDK and Studio

```python
from pathlib import Path
from aegismark.audio import audio_capacity, embed_audio, extract_audio, verify_audio

print(audio_capacity("input.wav"))
embedded = embed_audio(
    "input.wav",
    b"high-entropy-key",
    "Publisher",
    "recording-01",
    1700000000,
    strength=0.18,
)
Path("marked.wav").write_bytes(embedded.wav_bytes)
print(embedded.snr_db)
print(extract_audio(embedded.wav_bytes, b"high-entropy-key").to_dict())
print(verify_audio(embedded.wav_bytes, b"high-entropy-key", embedded.receipt))
```

`aegismark studio --open-browser` exposes a sixth bilingual WAV tab. Upload WAV,
set audio strength, embed, play/download manually, and download/load receipt JSON.
The demo uses deterministic non-musical test noise and never autoplays.
Private signing keys are not requested by the UI; HMAC embedding is available
there, and Ed25519 files can be verified with a pasted trusted public PEM.

POST `/api/audio/embed`, `/api/audio/extract`, `/api/audio/verify` accept JSON
fields `audio_b64`, `secret`, `audio_strength` (default 0.18), with `owner` and
optional `asset_id` for embedding. Verification accepts `receipt` and optional
`public_key_pem`. Embed returns base64 WAV, receipt, SNR and verified evidence.
The loopback/same-origin policy and in-memory upload handling remain in force.

For an optional Node 18+ regression check from the checkout, start Studio and run
`node scripts/check_studio_ui.cjs http://127.0.0.1:8765`. It executes the actual UI
script against the live API using a small DOM model, checking language switching,
audio controls, embedding, exact receipts and wrong-key rejection. This is a
control-lifecycle check; it does not inspect browser rendering.

## Bundles

```bash
aegismark bundle create --input-dir assets --owner "Publisher" --signing-key private.pem
aegismark bundle verify --input-dir assets --public-key public.pem
# Symmetric alternative:
aegismark bundle create --input-dir assets --owner "Publisher" --secret-file key.txt
aegismark bundle verify --input-dir assets --secret-file key.txt
```

Default output is `assets/aegismark-bundle.json`; custom `--output`/`--manifest`
must be inside the input directory. Verify accepts `--manifest` for a custom
location. `--timestamp 1700000000` produces a deterministic signed manifest for
identical files and key. `--exclude '*.log'` adds a signed relative POSIX glob.

```python
from aegismark.bundle import create_bundle, verify_bundle

bundle = create_bundle(
    "assets", "Publisher", secret=b"high-entropy-key", timestamp=1700000000
)
result = verify_bundle("assets", bundle, secret=b"high-entropy-key")
assert result["verification_passed"]
```

The signature binds full owner, UTC timestamp, schema, policy, manifest path,
exclusions and sorted per-file path/SHA-256/byte-size/modality rows. Every included
regular file is hashed, including unknown binary assets. Classifications include
source, image, SVG, audio, document, CycloneDX and SPDX. PDF is an opaque document:
its entire bytes are attested, without parsing, modifying or injecting metadata.
Bundling an asset does not require it to contain an independent watermark, and
does not validate external SBOM component/dependency claims.

Policy `aegismark-release-v1` excludes VCS directories, environments, caches,
`node_modules`, `build`, `dist`, `*.egg-info`, `.secrets`, `.env*`, `*.pem`, `*.key`,
`*.pyc`, and `private-key.txt`. The exact manifest path is excluded separately
to avoid self-reference. Custom exclusions are signed. The CLI additionally
excludes any specified key file inside the input directory, even when its suffix
is unusual. SDK callers should keep key material outside their asset tree or
explicitly exclude it. A bundle proves integrity only for this declared scope.

Symlinks/junctions and non-portable paths are rejected. Existing ordinary assets
cannot be overwritten by a manifest. Authentication and key pinning happen before
verification scans the directory; untrusted manifest paths never drive reads.
Fresh inventories report `modified_files`, `missing_files` and `added_files`.
Ed25519 without a trusted full public key can report signature consistency but
always fails trusted verification. HMAC holders can all issue attestations.
These signatures bind an issuer's claim to content, not legal ownership.
