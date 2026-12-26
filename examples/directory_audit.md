# AegisMark directory audit

Version: 0.8.0. Files: 11; supported: 10; verified coverage: 100.00%.

verified: 10 | tampered: 0 | unsigned: 0 | unverified: 0 | error: 0 | unsupported: 0 | skipped: 1

Verification scope is reported per file; identity-only evidence does not assert exact content integrity.

| Path | Modality | Status | Verification scope | Reason |
|:--|:--|:--|:--|:--|
| audio.bin | audio | verified | exact-pcm |  |
| audio.bin.aegismark.json | n/a | skipped | n/a | auxiliary audio receipt checked with its WAV artifact |
| bundle.bin | bundle | verified | bundle-inventory |  |
| document.bin | pdf | verified | exact-pdf-bytes |  |
| docx.bin | docx | verified | office-package-members |  |
| image.bin | image | verified | watermark-identity |  |
| pptx.bin | pptx | verified | office-package-members |  |
| sbom.bin | sbom | verified | sbom-document |  |
| source.bin | source | verified | watermark-identity |  |
| vector.bin | svg | verified | svg-artwork |  |
| xlsx.bin | xlsx | verified | office-package-members |  |
