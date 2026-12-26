"""Exact-byte PDF receipts, real xref structures and fail-closed trust checks."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import zlib
from pathlib import Path

import pytest

from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.pdf import embed_pdf, extract_pdf, make_minimal_pdf, verify_pdf
from aegismark.pdf.pdf_watermark import _revision, _trailer

KEY = "pdf-test-secret"
EPOCH = 1_700_000_000


def xref_stream_pdf(compressed: bool = False) -> bytes:
    """Build a valid xref-stream variant with no third-party PDF writer."""
    raw = make_minimal_pdf().replace(b"%PDF-1.4", b"%PDF-1.5")
    previous, _, _ = _trailer(raw)
    body = raw[:previous]
    offsets = [m.start() for m in re.finditer(rb"(?m)^\d+ 0 obj", body)]
    records = b"\x00\x00\x00\x00\x00\xff\xff" + b"".join(
        b"\x01" + offset.to_bytes(4, "big") + b"\x00\x00"
        for offset in [*offsets, len(body)]
    )
    stream = zlib.compress(records) if compressed else records
    extra = b" /Filter /FlateDecode" if compressed else b""
    return (
        body
        + b"6 0 obj\n<< /Type /XRef /Size 7 /Root 1 0 R /W [1 4 2]"
        + extra
        + b" /Length "
        + str(len(stream)).encode()
        + b" >>\nstream\n"
        + stream
        + b"\nendstream\nendobj\nstartxref\n"
        + str(len(body)).encode()
        + b"\n%%EOF\n"
    )


@pytest.fixture(scope="module")
def keypair() -> tuple[bytes, bytes, str]:
    return generate_ed25519_keypair()


@pytest.fixture(params=["hmac", "ed25519"])
def signed_pdf(request, keypair) -> tuple[bytes, bytes, dict]:
    body = make_minimal_pdf("Deterministic PDF (with escaped \\ text)")
    signing = (
        {"secret": KEY} if request.param == "hmac" else {"signing_key": keypair[0]}
    )
    verification = (
        {"secret": KEY} if request.param == "hmac" else {"public_key": keypair[1]}
    )
    marked = embed_pdf(
        body, owner="梁子恒", asset_id="pdf-fixture", timestamp=EPOCH, **signing
    )
    return body, marked, verification


@pytest.mark.parametrize(
    "text", ["", "A", "(parentheses)", "back\\slash", "%PDF-1.7", "x" * 4096]
)
def test_fixture_offsets_stream_lengths_and_determinism(text: str) -> None:
    raw = make_minimal_pdf(text)
    assert raw == make_minimal_pdf(text)
    offset, entries, classic = _trailer(raw)
    assert classic and entries[b"Root"] == b"1 0 R"
    assert raw[offset:].startswith(b"xref\n0 6\n")
    matches = list(re.finditer(rb"(?m)^(\d{10}) 00000 n", raw))
    for index, match in enumerate(matches, 1):
        assert raw[int(match[1]) :].startswith(f"{index} 0 obj".encode())
    stream = re.search(rb"/Length (\d+) >>\nstream\n(.*?)endstream", raw, re.S)
    assert stream is not None and int(stream[1]) == len(stream[2])


@pytest.mark.parametrize(
    "owner", ["Publisher", "梁子恒", '<owner>&"', "space owner", "🙂"]
)
@pytest.mark.parametrize("timestamp", [0, EPOCH, 2**32 - 1])
def test_roundtrip_all_identity_fields(signed_pdf, owner: str, timestamp: int) -> None:
    body, _, verification = signed_pdf
    signing = (
        {"secret": KEY}
        if "secret" in verification
        else {"signing_key": generate_ed25519_keypair()[0]}
    )
    marked = embed_pdf(
        body, owner=owner, asset_id="asset/文档", timestamp=timestamp, **signing
    )
    extracted = extract_pdf(
        marked, **({"secret": KEY} if "secret" in verification else {})
    )
    assert marked.startswith(body)
    assert extracted["provenance"]["owner"] == owner
    assert extracted["provenance"]["asset_id"] == "asset/文档"
    assert extracted["provenance"]["timestamp"] == timestamp
    assert extracted["provenance"]["body_sha256"] == hashlib.sha256(body).hexdigest()
    assert extracted["content_matches"]
    if "secret" in verification:
        assert extracted["verification_passed"]
    else:
        assert extracted["signature_valid"] and not extracted["key_trusted"]


def test_trusted_roundtrip_and_default_asset(signed_pdf) -> None:
    body, marked, verification = signed_pdf
    result = verify_pdf(marked, **verification)
    assert result["detected"] and result["authenticated"]
    assert result["verification_passed"] and result["signature_valid"]
    assert result["key_trusted"] and result["content_matches"]
    default = embed_pdf(body, KEY, "owner", timestamp=0)
    assert (
        extract_pdf(default, KEY)["provenance"]["asset_id"]
        == hashlib.sha256(body).hexdigest()
    )


def test_every_byte_of_body_and_revision_is_bound(signed_pdf) -> None:
    _, marked, verification = signed_pdf
    for position in range(len(marked)):
        changed = (
            marked[:position] + bytes([marked[position] ^ 1]) + marked[position + 1 :]
        )
        assert not verify_pdf(changed, **verification)["verification_passed"], position


@pytest.mark.parametrize("removed", [1, 2, 7, 32, 100, 300])
def test_truncation_is_rejected(signed_pdf, removed: int) -> None:
    _, marked, verification = signed_pdf
    assert not verify_pdf(marked[:-removed], **verification)["verification_passed"]


@pytest.mark.parametrize("extra", [b"\n", b" ", b"%comment\n", b"%%EOF\n", b"\x00"])
def test_appended_bytes_are_rejected(signed_pdf, extra: bytes) -> None:
    _, marked, verification = signed_pdf
    assert not verify_pdf(marked + extra, **verification)["verification_passed"]


def test_stripping_and_wrong_keys_never_pass(signed_pdf) -> None:
    body, marked, verification = signed_pdf
    assert not verify_pdf(body, **verification)["verification_passed"]
    assert "missing or stripped" in verify_pdf(body, **verification)["reason"]
    wrong = (
        {"secret": "wrong"}
        if "secret" in verification
        else {"public_key": generate_ed25519_keypair()[1]}
    )
    result = verify_pdf(marked, **wrong)
    assert not result["authenticated"] and not result["key_trusted"]
    assert result["content_matches"] and not result["verification_passed"]
    assert not verify_pdf(marked)["verification_passed"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("owner", "Forged"),
        ("asset_id", "other"),
        ("timestamp", 0),
        ("body_sha256", "0" * 64),
        ("body_size", 1),
    ],
)
def test_forged_signed_identity_or_digest(signed_pdf, field: str, value) -> None:
    body, marked, verification = signed_pdf
    receipt = extract_pdf(marked)["receipt"]
    receipt["statement"][field] = value
    forged = _revision(body, receipt)
    result = verify_pdf(forged, **verification)
    assert not result["signature_valid"] and not result["verification_passed"]


@pytest.mark.parametrize(
    "change", ["algorithm", "signature", "extra", "schema", "noncanonical-json"]
)
def test_malformed_receipts_fail_closed(signed_pdf, change: str) -> None:
    body, marked, verification = signed_pdf
    receipt = extract_pdf(marked)["receipt"]
    if change == "algorithm":
        receipt["algorithm"] = "unknown"
    elif change == "signature":
        receipt["signature_b64"] = "%%%"
    elif change == "extra":
        receipt["extra"] = True
    elif change == "schema":
        receipt["statement"]["schema_version"] = True
    else:
        token = base64.b64encode(json.dumps(receipt).encode())
        # A decodable, non-canonical encoding is still a modified revision.
        forged = (
            body
            + b"\n%AEGISMARK-PROVENANCE-V1\n%"
            + token
            + b"\n%AEGISMARK-END-PROVENANCE-V1\n"
        )
        assert not verify_pdf(forged, **verification)["verification_passed"]
        return
    assert not verify_pdf(_revision(body, receipt), **verification)[
        "verification_passed"
    ]


@pytest.mark.parametrize("compressed", [False, True])
def test_xref_stream_revisions_are_linked_and_self_indexed(compressed: bool) -> None:
    body = xref_stream_pdf(compressed)
    marked = embed_pdf(body, KEY, "stream-owner", timestamp=EPOCH)
    old, _, _ = _trailer(body)
    offset, entries, classic = _trailer(marked)
    assert not classic and entries[b"Prev"] == str(old).encode()
    assert entries[b"Size"] == b"8" and entries[b"Index"] == b"[7 1]"
    assert marked[offset:].startswith(b"7 0 obj")
    assert b"\x01" + offset.to_bytes(8, "big") + b"\x00\x00" in marked[offset:]
    assert verify_pdf(marked, KEY)["verification_passed"]


@pytest.mark.parametrize("ending", [b"\n", b"\r\n", b"\r"])
def test_incremental_chains_and_line_endings(ending: bytes) -> None:
    # Footer whitespace changes do not move any original object offsets.
    original = make_minimal_pdf().rstrip(b"\n") + ending
    first = embed_pdf(original, KEY, "one", timestamp=0)
    second = embed_pdf(first, "second-key", "two", timestamp=1)
    assert second.startswith(first) and first.startswith(original)
    assert verify_pdf(first, KEY)["verification_passed"]
    assert verify_pdf(second, "second-key")["provenance"]["owner"] == "two"
    assert not verify_pdf(second, KEY)["verification_passed"]


@pytest.mark.parametrize(
    "metadata",
    [
        b" /Info 4 0 R",
        b" /ID [<0102><aabb>]",
        b" /Encrypt null",
        b" /ID [<00> (escaped \\(id\\))] /Info 4 0 R",
        b" /Custom << /Nested [1 2 (literal >>)] >>",
    ],
)
def test_trailer_document_references_preserved(metadata: bytes) -> None:
    body = make_minimal_pdf().replace(
        b"/Root 1 0 R >>\nstartxref", b"/Root 1 0 R" + metadata + b" >>\nstartxref"
    )
    marked = embed_pdf(body, KEY, "owner", timestamp=0)
    assert marked.startswith(body) and verify_pdf(marked, KEY)["verification_passed"]
    _, original, _ = _trailer(body)
    _, updated, _ = _trailer(marked)
    for name in (b"Info", b"ID", b"Encrypt"):
        if name in original:
            assert updated[name] == original[name]


@pytest.mark.parametrize(
    "field,value",
    [
        ("owner", ""),
        ("owner", " "),
        ("owner", 3),
        ("owner", "x" * 1025),
        ("asset_id", ""),
        ("asset_id", False),
        ("asset_id", "文" * 342),
        ("timestamp", -1),
        ("timestamp", 2**32),
        ("timestamp", True),
        ("timestamp", 1.5),
        ("timestamp", "1"),
    ],
)
def test_invalid_identity_fields(field: str, value) -> None:
    fields = {"owner": "owner", "asset_id": "asset", "timestamp": EPOCH, field: value}
    with pytest.raises(ValueError):
        embed_pdf(make_minimal_pdf(), KEY, **fields)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"not a PDF",
        b"%PDF-1.4\n%%EOF",
        b"%PDF-3.0\n",
        b"%PDF-1.4\nstartxref\n999\n%%EOF\n",
        make_minimal_pdf().replace(b"/Size 6", b"/Size -1"),
        make_minimal_pdf().replace(b"/Root 1 0 R", b"/Root null"),
        make_minimal_pdf().replace(b"/Size 6", b"/Size 6 /Size 6"),
        make_minimal_pdf().replace(b"/Root 1 0 R", b"/Root 1 0 R /Bad ["),
        make_minimal_pdf().replace(b"/Root 1 0 R", b"/Root 1 0 R /Bad ("),
        make_minimal_pdf().replace(b"/Root 1 0 R", b"/Root 1 0 R /Bad <zz>"),
    ],
)
def test_invalid_pdf_structure(raw: bytes) -> None:
    with pytest.raises(ValueError):
        embed_pdf(raw, KEY, "owner")


@pytest.mark.parametrize("text", ["\n", "中文", "\x00", "x" * 4097, 4])
def test_invalid_fixture_text(text) -> None:
    with pytest.raises(ValueError):
        make_minimal_pdf(text)


def test_key_mechanisms_and_path_input(tmp_path: Path, keypair) -> None:
    path = tmp_path / "input.pdf"
    path.write_bytes(make_minimal_pdf())
    assert verify_pdf(embed_pdf(path, KEY, "owner"), KEY)["verification_passed"]
    for keys in (
        {},
        {"secret": KEY, "signing_key": keypair[0]},
        {"signing_key": b"invalid"},
    ):
        with pytest.raises(ValueError):
            embed_pdf(path, owner="owner", **keys)
    with pytest.raises(FileNotFoundError):
        extract_pdf(tmp_path / "missing.pdf")


def test_limits_before_read_and_after_embedding(monkeypatch, tmp_path: Path) -> None:
    path = tmp_path / "input.pdf"
    body = make_minimal_pdf()
    path.write_bytes(body)
    monkeypatch.setattr("aegismark.pdf.pdf_watermark.MAX_PDF_BYTES", len(body) - 1)
    for source in (path, body):
        with pytest.raises(ValueError, match="exceeds"):
            embed_pdf(source, KEY, "owner")
    monkeypatch.setattr("aegismark.pdf.pdf_watermark.MAX_PDF_BYTES", len(body))
    with pytest.raises(ValueError, match="marked PDF exceeds"):
        embed_pdf(body, KEY, "owner")


@pytest.mark.parametrize(
    "root", [b"1\t0\tR", b"+1 +0 R", b"1 % number\n0 % generation\r\nR"]
)
def test_legal_cos_reference_spellings(root: bytes) -> None:
    body = make_minimal_pdf().replace(b"/Root 1 0 R", b"/Root " + root)
    marked = embed_pdf(body, KEY, "owner", timestamp=0)
    assert verify_pdf(marked, KEY)["verification_passed"]
    assert _trailer(marked)[1][b"Root"] == root


@pytest.mark.parametrize(
    "change", ["comments", "plus-size", "escaped-name", "stream-type"]
)
def test_legal_trailer_syntax_variants(change: str) -> None:
    body = xref_stream_pdf() if change == "stream-type" else make_minimal_pdf()
    if change == "comments":
        body = body.replace(
            b"trailer\n", b"% trailer in a comment\n  trailer % next line\n"
        )
    elif change == "plus-size":
        body = body.replace(b"/Size 6", b"/Size +6")
    elif change == "escaped-name":
        body = body.replace(b"/Root", b"/R#6fot")
    else:
        body = body.replace(b"/Type /XRef", b"/Type /X#52ef")
    assert verify_pdf(embed_pdf(body, KEY, "owner", timestamp=0), KEY)[
        "verification_passed"
    ]
