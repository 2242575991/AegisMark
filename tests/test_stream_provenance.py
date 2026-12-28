"""Streaming byte integrity, bounded resources, authenticated indices and policy."""

from __future__ import annotations

import hashlib
import json
import math
import tracemalloc
from pathlib import Path

import pytest

from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.crypto.statements import sign_statement
from aegismark.stream import (
    DEFAULT_CHUNK_SIZE,
    MAX_CHUNK_SIZE,
    read_stream_provenance,
    sign_stream,
    verify_stream,
)
from aegismark.trust import Keyring

SECRET = "stream-fixture-key"
DOMAIN = b"AegisMark/chunks/v1\0"


@pytest.fixture
def keys():
    return generate_ed25519_keypair()[:2]


def oracle(chunks):
    leaves = [
        hashlib.sha256(
            DOMAIN
            + b"leaf\0"
            + i.to_bytes(8, "big")
            + len(chunk).to_bytes(8, "big")
            + hashlib.sha256(chunk).digest()
        ).digest()
        for i, chunk in enumerate(chunks)
    ]

    def root(values):
        if not values:
            return hashlib.sha256(DOMAIN + b"empty\0").digest()
        if len(values) == 1:
            return values[0]
        split = 1 << ((len(values) - 1).bit_length() - 1)
        return hashlib.sha256(
            DOMAIN + b"node\0" + root(values[:split]) + root(values[split:])
        ).digest()

    return root(leaves).hex()


def credentials(algorithm, keys):
    return (
        {"secret": SECRET} if algorithm == "hmac" else {"signing_key": keys[0]},
        {"secret": SECRET} if algorithm == "hmac" else {"public_key": keys[1]},
    )


@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
@pytest.mark.parametrize("block", [1, 2, 7, 32, 1024, DEFAULT_CHUNK_SIZE])
@pytest.mark.parametrize("length", [0, 1, 2, 3, 6, 7, 8, 31, 32, 33, 63, 65, 1025])
def test_stream_roundtrip_boundaries_and_independent_merkle_oracle(
    tmp_path, keys, algorithm, block, length
):
    data = bytes(i % 251 for i in range(length))
    artifact = tmp_path / "模型.safetensors"
    artifact.write_bytes(data)
    signing, verifying = credentials(algorithm, keys)
    signed = sign_stream(artifact, chunk_size=block, timestamp=0, **signing)
    sidecar = Path(signed["output"])
    statement = signed["provenance"]["statement"]
    assert sidecar == Path(str(artifact) + ".aegismark.json")
    assert statement["chunk_count"] == math.ceil(length / block)
    assert statement["file_size"] == length and statement["chunk_size"] == block
    assert statement["whole_sha256"] == hashlib.sha256(data).hexdigest()
    assert statement["chunk_merkle_root"] == oracle(
        [data[i : i + block] for i in range(0, length, block)]
    )
    assert read_stream_provenance(sidecar) == signed["provenance"]
    document = json.loads(sidecar.read_bytes())
    assert len(document["chunk_digests"]) == statement["chunk_count"]
    result = verify_stream(artifact, **verifying)
    assert result["verification_passed"] and result["content_matches"]
    assert result["signature_valid"] and result["key_trusted"]
    assert result["mismatched_chunk_count"] == 0
    original = sidecar.read_bytes()
    sign_stream(artifact, chunk_size=block, timestamp=0, **signing)
    assert sidecar.read_bytes() == original and artifact.read_bytes() == data


@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
@pytest.mark.parametrize("block", [1, 7, 32, 1024])
@pytest.mark.parametrize("placement", ["start", "middle", "end"])
def test_single_byte_corruption_pinpoints_exact_chunk(
    tmp_path, keys, algorithm, block, placement
):
    data = bytearray(b"x" * (block * 5 + max(1, block // 2)))
    artifact = tmp_path / "weights.gguf"
    artifact.write_bytes(data)
    signing, verifying = credentials(algorithm, keys)
    sign_stream(artifact, chunk_size=block, **signing)
    offset = {"start": 0, "middle": len(data) // 2, "end": len(data) - 1}[placement]
    data[offset] ^= 1
    artifact.write_bytes(data)
    result = verify_stream(artifact, **verifying)
    assert not result["verification_passed"] and result["signature_valid"]
    assert result["tampered_chunks"] == [offset // block]
    assert result["missing_chunks"] == result["added_chunks"] == []


@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
@pytest.mark.parametrize("length", [0, 1, 7, 8, 9, 16, 23, 24])
@pytest.mark.parametrize("change", ["truncate", "append"])
def test_truncation_and_appended_bytes_are_localized(
    tmp_path, keys, algorithm, length, change
):
    artifact = tmp_path / "dataset.tar.gz"
    data = b"a" * length
    artifact.write_bytes(data)
    signing, verifying = credentials(algorithm, keys)
    sign_stream(artifact, chunk_size=8, **signing)
    if change == "truncate" and length == 0:
        assert verify_stream(artifact, **verifying)["verification_passed"]
        return
    artifact.write_bytes(data[:-1] if change == "truncate" else data + b"!")
    result = verify_stream(artifact, **verifying)
    assert not result["verification_passed"] and result["signature_valid"]
    assert result["mismatched_chunk_count"] == 1
    field = (
        ("missing_chunks" if length % 8 == 1 else "tampered_chunks")
        if change == "truncate"
        else ("added_chunks" if length % 8 == 0 else "tampered_chunks")
    )
    assert result[field] == [(length - 1) // 8 if change == "truncate" else length // 8]


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "7", MAX_CHUNK_SIZE + 1])
def test_invalid_chunk_sizes_fail_before_output(tmp_path, value):
    artifact = tmp_path / "model.onnx"
    artifact.write_bytes(b"data")
    with pytest.raises(ValueError, match="chunk_size"):
        sign_stream(artifact, SECRET, chunk_size=value)
    assert not Path(str(artifact) + ".aegismark.json").exists()


def test_wrong_and_missing_keys_and_chunk_size_override(tmp_path, keys):
    artifact = tmp_path / "model.bin"
    artifact.write_bytes(b"0123456789")
    sign_stream(artifact, SECRET, chunk_size=3)
    assert not verify_stream(artifact, "wrong")["signature_valid"]
    assert not verify_stream(artifact)["verification_passed"]
    mismatch = verify_stream(artifact, SECRET, chunk_size=4)
    assert not mismatch["verification_passed"] and "chunk-size" in mismatch["reason"]
    sign_stream(artifact, signing_key=keys[0])
    assert not verify_stream(artifact)["verification_passed"]
    assert verify_stream(artifact)["signature_valid"]
    assert not verify_stream(artifact, public_key=generate_ed25519_keypair()[1])[
        "verification_passed"
    ]


@pytest.mark.parametrize("state", ["unknown", "active", "rotated", "revoked"])
@pytest.mark.parametrize("pin", ["none", "right", "wrong"])
def test_keyring_is_enforced_even_with_explicit_pin(tmp_path, keys, state, pin):
    artifact = tmp_path / "weights.bin"
    artifact.write_bytes(b"fixture")
    sign_stream(artifact, signing_key=keys[0])
    policy = Keyring.init_keyring(tmp_path / "keyring.json")
    if state != "unknown":
        record = policy.add_key(keys[1], "fixture", "Publisher", created_at=0)
        if state == "rotated":
            policy.rotate_key(record.key_id, generate_ed25519_keypair()[1], timestamp=1)
        elif state == "revoked":
            policy.revoke_key(record.key_id, "fixture revocation", timestamp=1)
    pinned = (
        None
        if pin == "none"
        else (keys[1] if pin == "right" else generate_ed25519_keypair()[1])
    )
    result = verify_stream(artifact, public_key=pinned, keyring=policy)
    assert result["verification_passed"] == (
        state in {"active", "rotated"} and pin != "wrong"
    )
    assert (
        result["trust_state"]
        == {
            "unknown": "untrusted-unknown",
            "active": "trusted-active",
            "rotated": "trusted-rotated",
            "revoked": "revoked",
        }[state]
    )


def test_hmac_cannot_bypass_keyring_policy(tmp_path):
    artifact = tmp_path / "model"
    artifact.write_bytes(b"fixture")
    sign_stream(artifact, SECRET)
    result = verify_stream(
        artifact, SECRET, keyring=Keyring.init_keyring(tmp_path / "keys.json")
    )
    assert not result["verification_passed"] and not result["key_trusted"]


@pytest.mark.parametrize(
    "mutation",
    ["digest", "reorder", "remove", "add", "uppercase", "duplicate", "non-string"],
)
def test_untrusted_digest_index_cannot_frame_artifact_corruption(tmp_path, mutation):
    artifact = tmp_path / "weights"
    artifact.write_bytes(b"abcdefghijklm")
    sidecar = Path(sign_stream(artifact, SECRET, chunk_size=4)["output"])
    value = json.loads(sidecar.read_bytes())
    chunks = value["chunk_digests"]
    if mutation == "digest":
        chunks[0] = "0" * 64
    elif mutation == "reorder":
        chunks.reverse()
    elif mutation == "remove":
        chunks.pop()
    elif mutation == "add":
        chunks.append("0" * 64)
    elif mutation == "uppercase":
        chunks[0] = chunks[0].upper()
    elif mutation == "duplicate":
        chunks[1] = chunks[0]
    else:
        chunks[0] = 4
    sidecar.write_text(json.dumps(value), encoding="utf-8")
    result = verify_stream(artifact, SECRET)
    assert not result["verification_passed"] and not result["tampered_chunks"]
    assert result["reason"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("schema_version", True),
        ("kind", "pdf"),
        ("hash_algorithm", "sha1"),
        ("merkle_algorithm", "other"),
        ("chunk_size", 0),
        ("chunk_count", True),
        ("file_size", -1),
        ("timestamp", None),
        ("file_name", ""),
        ("owner", []),
        ("whole_sha256", "bad"),
        ("chunk_merkle_root", "BAD"),
    ],
)
def test_even_resigned_invalid_stream_statements_fail_closed(tmp_path, field, value):
    artifact = tmp_path / "weights"
    artifact.write_bytes(b"bytes")
    sidecar = Path(sign_stream(artifact, SECRET)["output"])
    record = json.loads(sidecar.read_bytes())
    statement = record["provenance"]["statement"]
    statement[field] = value
    record["provenance"] = sign_statement(statement, "stream", secret=SECRET)
    sidecar.write_text(json.dumps(record), encoding="utf-8")
    assert not verify_stream(artifact, SECRET)["verification_passed"]


@pytest.mark.parametrize(
    "raw",
    [
        b"[]",
        b"{}",
        b'{"provenance":{},"provenance":{},"chunk_digests":[]}',
        b'{"provenance":{},"chunk_digests":["' + b"0" * 64 + b'",]}',
        b'{"provenance":{},"chunk_digests":[],}',
        b"{",
        b"\xff",
        b'{"unknown":[]}',
        b'{"provenance":{"x":NaN},"chunk_digests":[]}',
        b'{"provenance":{"x":"' + b"a" * 70000 + b'"},"chunk_digests":[]}',
    ],
    ids=lambda raw: hashlib.sha256(raw).hexdigest()[:12],
)
def test_malformed_sidecars_are_bounded_and_rejected(tmp_path, raw):
    artifact = tmp_path / "model"
    artifact.write_bytes(b"data")
    Path(str(artifact) + ".aegismark.json").write_bytes(raw)
    assert not verify_stream(artifact, SECRET)["verification_passed"]


def test_arbitrary_json_whitespace_and_field_order_are_accepted(tmp_path):
    artifact = tmp_path / "file"
    artifact.write_bytes(b"abcde" * 1000)
    sidecar = Path(sign_stream(artifact, SECRET, chunk_size=1)["output"])
    value = json.loads(sidecar.read_bytes())
    sidecar.write_text(
        " \n" * 10000
        + json.dumps(dict(reversed(list(value.items()))), indent=4)
        + "\n" * 10000,
        encoding="utf-8",
    )
    assert verify_stream(artifact, SECRET)["verification_passed"]


@pytest.mark.parametrize("change", ["corrupt", "remove", "append"])
def test_mass_corruption_has_bounded_lists_and_exact_counts(tmp_path, change):
    artifact = tmp_path / "large"
    artifact.write_bytes(b"a" * 3000)
    sign_stream(artifact, SECRET, chunk_size=1)
    artifact.write_bytes(
        {"corrupt": b"b" * 3000, "remove": b"", "append": b"a" * 6000}[change]
    )
    result = verify_stream(artifact, SECRET, max_reported_chunks=7)
    field = {
        "corrupt": "tampered_chunks",
        "remove": "missing_chunks",
        "append": "added_chunks",
    }[change]
    assert result["mismatched_chunk_count"] == 3000 and result["localization_truncated"]
    assert len(result[field]) == 7
    assert result[field][0] == (3000 if change == "append" else 0)


def test_artifacts_are_only_read_in_bounded_chunks(tmp_path, monkeypatch):
    artifact = tmp_path / "large.gguf"
    with artifact.open("wb") as output:
        for _ in range(512):
            output.write(b"x" * 8192)
    original_open = Path.open
    reads = []

    class Bounded:
        def __init__(self, wrapped):
            self.wrapped = wrapped

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.wrapped.close()

        def __getattr__(self, name):
            return getattr(self.wrapped, name)

        def read(self, size=-1):
            assert 0 < size <= 8192
            reads.append(size)
            return self.wrapped.read(size)

    def guarded(path, *args, **kwargs):
        stream = original_open(path, *args, **kwargs)
        return (
            Bounded(stream) if path == artifact and args and args[0] == "rb" else stream
        )

    monkeypatch.setattr(Path, "open", guarded)
    tracemalloc.start()
    try:
        sign_stream(artifact, SECRET, chunk_size=8192)
        assert verify_stream(artifact, SECRET)["verification_passed"]
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert reads and peak < 1024 * 1024


def test_sidecar_cannot_overwrite_artifact_and_failed_key_leaves_no_output(tmp_path):
    artifact = tmp_path / "artifact"
    artifact.write_bytes(b"preserve me")
    with pytest.raises(ValueError, match="overwrite"):
        sign_stream(artifact, SECRET, output=artifact)
    with pytest.raises(ValueError):
        sign_stream(artifact, signing_key=b"not a PEM")
    assert artifact.read_bytes() == b"preserve me"
    assert not Path(str(artifact) + ".aegismark.json").exists()


def test_atomic_failure_preserves_existing_sidecar_and_cleans_temporary_file(
    tmp_path, monkeypatch
):
    import aegismark.stream as stream

    artifact = tmp_path / "data"
    artifact.write_bytes(b"file bytes")
    sidecar = Path(sign_stream(artifact, SECRET)["output"])
    before = sidecar.read_bytes()

    def fail(*args):
        raise OSError("atomic fixture failure")

    monkeypatch.setattr(stream.os, "replace", fail)
    with pytest.raises(OSError, match="atomic fixture"):
        sign_stream(artifact, "different")
    assert sidecar.read_bytes() == before
    assert not list(tmp_path.glob(".aegismark-stream-*"))


def test_stream_tolerates_fstat_vs_stat_ctime_divergence_while_detecting_mutation(
    tmp_path, monkeypatch
):
    import os

    import aegismark.stream as stream

    artifact = tmp_path / "weights.bin"
    artifact.write_bytes(b"stable payload bytes")
    real_fstat = os.fstat

    class DivergentStat:
        def __init__(self, wrapped: os.stat_result) -> None:
            self._wrapped = wrapped
            self.st_dev = wrapped.st_dev
            self.st_ino = wrapped.st_ino
            self.st_size = wrapped.st_size
            self.st_mtime_ns = wrapped.st_mtime_ns
            self.st_ctime_ns = wrapped.st_ctime_ns + 1_000_000

    monkeypatch.setattr(stream.os, "fstat", lambda fd: DivergentStat(real_fstat(fd)))
    sign_stream(artifact, SECRET, chunk_size=7, timestamp=0)
    assert verify_stream(artifact, SECRET)["verification_passed"]
