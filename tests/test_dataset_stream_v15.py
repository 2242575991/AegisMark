"""Bounded JSONL rows, independent Merkle oracle, trust and disk-backed profiles."""

from __future__ import annotations

import copy
import hashlib
import json
import tracemalloc
from pathlib import Path

import pytest

import aegismark.dataset_stream as ds
from aegismark.cli import main
from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.dataset import watermark_dataset
from aegismark.trust import Keyring


@pytest.fixture(scope="module")
def keys():
    return generate_ed25519_keypair()[:2]


def write_rows(path, count):
    with path.open("wb") as stream:
        for i in range(count):
            stream.write(canonical_json({"id": i, "text": "作品"}) + b"\n")


def mechanisms(algorithm, keys):
    private, public = keys
    if algorithm == "hmac":
        return {"secret": "fixture"}, {"secret": "fixture"}
    return {"signing_key": private}, {"public_key": public}


@pytest.mark.parametrize("count", range(66))
def test_stream_merkle_matches_independent_indexed_binary_tree(tmp_path, count):
    path = tmp_path / "rows.jsonl"
    write_rows(path, count)
    signed = ds.stream_sign_jsonl(path, "key", timestamp=0)
    value = json.loads(Path(signed["output"]).read_bytes())
    domain = b"AegisMark/dataset-stream/v1\0"
    expected = [
        hashlib.sha256(
            domain + b"row\0" + canonical_json({"id": i, "text": "作品"})
        ).hexdigest()
        for i in range(count)
    ]
    assert value["row_digests"] == expected
    nodes = [
        hashlib.sha256(
            domain + b"leaf\0" + i.to_bytes(8, "big") + bytes.fromhex(h)
        ).digest()
        for i, h in enumerate(expected)
    ]
    while len(nodes) > 1:
        nodes = [
            hashlib.sha256(domain + b"node\0" + nodes[i] + nodes[i + 1]).digest()
            if i + 1 < len(nodes)
            else nodes[i]
            for i in range(0, len(nodes), 2)
        ]
    root = (nodes[0] if nodes else hashlib.sha256(domain + b"empty\0").digest()).hex()
    assert signed["provenance"]["statement"]["row_merkle_root"] == root
    assert ds.stream_verify_jsonl(path, "key")["verification_passed"]


@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
@pytest.mark.parametrize("position", [0, 4, 9])
@pytest.mark.parametrize("edit", ["modify", "truncate", "append"])
@pytest.mark.parametrize("cap", [1, 3, 1024])
def test_exact_positional_localization(tmp_path, keys, algorithm, position, edit, cap):
    path = tmp_path / "rows.jsonl"
    write_rows(path, 10)
    signing, verifying = mechanisms(algorithm, keys)
    ds.stream_sign_jsonl(path, timestamp=0, **signing)
    rows = path.read_bytes().splitlines(keepends=True)
    if edit == "modify":
        rows[position] = b'{"id":999,"text":"changed"}\n'
        field, expected = "tampered", [position]
    elif edit == "truncate":
        rows = rows[:position]
        field, expected = "missing", list(range(position, 10))
    else:
        rows += [b'{"id":999,"text":"added"}\n'] * (position + 1)
        field, expected = "added", list(range(10, 11 + position))
    path.write_bytes(b"".join(rows))
    result = ds.stream_verify_jsonl(path, max_reported_rows=cap, **verifying)
    assert not result["verification_passed"] and result["signature_valid"]
    assert result[field + "_rows"] == expected[:cap]
    assert (
        result[field + "_row_count"] == result["mismatched_row_count"] == len(expected)
    )
    assert result["localization_truncated"] == (len(expected) > cap)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b" \n\t\n",
        b"\xef\xbb\xbf",
        b"\xef\xbb\xbf{}\r\n",
        b'{"b":2,"a":1}\n\n{"a":1,"b":2}',
        b'{"x":"\\u4f5c\\u54c1"}\r\n',
    ],
)
def test_empty_bom_blank_lines_and_canonical_byte_verdict(tmp_path, raw):
    path = tmp_path / "rows.jsonl"
    path.write_bytes(raw)
    first = ds.stream_sign_jsonl(path, "key", timestamp=0)
    before = Path(first["output"]).read_bytes()
    ds.stream_sign_jsonl(path, "key", timestamp=0)
    assert Path(first["output"]).read_bytes() == before
    assert ds.read_stream_dataset_provenance(first["output"]) == first["provenance"]
    assert ds.stream_verify_jsonl(path, "key")["byte_matches"]
    rows = [
        json.loads(line)
        for line in raw.decode("utf-8-sig").splitlines()
        if line.strip()
    ]
    path.write_text(
        "\n".join(json.dumps(r, indent=None, sort_keys=True) for r in rows),
        encoding="utf-8",
    )
    result = ds.stream_verify_jsonl(path, "key")
    assert result["content_matches"] and result["verification_passed"]
    assert result["byte_matches"] == (path.read_bytes() == raw)


BAD_ROWS = [
    b"[]\n",
    b"null\n",
    b"true\n",
    b"1\n",
    b'"text"\n',
    b"{\n",
    b'{"a":1,"a":2}\n',
    b'{"x":NaN}\n',
    b'{"x":Infinity}\n',
    b'{"x":1e999}\n',
    b'{"x":"\xff"}\n',
    b"{}\n\xef\xbb\xbf{}\n",
    b"{}{}\n",
    b'{"x":{"a":1,"a":2}}\n',
    b'{"x":"\\ud800"}\n',
]


@pytest.mark.parametrize("raw", BAD_ROWS)
@pytest.mark.parametrize("operation", ["sign", "verify", "profile"])
def test_invalid_rows_fail_closed(tmp_path, raw, operation):
    path = tmp_path / "rows.jsonl"
    path.write_bytes(b"{}\n")
    signed = ds.stream_sign_jsonl(path, "key", timestamp=0)
    before = Path(signed["output"]).read_bytes()
    path.write_bytes(raw)
    if operation == "verify":
        assert not ds.stream_verify_jsonl(path, "key")["verification_passed"]
    else:
        with pytest.raises((ValueError, UnicodeError, RecursionError)):
            if operation == "sign":
                ds.stream_sign_jsonl(path, "key", timestamp=0)
            else:
                ds.profile_jsonl_corpus(path)
    assert Path(signed["output"]).read_bytes() == before


@pytest.mark.parametrize("value", [None, True, False, 0, -1, 1.5, "10", 67108865])
@pytest.mark.parametrize("operation", ["sign", "verify", "profile"])
def test_invalid_line_limits_are_rejected(tmp_path, value, operation):
    path = tmp_path / "rows.jsonl"
    path.write_bytes(b"{}\n")
    if operation == "verify":
        result = ds.stream_verify_jsonl(path, "key", max_line_bytes=value)
        assert (
            not result["verification_passed"] and "max_line_bytes" in result["reason"]
        )
    else:
        with pytest.raises(ValueError, match="max_line_bytes"):
            (ds.stream_sign_jsonl if operation == "sign" else ds.profile_jsonl_corpus)(
                path,
                max_line_bytes=value,
                **({"secret": "key"} if operation == "sign" else {}),
            )


@pytest.mark.parametrize("raw", [b"{}", b"{}\n", b"{}\r\n", b'{"x":"text"}\n'])
def test_line_bound_includes_utf8_bytes_and_terminators(tmp_path, raw):
    path = tmp_path / "rows.jsonl"
    path.write_bytes(raw)
    ds.stream_sign_jsonl(path, "key", max_line_bytes=len(raw), timestamp=0)
    assert ds.stream_verify_jsonl(path, "key", max_line_bytes=len(raw))[
        "verification_passed"
    ]
    with pytest.raises(ValueError, match="exceeds"):
        ds.profile_jsonl_corpus(path, max_line_bytes=len(raw) - 1)


@pytest.mark.parametrize(
    "mutation",
    [
        "root",
        "count",
        "digest",
        "duplicate",
        "extra",
        "missing",
        "trailing-array",
        "trailing-object",
        "suffix",
        "schema-order",
        "schema-count",
        "schema-duplicate",
        "schema-fingerprint",
        "kind",
        "algorithm",
        "version",
        "bool-version",
    ],
)
def test_untrusted_sidecar_structure_and_index_are_validated(tmp_path, mutation):
    path = tmp_path / "rows.jsonl"
    write_rows(path, 4)
    signed = ds.stream_sign_jsonl(path, "key", timestamp=0)
    sidecar = Path(signed["output"])
    raw = sidecar.read_bytes()
    value = json.loads(raw)
    statement = value["provenance"]["statement"]
    if mutation == "root":
        statement["row_merkle_root"] = "a" * 64
    elif mutation == "count":
        statement["row_count"] += 1
    elif mutation == "digest":
        value["row_digests"][0] = "b" * 64
    elif mutation == "duplicate":
        raw = b'{"provenance":null,' + raw[1:]
    elif mutation == "extra":
        value["extra"] = True
    elif mutation == "missing":
        del value["row_digests"]
    elif mutation == "trailing-array":
        raw = raw.replace(b"\n]}", b",\n]}")
    elif mutation == "trailing-object":
        raw = raw.rstrip()[:-1] + b",}"
    elif mutation == "suffix":
        raw += b"{}"
    elif mutation == "schema-order":
        statement["schema_variants"][0]["fields"].reverse()
    elif mutation == "schema-count":
        statement["schema_variants"][0]["row_count"] = 0
    elif mutation == "schema-duplicate":
        statement["schema_variants"] *= 2
    elif mutation == "schema-fingerprint":
        statement["schema_fingerprint"] = "f" * 64
    elif mutation == "kind":
        statement["kind"] = "dataset"
    elif mutation == "algorithm":
        statement["merkle_algorithm"] = "sha256"
    else:
        statement["schema_version"] = True if mutation == "bool-version" else 2
    sidecar.write_bytes(
        raw
        if mutation in {"duplicate", "trailing-array", "trailing-object", "suffix"}
        else canonical_json(value)
    )
    with pytest.raises(ValueError):
        ds.read_stream_dataset_provenance(sidecar)
    result = ds.stream_verify_jsonl(path, "key")
    assert not result["verification_passed"] and not result["tampered_rows"]


def test_reformatting_does_not_change_schema_or_exact_duplicates(tmp_path):
    path = tmp_path / "rows.jsonl"
    path.write_bytes(b'{"a":1,"b":2}\n {"b":2, "a":1}\r\n\n{}\n{"text":"value"}')
    profile = ds.profile_jsonl_corpus(path)
    assert profile["row_count"] == 4
    assert profile["line_count"] == 5 and profile["blank_line_count"] == 1
    assert profile["unique_row_count"] == 3
    assert profile["duplicate_row_count"] == 1 and profile["duplicate_row_rate"] == 0.25
    assert profile["total_line_bytes"] == profile["file_size"] == path.stat().st_size
    assert profile["mean_line_bytes"] == path.stat().st_size / 5
    assert profile["max_line_bytes"] == max(
        map(len, path.read_bytes().splitlines(keepends=True))
    )
    assert sum(v["row_count"] for v in profile["schema_variants"]) == 4
    assert ds.profile_jsonl_corpus(path) == profile
    assert json.loads(ds.render_corpus_profile(profile)) == profile


@pytest.mark.parametrize("stealth", [False, True])
def test_profiles_count_real_watermarks_without_claiming_authentication(
    tmp_path, stealth
):
    path, marked = tmp_path / "rows.jsonl", tmp_path / "marked.jsonl"
    write_rows(path, 4)
    watermark_dataset(
        path, "key", output=marked, columns=["text"], stealth=stealth, timestamp=0
    )
    profile = ds.profile_jsonl_corpus(marked)
    mode = "stealth" if stealth else "visible"
    assert profile[mode + "_marker_count"] == 4
    assert profile["rows_with_" + mode + "_markers"] == 4
    assert "no watermark authentication" in profile["marker_scope"]


def test_markers_in_nested_values_and_markdown_escape(tmp_path):
    path = tmp_path / "rows.jsonl"
    row = {
        "text": ["[aegismark:v1:Zg]", {"x": "\u2063\u2060\ufe00\ufe01\u2060\u2063"}],
        chr(96) * 3: 1,
    }
    path.write_bytes(canonical_json(row) + b"\n")
    profile = ds.profile_jsonl_corpus(path)
    assert profile["visible_marker_count"] == profile["stealth_marker_count"] == 1
    assert ds.render_corpus_profile(profile, "markdown").count(chr(96) * 3) == 2
    with pytest.raises(ValueError):
        ds.render_corpus_profile(profile, "html")


@pytest.mark.parametrize("case", ["variant-count", "variant-bytes"])
def test_schema_growth_is_bounded_and_preserves_existing_output(tmp_path, case):
    path = tmp_path / "rows.jsonl"
    path.write_bytes(b"{}\n")
    signed = ds.stream_sign_jsonl(path, "key", timestamp=0)
    sidecar = Path(signed["output"])
    before = sidecar.read_bytes()
    if case == "variant-count":
        path.write_bytes(
            b"".join(canonical_json({str(i): 1}) + b"\n" for i in range(129))
        )
    else:
        path.write_bytes(canonical_json({"a" * 32768: 1}) + b"\n")
    with pytest.raises(ValueError, match="schema"):
        ds.stream_sign_jsonl(path, "key", timestamp=0)
    assert sidecar.read_bytes() == before
    assert not list(tmp_path.glob(".aegismark-jsonl-*"))


def test_explicit_pin_and_keyring_both_must_trust_signer(tmp_path, keys):
    path = tmp_path / "rows.jsonl"
    write_rows(path, 2)
    private, public = keys
    ds.stream_sign_jsonl(path, signing_key=private, timestamp=0)
    ring = Keyring.init_keyring(tmp_path / "ring.json")
    record = ring.add_key(public, "publisher", "owner", created_at=0)
    assert ds.stream_verify_jsonl(path, keyring=ring)["verification_passed"]
    _, wrong, _ = generate_ed25519_keypair()
    assert not ds.stream_verify_jsonl(path, public_key=wrong, keyring=ring)[
        "verification_passed"
    ]
    assert not ds.stream_verify_jsonl(path)["key_trusted"]
    ring.revoke_key(record.key_id, "revoked", timestamp=1)
    assert not ds.stream_verify_jsonl(path, public_key=public, keyring=ring)[
        "verification_passed"
    ]
    ds.stream_sign_jsonl(path, "key", timestamp=0)
    assert not ds.stream_verify_jsonl(path, "key", keyring=ring)["verification_passed"]


def test_signature_domain_separation_and_unauthenticated_index(tmp_path):
    path = tmp_path / "rows.jsonl"
    write_rows(path, 2)
    signed = ds.stream_sign_jsonl(path, "key", timestamp=0)
    sidecar = Path(signed["output"])
    data = json.loads(sidecar.read_bytes())
    modified = copy.deepcopy(data)
    modified["provenance"]["statement"]["owner"] = "forged"
    sidecar.write_bytes(canonical_json(modified))
    result = ds.stream_verify_jsonl(path, "key")
    assert not result["signature_valid"] and result["tampered_rows"] == []
    with pytest.raises(ValueError):
        ds.stream_sign_jsonl(path)
    with pytest.raises(ValueError):
        ds.stream_sign_jsonl(path, "key", signing_key=b"invalid")
    with pytest.raises(ValueError, match="overwrite"):
        ds.stream_sign_jsonl(path, "key", output=path)


@pytest.mark.parametrize("operation", ["sign", "verify", "profile"])
def test_large_corpus_memory_does_not_scale_with_row_count(
    tmp_path, monkeypatch, operation
):
    path = tmp_path / "rows.jsonl"
    write_rows(path, 18000)
    ds.stream_sign_jsonl(path, "key", timestamp=0)
    original = Path.open
    scans = []

    class BoundedReader:
        def __init__(self, stream):
            self.stream = stream

        def __getattr__(self, name):
            return getattr(self.stream, name)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def readline(self, size=-1):
            assert 0 < size <= ds.DEFAULT_MAX_LINE_BYTES + 1
            return self.stream.readline(size)

        def read(self, *args):
            raise AssertionError("corpus must be consumed only with bounded readline")

    def guarded(self, *args, **kwargs):
        stream = original(self, *args, **kwargs)
        if self == path:
            scans.append(1)
            return BoundedReader(stream)
        return stream

    monkeypatch.setattr(Path, "open", guarded)
    tracemalloc.start()
    try:
        if operation == "sign":
            ds.stream_sign_jsonl(path, "key", timestamp=0)
        elif operation == "verify":
            assert ds.stream_verify_jsonl(path, "key")["verification_passed"]
        else:
            assert ds.profile_jsonl_corpus(path)["unique_row_count"] == 18000
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert scans == [1]
    assert peak < 3 * 1024 * 1024


def test_file_change_is_rejected_before_sidecar_publication(tmp_path, monkeypatch):
    path = tmp_path / "rows.jsonl"
    write_rows(path, 2)
    original = ds._snapshot

    def changed(source, stream):
        before = original(source, stream)
        with original_open(source, "ab") as output:
            output.write(b"{}\n")
        return before

    original_open = Path.open
    monkeypatch.setattr(ds, "_snapshot", changed)
    with pytest.raises(ValueError, match="changed"):
        ds.stream_sign_jsonl(path, "key", timestamp=0)
    assert not Path(str(path) + ".aegismark-dataset-stream.json").exists()


def test_cli_stream_profile_secret_file_and_failure_exits(tmp_path, capsys, keys):
    path = tmp_path / "rows.jsonl"
    write_rows(path, 3)
    secret = tmp_path / "secret.txt"
    secret.write_text("fixture", encoding="utf-8")
    common = ["--input", str(path)]
    assert (
        main(
            [
                "dataset",
                "stream-sign",
                *common,
                "--secret-file",
                str(secret),
                "--timestamp",
                "0",
            ]
        )
        == 0
    )
    signed = json.loads(capsys.readouterr().out)
    assert signed["output"].endswith(".aegismark-dataset-stream.json")
    assert (
        main(["dataset", "stream-verify", *common, "--secret-file", str(secret)]) == 0
    )
    assert json.loads(capsys.readouterr().out)["verification_passed"]
    assert main(["dataset", "stream-verify", *common, "--secret", "wrong"]) == 1
    assert not json.loads(capsys.readouterr().out)["verification_passed"]
    assert main(["dataset", "profile", *common]) == 0
    assert json.loads(capsys.readouterr().out)["row_count"] == 3
    output = tmp_path / "profile.md"
    assert (
        main(
            [
                "dataset",
                "profile",
                *common,
                "--format",
                "markdown",
                "--output",
                str(output),
            ]
        )
        == 0
    )
    assert output.read_text(encoding="utf-8") == capsys.readouterr().out
    assert main(["dataset", "profile", *common, "--output", str(path)]) == 2
    capsys.readouterr()
    assert (
        main(
            [
                "dataset",
                "stream-sign",
                *common,
                "--secret-file",
                str(secret),
                "--output",
                str(secret),
            ]
        )
        == 2
    )
    capsys.readouterr()
    private, public = keys
    priv, pub = tmp_path / "private.pem", tmp_path / "public.pem"
    priv.write_bytes(private)
    pub.write_bytes(public)
    assert main(["dataset", "stream-sign", *common, "--signing-key", str(priv)]) == 0
    capsys.readouterr()
    assert main(["dataset", "stream-verify", *common, "--public-key", str(pub)]) == 0
    assert json.loads(capsys.readouterr().out)["verification_passed"]
