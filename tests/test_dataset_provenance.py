"""Adversarial canonical rows, trust pins and offline sampled row watermarks."""

from __future__ import annotations

import csv
import io
import json
import random
from pathlib import Path

import pytest

from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.dataset import (
    detect_dataset,
    read_dataset_provenance,
    sign_dataset,
    verify_dataset,
    watermark_dataset,
)
from aegismark.trust import Keyring

FORMATS = ("jsonl", "csv", "tsv")


@pytest.fixture(scope="module")
def dataset_keys():
    private, public, _ = generate_ed25519_keypair()
    return private, public


def write_rows(path: Path, rows: list[dict], *, newline="\n") -> None:
    if path.suffix == ".jsonl":
        raw = (
            newline.join(json.dumps(row, ensure_ascii=False) for row in rows) + newline
        )
    else:
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(
            stream,
            fieldnames=["id", "text", "other"],
            delimiter="," if path.suffix == ".csv" else "\t",
            lineterminator=newline,
        )
        writer.writeheader()
        writer.writerows(rows)
        raw = stream.getvalue()
    path.write_bytes(raw.encode("utf-8"))


def corpus(count=12):
    return [
        {"id": str(i), "text": f'原始 row {i}, "quoted"\tvalue', "other": "keep"}
        for i in range(count)
    ]


def mechanisms(algorithm, keys):
    private, public = keys
    if algorithm == "hmac":
        return {"secret": "dataset-fixture"}, {"secret": "dataset-fixture"}
    return {"signing_key": private}, {"public_key": public}


@pytest.mark.parametrize("format", FORMATS)
@pytest.mark.parametrize("algorithm", ("hmac", "ed25519"))
@pytest.mark.parametrize("edit", ("modify", "insert", "delete", "swap"))
@pytest.mark.parametrize("position", (0, 5, 10))
def test_exact_row_localization(
    tmp_path, dataset_keys, format, algorithm, edit, position
):
    path = tmp_path / ("corpus." + format)
    rows = corpus()
    write_rows(path, rows)
    signing, verifying = mechanisms(algorithm, dataset_keys)
    signed = sign_dataset(path, timestamp=1, **signing)
    envelope = read_dataset_provenance(signed["output"])
    assert envelope["statement"]["row_count"] == 12
    assert verify_dataset(path, **verifying)["verification_passed"]
    if edit == "modify":
        rows[position]["text"] += " changed"
    elif edit == "insert":
        rows.insert(position, {"id": "new", "text": "inserted", "other": "keep"})
    elif edit == "delete":
        rows.pop(position)
    else:
        rows[position], rows[position + 1] = rows[position + 1], rows[position]
    write_rows(path, rows)
    verdict = verify_dataset(path, **verifying)
    assert not verdict["verification_passed"] and verdict["signature_valid"]
    assert not verdict["content_matches"]
    if edit == "modify":
        assert verdict["modified_rows"] == [position]
        assert not verdict["inserted_rows"] and not verdict["deleted_rows"]
    elif edit == "insert":
        assert verdict["inserted_rows"] == [position]
        assert not verdict["modified_rows"] and not verdict["deleted_rows"]
    elif edit == "delete":
        assert verdict["deleted_rows"] == [position]
        assert not verdict["modified_rows"] and not verdict["inserted_rows"]
    else:
        assert verdict["reordered_rows"]
        assert not verdict["inserted_rows"] and not verdict["deleted_rows"]


@pytest.mark.parametrize("format", FORMATS)
@pytest.mark.parametrize("algorithm", ("hmac", "ed25519"))
def test_normalization_and_reproducibility(tmp_path, dataset_keys, format, algorithm):
    path = tmp_path / ("corpus." + format)
    rows = corpus()
    write_rows(path, rows)
    signing, verifying = mechanisms(algorithm, dataset_keys)
    result = sign_dataset(path, timestamp=17, **signing)
    original = Path(result["output"]).read_bytes()
    sign_dataset(path, timestamp=17, **signing)
    assert Path(result["output"]).read_bytes() == original
    write_rows(
        path, [dict(reversed(list(row.items()))) for row in rows], newline="\r\n"
    )
    verified = verify_dataset(path, **verifying)
    assert verified["verification_passed"] and not verified["byte_matches"]
    assert verified["schema_matches"]
    if format == "jsonl":
        path.write_bytes(b"\xef\xbb\xbf\n" + path.read_bytes() + b"\n")
        assert verify_dataset(path, **verifying)["verification_passed"]


@pytest.mark.parametrize("format", FORMATS)
@pytest.mark.parametrize("stealth", (False, True))
@pytest.mark.parametrize("algorithm", ("hmac", "ed25519"))
@pytest.mark.parametrize("seed", range(10))
def test_twenty_percent_random_subset_survives(
    tmp_path, dataset_keys, format, stealth, algorithm, seed
):
    source = tmp_path / ("source." + format)
    marked = tmp_path / ("marked." + format)
    sampled = tmp_path / ("sampled." + format)
    rows = corpus(50)
    write_rows(source, rows)
    signing, verifying = mechanisms(algorithm, dataset_keys)
    first = watermark_dataset(
        source, output=marked, columns=["text"], stealth=stealth, timestamp=8, **signing
    )
    raw = marked.read_bytes()
    watermark_dataset(
        source, output=marked, columns=["text"], stealth=stealth, timestamp=8, **signing
    )
    assert marked.read_bytes() == raw and first["watermarked_rows"] == 50
    if format == "jsonl":
        loaded = [json.loads(line) for line in raw.decode().split("\n") if line]
    else:
        loaded = list(
            csv.DictReader(
                io.StringIO(raw.decode(), newline=""),
                delimiter="," if format == "csv" else "\t",
            )
        )
    assert all(set(row) == {"id", "text", "other"} for row in loaded)
    assert [row["other"] for row in loaded] == [row["other"] for row in rows]
    indices = random.Random(seed).sample(range(50), 10)
    write_rows(sampled, [loaded[i] for i in indices])
    source.unlink()
    marked.unlink()
    result = detect_dataset(sampled, **verifying)
    assert result["verification_passed"] and result["confidence"] == 1.0
    assert result["recovered_row_indices"] == sorted(indices)
    assert result["provenances"][0]["source_row_count"] == 50


@pytest.mark.parametrize("format", FORMATS)
@pytest.mark.parametrize("stealth", (False, True))
def test_watermark_cell_tamper_copy_and_wrong_secret(tmp_path, format, stealth):
    source = tmp_path / ("source." + format)
    marked = tmp_path / ("marked." + format)
    write_rows(source, corpus())
    watermark_dataset(
        source,
        "right",
        output=marked,
        columns=["text", "other"],
        stealth=stealth,
        timestamp=1,
    )
    assert not detect_dataset(marked, "wrong")["verification_passed"]
    raw = marked.read_text(encoding="utf-8")
    marked.write_text(
        raw.replace("原始 row 5", "edited row 5"), encoding="utf-8", newline=""
    )
    detected = detect_dataset(marked, "right")
    assert not detected["verification_passed"] and detected["modified_rows"] == [5]


@pytest.mark.parametrize("format", FORMATS)
@pytest.mark.parametrize("operation", ("sign", "watermark"))
def test_keyring_revocation_and_explicit_pin_fail_closed(
    tmp_path, dataset_keys, format, operation
):
    private, public = dataset_keys
    _, wrong, _ = generate_ed25519_keypair()
    source = tmp_path / ("source." + format)
    write_rows(source, corpus())
    keyring = Keyring.init_keyring(tmp_path / "trust.json")
    keyring.add_key(public, "fixture", "owner", created_at=0)
    if operation == "sign":
        sign_dataset(source, signing_key=private, timestamp=1)
        verify = verify_dataset
    else:
        marked = tmp_path / ("marked." + format)
        watermark_dataset(
            source, signing_key=private, output=marked, columns=["text"], timestamp=1
        )
        source = marked
        verify = detect_dataset
    assert not verify(source)["verification_passed"]
    assert verify(source, keyring=keyring)["verification_passed"]
    assert not verify(source, keyring=keyring, public_key=wrong)["verification_passed"]
    keyring.revoke_key(public, "test revocation", timestamp=2)
    result = verify(source, keyring=keyring, public_key=public)
    assert not result["verification_passed"]
    if operation == "sign":
        assert not result["key_trusted"] and result["trust_state"] == "revoked"


@pytest.mark.parametrize("format", FORMATS)
@pytest.mark.parametrize("mutation", ("digest", "root", "count", "signature", "schema"))
def test_sidecar_corruption_never_localizes_untrusted_rows(tmp_path, format, mutation):
    source = tmp_path / ("source." + format)
    write_rows(source, corpus())
    output = Path(sign_dataset(source, "key", timestamp=0)["output"])
    value = json.loads(output.read_bytes())
    statement = value["provenance"]["statement"]
    if mutation == "digest":
        value["row_digests"][0] = "0" * 64
    elif mutation == "root":
        statement["row_merkle_root"] = "0" * 64
    elif mutation == "count":
        statement["row_count"] = True
    elif mutation == "schema":
        statement["columns"].append("injected")
    else:
        value["provenance"]["signature_b64"] = "AAAA"
    output.write_text(json.dumps(value), encoding="utf-8")
    result = verify_dataset(source, "key")
    assert not result["verification_passed"]
    assert not result["modified_rows"] and not result["inserted_rows"]


@pytest.mark.parametrize(
    "raw", (b'{"x":1,"x":2}\n', b'{"x":NaN}\n', b"[]\n", b"null\n", b"\xff")
)
def test_rejects_invalid_jsonl(tmp_path, raw):
    path = tmp_path / "source.jsonl"
    path.write_bytes(raw)
    with pytest.raises(ValueError):
        sign_dataset(path, "key")


@pytest.mark.parametrize(
    "raw", (b"a,a\n1,2\n", b"a,b\n1\n", b"\n", b'a,b\n"unterminated')
)
@pytest.mark.parametrize("format", ("csv", "tsv"))
def test_rejects_malformed_tables(tmp_path, raw, format):
    path = tmp_path / ("source." + format)
    path.write_bytes(raw.replace(b",", b"\t") if format == "tsv" else raw)
    with pytest.raises(ValueError):
        sign_dataset(path, "key")


@pytest.mark.parametrize(
    "density", (0, -1, 1.1, True, float("nan"), float("inf"), "0.5")
)
def test_density_validation(tmp_path, density):
    path = tmp_path / "source.jsonl"
    write_rows(path, corpus())
    with pytest.raises(ValueError):
        watermark_dataset(
            path,
            "key",
            output=tmp_path / "marked.jsonl",
            columns=["text"],
            density=density,
        )


def test_sparse_density_and_heterogeneous_json_subset(tmp_path):
    path = tmp_path / "source.jsonl"
    rows = [{"text": "row", "extra": 1}, {"text": "second"}]
    write_rows(path, rows)
    marked = tmp_path / "marked.jsonl"
    watermark_dataset(path, "key", output=marked, columns=["text"], timestamp=0)
    sampled = tmp_path / "sample.jsonl"
    sampled.write_bytes(marked.read_bytes().split(b"\n")[1] + b"\n")
    assert detect_dataset(sampled, "key")["verification_passed"]
    write_rows(path, corpus(100))
    result = watermark_dataset(
        path, "key", output=marked, columns=["text"], density=0.5, timestamp=0
    )
    assert 0 < result["watermarked_rows"] < 100
    assert (
        detect_dataset(marked, "key")["confidence"] == result["watermarked_rows"] / 100
    )


@pytest.mark.parametrize("format", FORMATS)
def test_empty_corpus_and_input_protection(tmp_path, format):
    source = tmp_path / ("source." + format)
    write_rows(source, [])
    sign_dataset(source, "key", timestamp=0)
    assert verify_dataset(source, "key")["verification_passed"]
    with pytest.raises(ValueError, match="overwrite"):
        sign_dataset(source, "key", output=source)


def test_jsonl_line_separator_and_nested_values(tmp_path):
    source = tmp_path / "source.jsonl"
    write_rows(
        source, [{"text": "a\u2028b\u0085c", "nested": {"list": [1, None, True]}}]
    )
    sign_dataset(source, "key", timestamp=0)
    assert verify_dataset(source, "key")["verification_passed"]


@pytest.mark.parametrize("stealth", (False, True))
@pytest.mark.parametrize("mutation", ("transplant", "mixed", "malformed", "unmarked"))
def test_marker_transplant_mixed_provenance_and_removal(tmp_path, stealth, mutation):
    from aegismark.dataset import _strip

    source, marked = tmp_path / "source.jsonl", tmp_path / "marked.jsonl"
    write_rows(source, corpus())
    watermark_dataset(
        source,
        "key",
        output=marked,
        columns=["text"],
        stealth=stealth,
        owner="first",
        timestamp=0,
    )
    rows = [json.loads(line) for line in marked.read_bytes().splitlines()]
    if mutation == "transplant":
        marker = rows[0]["text"][len(corpus()[0]["text"]) :]
        rows[1]["text"] = corpus()[1]["text"] + marker
    elif mutation == "mixed":
        other = tmp_path / "other.jsonl"
        watermark_dataset(
            source,
            "key",
            output=other,
            columns=["text"],
            stealth=stealth,
            owner="second",
            timestamp=0,
        )
        rows[1] = json.loads(other.read_bytes().splitlines()[1])
    elif mutation == "malformed":
        rows[1]["text"] += "[aegismark:v1:truncated"
    else:
        rows[1]["text"] = _strip(rows[1]["text"])
    write_rows(marked, rows)
    result = detect_dataset(marked, "key")
    if mutation == "unmarked":
        assert result["verification_passed"] and result["unmarked_rows"] == [1]
        assert result["confidence"] == 11 / 12
    else:
        assert not result["verification_passed"]
        if mutation == "transplant":
            assert result["modified_rows"] == [1]
        if mutation == "mixed":
            assert len(result["provenances"]) == 2


@pytest.mark.parametrize("format", FORMATS)
def test_cell_whitespace_is_content_and_duplicate_rows_are_counted(tmp_path, format):
    source = tmp_path / ("source." + format)
    rows = corpus()
    rows[3] = dict(rows[2])
    write_rows(source, rows)
    sign_dataset(source, "key", timestamp=0)
    rows[0]["text"] += " "
    write_rows(source, rows)
    assert verify_dataset(source, "key")["modified_rows"] == [0]
    rows[0]["text"] = rows[0]["text"][:-1]
    rows.pop(3)
    write_rows(source, rows)
    result = verify_dataset(source, "key")
    assert len(result["deleted_rows"]) == 1
    assert not result["modified_rows"] and not result["inserted_rows"]


def test_ndjson_and_explicit_format_override(tmp_path):
    source = tmp_path / "source.ndjson"
    source.write_bytes(b'{"text":"fixture"}\n')
    sign_dataset(source, "key", timestamp=0)
    assert verify_dataset(source, "key")["verification_passed"]
    renamed = tmp_path / "opaque.bin"
    renamed.write_bytes(source.read_bytes())
    sign_dataset(renamed, "key", format="jsonl", timestamp=0)
    assert verify_dataset(renamed, "key")["verification_passed"]
