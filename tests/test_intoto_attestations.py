"""Independent DSSE interoperability, source scopes and offline publisher policy."""

from __future__ import annotations

import base64
import copy
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import serialization

from aegismark.attest import (
    PAYLOAD_TYPE,
    PREDICATE_TYPE,
    STATEMENT_TYPE,
    dsse_pae,
    export_intoto,
    read_intoto,
    verify_intoto,
)
from aegismark.crypto import create_payload
from aegismark.crypto.asymmetric import (
    canonical_json,
    generate_ed25519_keypair,
    sign_provenance_receipt,
)
from aegismark.crypto.statements import sign_statement
from aegismark.stream import sign_stream
from aegismark.trust import Keyring, key_id

SECRET = "intoto-test-fixture"


@pytest.fixture
def keys():
    return generate_ed25519_keypair()[:2]


@pytest.fixture
def receipt(tmp_path):
    path = tmp_path / "模型.onnx"
    path.write_bytes(b"synthetic weight bytes")
    return sign_stream(path, SECRET, chunk_size=3, timestamp=0)["provenance"]


def independent_pae(payload):
    return (
        b"DSSEv1 28 application/vnd.in-toto+json "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def signed_payload(private, payload):
    key = serialization.load_pem_private_key(private, password=None)
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode(),
        "signatures": [
            {"sig": base64.b64encode(key.sign(independent_pae(payload))).decode()}
        ],
    }


@pytest.mark.parametrize(
    "type,body,expected",
    [
        (
            "http://example.com/HelloWorld",
            b"hello world",
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world",
        ),
        ("", b"", b"DSSEv1 0  0 "),
        (
            "模型",
            "字节".encode(),
            b"DSSEv1 6 " + "模型".encode() + b" 6 " + "字节".encode(),
        ),
    ],
)
def test_pae_published_vector_and_utf8_lengths(type, body, expected):
    assert dsse_pae(type, body) == expected


def test_export_standard_fields_and_independent_ed25519_verification(receipt, keys):
    envelope = export_intoto(receipt, keys[0], secret=SECRET, subject_name="model.onnx")
    assert set(envelope) == {"payloadType", "payload", "signatures"}
    assert envelope["payloadType"] == PAYLOAD_TYPE
    assert envelope["signatures"][0]["keyid"] == key_id(keys[1])
    payload = base64.b64decode(envelope["payload"])
    key = serialization.load_pem_public_key(keys[1])
    key.verify(
        base64.b64decode(envelope["signatures"][0]["sig"]), independent_pae(payload)
    )
    statement = json.loads(payload)
    assert (
        statement["_type"] == STATEMENT_TYPE
        and statement["predicateType"] == PREDICATE_TYPE
    )
    assert statement["predicate"]["receipt"] == receipt
    assert statement["subject"] == [
        {
            "name": "model.onnx",
            "digest": {"sha256": receipt["statement"]["whole_sha256"]},
        }
    ]
    result = verify_intoto(envelope, public_key=keys[1])
    assert result["verification_passed"] and result["statement"] == statement
    assert not verify_intoto(envelope)["verification_passed"]
    assert not verify_intoto(envelope, public_key=generate_ed25519_keypair()[1])[
        "verification_passed"
    ]


def test_hmac_source_requires_correct_secret_before_export(receipt, keys):
    for secret in (None, "wrong"):
        with pytest.raises(ValueError, match="source receipt verification failed"):
            export_intoto(receipt, keys[0], secret=secret)


@pytest.mark.parametrize(
    "modality", ["image", "python", "markdown", "repository", "media_batch"]
)
def test_all_legacy_signed_receipt_modalities_export_without_embedding_secret(
    keys, modality
):
    receipt = sign_provenance_receipt(
        keys[0],
        modality=modality,
        owner="Publisher",
        artifact_sha256="ab" * 32,
        watermark_payload=create_payload(SECRET, "Publisher", "asset", 0),
        secret=SECRET,
    )
    envelope = export_intoto(receipt, keys[0])
    result = verify_intoto(envelope, public_key=keys[1])
    assert result["verification_passed"]
    assert result["statement"]["subject"][0]["digest"]["sha256"] == "ab" * 32
    assert (
        result["statement"]["predicate"]["verification_scope"] == "exact-artifact-bytes"
    )


@pytest.mark.parametrize(
    "kind,context,field,scope",
    [
        ("pdf", "pdf", "body_sha256", "original-pdf-prefix-bytes"),
        ("office", "office", "inventory_sha256", "canonical-office-member-inventory"),
        ("svg", "svg", "artwork_sha256", "canonical-svg-artwork"),
        ("aegismark-audio-receipt", "audio-receipt", "pcm_sha256", "pcm-sample-bytes"),
        ("sbom", "sbom", "document_sha256", "canonical-unattested-sbom"),
    ],
)
@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
def test_structured_receipt_digests_keep_original_scope(
    keys, kind, context, field, scope, algorithm
):
    # Protocol-level receipts isolate export from media extraction, tested separately.
    credentials = (
        {"secret": SECRET} if algorithm == "hmac" else {"signing_key": keys[0]}
    )
    receipt = sign_statement(
        {"schema_version": 1, "kind": kind, field: "ba" * 32}, context, **credentials
    )
    envelope = export_intoto({"receipt": receipt}, keys[0], secret=SECRET)
    result = verify_intoto(envelope, public_key=keys[1])
    assert result["verification_passed"]
    predicate = result["statement"]["predicate"]
    assert predicate["verification_scope"] == scope and predicate["source_kind"] == kind


@pytest.mark.parametrize("empty", [False, True])
def test_bundle_exports_each_file_or_explicitly_attests_empty_receipt(keys, empty):
    files = (
        []
        if empty
        else [
            {"path": "model.gguf", "sha256": "12" * 32},
            {"path": "data.tar.gz", "sha256": "34" * 32},
        ]
    )
    receipt = sign_statement(
        {"kind": "aegismark-bundle", "files": files}, "bundle", signing_key=keys[0]
    )
    result = verify_intoto(export_intoto(receipt, keys[0]), public_key=keys[1])
    assert result["verification_passed"]
    statement = result["statement"]
    if empty:
        assert statement["predicate"]["verification_scope"] == "canonical-receipt-bytes"
        assert (
            statement["subject"][0]["digest"]["sha256"]
            == hashlib.sha256(canonical_json(receipt)).hexdigest()
        )
    else:
        assert [s["name"] for s in statement["subject"]] == [f["path"] for f in files]
        with pytest.raises(ValueError, match="single-subject"):
            export_intoto(receipt, keys[0], subject_name="wrong")


@pytest.mark.parametrize("state", ["unknown", "active", "rotated", "revoked"])
@pytest.mark.parametrize("pin", ["none", "right", "wrong"])
def test_dsse_trust_store_never_bypasses_revocation_or_pins(
    tmp_path, receipt, keys, state, pin
):
    policy = Keyring.init_keyring(tmp_path / "policy.json")
    if state != "unknown":
        record = policy.add_key(keys[1], "fixture", "Publisher", created_at=0)
        if state == "rotated":
            policy.rotate_key(record.key_id, generate_ed25519_keypair()[1], timestamp=1)
        if state == "revoked":
            policy.revoke_key(record.key_id, "revoked fixture", timestamp=1)
    envelope = export_intoto(receipt, keys[0], secret=SECRET)
    pinned = (
        None
        if pin == "none"
        else (keys[1] if pin == "right" else generate_ed25519_keypair()[1])
    )
    result = verify_intoto(envelope, public_key=pinned, keyring=policy)
    assert result["verification_passed"] == (
        state in {"active", "rotated"} and pin != "wrong"
    )


@pytest.mark.parametrize("hint", ["", "unknown", "a different key id", None])
def test_keyid_is_only_an_unauthenticated_hint(receipt, keys, hint):
    envelope = export_intoto(receipt, keys[0], secret=SECRET)
    if hint is None:
        envelope["signatures"][0].pop("keyid")
    else:
        envelope["signatures"][0]["keyid"] = hint
    assert verify_intoto(envelope, public_key=keys[1])["verification_passed"]


def test_standard_and_urlsafe_base64_and_extension_fields_are_accepted(receipt, keys):
    envelope = export_intoto(receipt, keys[0], secret=SECRET)
    envelope["payload"] = envelope["payload"].replace("+", "-").replace("/", "_")
    envelope["signatures"][0]["sig"] = (
        envelope["signatures"][0]["sig"].replace("+", "-").replace("/", "_")
    )
    envelope["extension"] = {"ignored": True}
    envelope["signatures"][0]["extension"] = "ignored"
    assert verify_intoto(envelope, public_key=keys[1])["verification_passed"]


def test_multisignature_accepts_a_valid_trusted_signature_after_invalid_one(
    receipt, keys
):
    envelope = export_intoto(receipt, keys[0], secret=SECRET)
    envelope["signatures"].insert(
        0, {"keyid": "unknown", "sig": base64.b64encode(b"0" * 64).decode()}
    )
    assert verify_intoto(envelope, public_key=keys[1])["verification_passed"]


def test_external_noncanonical_payload_is_verified_as_exact_bytes(receipt, keys):
    standard = export_intoto(receipt, keys[0], secret=SECRET)
    statement = json.loads(base64.b64decode(standard["payload"]))
    payload = (
        "\n " + json.dumps(statement, indent=4, ensure_ascii=False) + "\n"
    ).encode()
    envelope = signed_payload(keys[0], payload)
    result = verify_intoto(envelope, public_key=keys[1])
    assert result["verification_passed"] and result["statement"] == statement


@pytest.mark.parametrize(
    "field,value",
    [
        ("payloadType", "application/json"),
        ("payloadType", "Application/vnd.in-toto+json"),
        ("payload", "%%%"),
        ("payload", None),
        ("payload", ""),
        ("signatures", []),
        ("signatures", None),
        ("signatures", [None]),
        ("signatures", [{"sig": "%%%"}]),
        ("signatures", [{"sig": None}]),
        ("signatures", [{"sig": "", "keyid": 2}]),
    ],
)
def test_malformed_or_tampered_envelope_fails_closed(receipt, keys, field, value):
    envelope = export_intoto(receipt, keys[0], secret=SECRET)
    envelope[field] = value
    assert not verify_intoto(envelope, public_key=keys[1])["verification_passed"]


@pytest.mark.parametrize(
    "mutation",
    [
        "type",
        "predicate-type",
        "subject",
        "receipt-hash",
        "scope",
        "source-kind",
        "schema",
        "receipt",
    ],
)
def test_even_authentic_dsse_rejects_inconsistent_predicate_or_subject(
    receipt, keys, mutation
):
    envelope = export_intoto(receipt, keys[0], secret=SECRET)
    statement = json.loads(base64.b64decode(envelope["payload"]))
    if mutation == "type":
        statement["_type"] = "https://in-toto.io/Statement/v0.1"
    elif mutation == "predicate-type":
        statement["predicateType"] = "https://example.com/other"
    elif mutation == "subject":
        statement["subject"][0]["digest"]["sha256"] = "0" * 64
    elif mutation == "receipt-hash":
        statement["predicate"]["receipt_sha256"] = "0" * 64
    elif mutation == "scope":
        statement["predicate"]["verification_scope"] = "different"
    elif mutation == "source-kind":
        statement["predicate"]["source_kind"] = "pdf"
    elif mutation == "schema":
        statement["predicate"]["schema_version"] = True
    else:
        statement["predicate"]["receipt"] = None
    result = verify_intoto(
        signed_payload(keys[0], canonical_json(statement)), public_key=keys[1]
    )
    assert result["signature_valid"] and not result["verification_passed"]


@pytest.mark.parametrize(
    "payload", [b"{}", b"[]", b"\xff", b"{", b'{"x":NaN}', b'{"x":1,"x":2}']
)
def test_verified_bytes_still_need_strict_valid_json(keys, payload):
    result = verify_intoto(signed_payload(keys[0], payload), public_key=keys[1])
    assert result["signature_valid"] and not result["verification_passed"]


def test_modified_source_receipt_is_not_resigned(receipt, keys):
    changed = copy.deepcopy(receipt)
    changed["statement"]["whole_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="source receipt verification failed"):
        export_intoto(changed, keys[0], secret=SECRET)


def test_stream_sidecar_export_stays_small_and_checks_index(tmp_path, keys):
    artifact = tmp_path / "weights.bin"
    artifact.write_bytes(b"original" * 5000)
    output = sign_stream(artifact, signing_key=keys[0], chunk_size=1)
    envelope = export_intoto(output["output"], keys[0])
    assert len(canonical_json(envelope)) < 5000
    assert verify_intoto(envelope, public_key=keys[1])["verification_passed"]
    data = read_intoto(output["output"])
    data["chunk_digests"][0] = "0" * 64
    from pathlib import Path

    Path(output["output"]).write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid streaming sidecar"):
        export_intoto(output["output"], keys[0])
