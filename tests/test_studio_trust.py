"""Real HTTP trust workspace, bounded uploads, signed anchors and disk-free use."""

from __future__ import annotations

import copy
import http.client
import json
import threading
from pathlib import Path

import pytest

from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.trust import Keyring
from aegismark.trust.transparency import parse_log_bytes, verify_log_bytes
from aegismark.web.studio import HTML, create_server
from aegismark.web.trust import (
    MAX_TRUST_BODY_BYTES,
    MAX_TRUST_ENTRIES,
    MAX_TRUST_KEYRING_BYTES,
    MAX_TRUST_LOG_BYTES,
    verify_trust_request,
)


@pytest.fixture(scope="module")
def port():
    with create_server(port=0) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join(timeout=5)
            assert not worker.is_alive()


def post(port, data=None, *, raw=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        connection.request(
            "POST",
            "/api/trust/verify-log",
            raw if raw is not None else json.dumps(data).encode(),
            headers or {"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        assert response.getheader("Cache-Control") == "no-store"
        assert "connect-src 'self'" in response.getheader("Content-Security-Policy")
        return response.status, json.loads(response.read())
    finally:
        connection.close()


@pytest.fixture(scope="module")
def inputs():
    result = verify_trust_request({"demo": True})
    assert result["authenticated"] and result["verification_passed"]
    return result["demo_inputs"]


@pytest.mark.parametrize("representation", ["object", "json-text"])
@pytest.mark.parametrize("index", [0, 1, 2])
def test_live_signed_checkpoint_and_generated_inclusion_proof(
    port, inputs, representation, index
) -> None:
    data = copy.deepcopy(inputs)
    data["index"] = index
    if representation == "json-text":
        for key in ("keyring", "checkpoint"):
            data[key] = json.dumps(data[key])
    status, result = post(port, data)
    assert status == 200 and result["verification_passed"] and result["authenticated"]
    assert result["key_count"] == 1
    proof = result["inclusion"]
    assert proof["index"] == index and proof["tree_size"] == 3
    assert proof["verification_passed"] and proof["authenticated"]
    data["proof"] = proof
    status, checked = post(port, data)
    assert status == 200 and checked["proof_valid"] and checked["verification_passed"]


@pytest.mark.parametrize("state", ["active", "revoked", "unknown"])
@pytest.mark.parametrize("pin", ["none", "correct", "wrong"])
def test_policy_and_full_key_pin_cannot_bypass_revocation(
    port, inputs, state, pin
) -> None:
    data = copy.deepcopy(inputs)
    if pin == "correct":
        data["public_key_pem"] = data["keyring"]["keys"][0]["public_key_pem"]
    elif pin == "wrong":
        data["public_key_pem"] = generate_ed25519_keypair()[1].decode()
    if state == "unknown":
        data["keyring"]["keys"] = []
    elif state == "revoked":
        data["keyring"]["keys"][0].update(
            status="revoked", revoked_at=4, revocation_reason="operator revocation"
        )
    status, result = post(port, data)
    trusted = state == "active" and pin != "wrong"
    assert status == 200 and result["verification_passed"] is trusted
    assert result["authenticated"] is trusted
    if not trusted:
        assert not result["log"]["key_trusted"]


@pytest.mark.parametrize("change", ["root", "size", "timestamp", "signature"])
def test_modified_checkpoint_is_rejected(port, inputs, change) -> None:
    data = copy.deepcopy(inputs)
    anchor = data["checkpoint"]
    if change == "root":
        anchor["merkle_root"] = "0" * 64
    elif change == "size":
        anchor["tree_size"] = 4
    elif change == "timestamp":
        anchor["timestamp"] += 1
    else:
        import base64

        anchor["signature_b64"] = base64.b64encode(bytes(64)).decode()
    status, result = post(port, data)
    assert status == 200 and not result["verification_passed"]
    assert not result["authenticated"]


@pytest.mark.parametrize(
    "change",
    [
        "root",
        "size",
        "entry",
        "index",
        "sibling",
        "missing-node",
        "extra-node",
        "wrong-tree",
    ],
)
def test_submitted_proof_must_match_this_snapshot(port, inputs, change) -> None:
    data = copy.deepcopy(inputs)
    proof = verify_trust_request(data)["inclusion"]
    if change in {"root", "entry"}:
        proof["merkle_root" if change == "root" else "entry_hash"] = "0" * 64
    elif change == "size":
        proof["tree_size"] += 1
    elif change == "index":
        proof["index"] = 1
    elif change == "sibling":
        proof["proof"][0] = "0" * 64
    elif change == "missing-node":
        proof["proof"].pop()
    elif change == "extra-node":
        proof["proof"].append("0" * 64)
    else:
        # This is a valid proof of a different tree, but is not this log's proof.
        import hashlib

        proof.update(
            entry_hash="0" * 64,
            index=0,
            tree_size=1,
            proof=[],
            merkle_root=hashlib.sha256(b"\x00" + bytes(32)).hexdigest(),
        )
    data["proof"] = proof
    status, result = post(port, data)
    assert status == 200 and not result["proof_valid"]
    assert not result["verification_passed"] and result["log"]["verification_passed"]


def test_retained_prefix_proof_uses_the_same_checkpoint_size_and_root(
    port, inputs
) -> None:
    data = copy.deepcopy(inputs)
    # Keep the original 3-entry anchor, then append one legitimate test entry.
    import hashlib

    from aegismark.trust.transparency import ENTRY_DOMAIN

    entries = parse_log_bytes(data["log_jsonl"].encode())
    entry = {
        **entries[-1],
        "index": 3,
        "timestamp": 4,
        "prev_entry_hash": entries[-1]["entry_hash"],
    }
    del entry["entry_hash"]
    entry["entry_hash"] = hashlib.sha256(
        ENTRY_DOMAIN + canonical_json(entry)
    ).hexdigest()
    data["log_jsonl"] += canonical_json(entry).decode() + "\n"
    status, result = post(port, data)
    assert status == 200 and result["authenticated"]
    assert result["log"]["tree_size"] == 4 and not result["log"]["tail_protected"]
    assert result["inclusion"]["tree_size"] == 3
    assert result["inclusion"]["merkle_root"] == data["checkpoint"]["merkle_root"]
    assert result["inclusion"]["authenticated"]
    data["index"] = 3
    assert post(port, data)[0] == 400


def test_truncated_log_cannot_pass_a_retained_checkpoint(port, inputs) -> None:
    data = copy.deepcopy(inputs)
    data["log_jsonl"] = "\n".join(data["log_jsonl"].splitlines()[:2]) + "\n"
    status, result = post(port, data)
    assert status == 200 and not result["verification_passed"]
    assert "truncated" in result["log"]["reason"]


@pytest.mark.parametrize("anchor", [False, True])
def test_unanchored_and_unsigned_consistency_never_claim_authentication(
    port, inputs, anchor
) -> None:
    data = {"log_jsonl": inputs["log_jsonl"], "index": 1}
    if anchor:
        data["checkpoint"] = {
            **inputs["checkpoint"],
            "signer_key_id": None,
            "signature_b64": None,
        }
    status, result = post(port, data)
    assert status == 200 and result["verification_passed"]
    assert not result["authenticated"] and not result["inclusion"]["authenticated"]
    assert result["log"]["anchored"] is anchor


BAD_INPUTS = [
    {},
    {"demo": 1},
    {"demo": True, "log_jsonl": ""},
    {"log_path": "C:/secret"},
    {"keyring": "C:/secret"},
    {"keyring": []},
    {"keyring": {}},
    {"keyring": '{"schema_version":1,"schema_version":1,"keys":[]}'},
    {"keyring": {"schema_version": True, "keys": []}},
    {"log_jsonl": []},
    {"log_jsonl": 3},
    {"log_jsonl": None},
    {"log_jsonl": "{}"},
    {"log_jsonl": "{}\n"},
    {"log_jsonl": "\n"},
    {"log_jsonl": "", "index": True},
    {"log_jsonl": "", "index": -1},
    {"log_jsonl": "", "index": 0},
    {"log_jsonl": "", "index": "1"},
    {"log_jsonl": "", "index": 1.5},
    {"log_jsonl": "", "index": 2**64},
    {"log_jsonl": "", "checkpoint": "C:/secret"},
    {"log_jsonl": "", "checkpoint": {}},
    {"log_jsonl": "", "proof": {}},
    {"log_jsonl": "", "proof": []},
    {"log_jsonl": "", "public_key_pem": 3},
    {"log_jsonl": "", "public_key_pem": "x" * 4097},
    {"keyring": {"schema_version": 1, "keys": []}, "proof": {}},
]


@pytest.mark.parametrize("data", BAD_INPUTS)
def test_invalid_trust_requests_return_bounded_json_errors(port, data) -> None:
    status, result = post(port, data)
    assert status == 400 and isinstance(result["error"], str)


@pytest.mark.parametrize(
    "raw",
    [
        b'{"log_jsonl":"","log_jsonl":""}',
        b'{"log_jsonl":NaN}',
        b'{"log_jsonl":Infinity}',
        b"[]",
        b"null",
        b"\xff",
        b"{",
    ],
)
def test_invalid_json_protocol_is_rejected(port, raw) -> None:
    assert post(port, raw=raw)[0] == 400


@pytest.mark.parametrize(
    "field,limit",
    [
        ("log_jsonl", MAX_TRUST_LOG_BYTES),
        ("keyring", MAX_TRUST_KEYRING_BYTES),
        ("checkpoint", 16384),
        ("proof", 16384),
    ],
)
def test_per_field_limits_precede_parsing(port, field, limit) -> None:
    status, result = post(port, {"log_jsonl": "", field: " " * (limit + 1)})
    assert status == 400 and "exceeds" in result["error"]


def test_route_body_limit_precedes_body_read(port) -> None:
    status, result = post(
        port,
        raw=b"",
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(MAX_TRUST_BODY_BYTES + 1),
        },
    )
    assert status == 413 and "exceeds" in result["error"]


def test_entry_count_is_bounded_before_parsing_more_entries(inputs) -> None:
    with pytest.raises(ValueError, match="entry limit"):
        parse_log_bytes(inputs["log_jsonl"].encode(), max_entries=2)
    assert MAX_TRUST_ENTRIES == 2048


def test_demo_and_uploaded_verification_never_read_or_write_files(
    monkeypatch, inputs
) -> None:
    def forbidden(*args, **kwargs):
        raise AssertionError("trust endpoint attempted filesystem access")

    monkeypatch.setattr(Path, "read_bytes", forbidden)
    monkeypatch.setattr(Path, "write_bytes", forbidden)
    monkeypatch.setattr(Path, "stat", forbidden)
    monkeypatch.setattr("aegismark.io_utils.atomic_write", forbidden)
    assert verify_trust_request(inputs)["verification_passed"]
    assert verify_trust_request({"demo": True})["verification_passed"]


def test_memory_policy_is_read_only_and_still_inspectable(inputs) -> None:
    policy = Keyring.from_json(canonical_json(inputs["keyring"]))
    assert policy.path is None and policy.to_dict() == inputs["keyring"]
    with pytest.raises(ValueError, match="read-only"):
        policy.revoke_key(policy.keys[0].key_id, "test", timestamp=4)
    result = verify_trust_request({"keyring": inputs["keyring"]})
    assert result["verification_scope"] == "keyring-structure-only"
    assert result["verification_passed"] and not result["authenticated"]


def test_memory_log_never_treats_policy_or_checkpoint_text_as_a_filename(
    inputs,
) -> None:
    result = verify_log_bytes(inputs["log_jsonl"].encode(), checkpoint="C:/secret")
    assert not result["verification_passed"]
    result = verify_log_bytes(inputs["log_jsonl"].encode(), keyring="C:/secret")
    assert not result["verification_passed"] and "snapshot" in result["reason"]


def test_ninth_tab_is_bilingual_local_and_has_accessible_controls() -> None:
    assert HTML.count('role="tab"') == 9
    for value in (
        "信任库与透明日志",
        "Trust & Transparency",
        "trust/verify-log",
        "trust-keyring",
        "trust-log",
        "trust-checkpoint",
        "trust-proof",
        "trust-index",
        "trust-public-key",
        "Download verification JSON",
        'data-tab="trust"',
    ):
        assert value in HTML
    assert "<script src=" not in HTML and "https://cdn" not in HTML
    assert "innerHTML" not in HTML
