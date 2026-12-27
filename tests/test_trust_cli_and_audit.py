"""End-to-end trust lifecycle, CLI artifacts and modality-specific enforcement."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from aegismark.audit import audit_directory, audit_exit_code, render_audit_json
from aegismark.cli import main
from aegismark.code import embed_code
from aegismark.crypto.asymmetric import (
    generate_ed25519_keypair,
    sign_artifact_receipt,
)
from aegismark.inspect import format_summary, inspect_artifact, to_c2pa_jsonld
from aegismark.office import embed_office, make_minimal_office
from aegismark.pdf import embed_pdf, make_minimal_pdf
from aegismark.trust import Keyring, key_id
from aegismark.trust.transparency import verify_inclusion_proof

SECRET = "trust-functional-test-secret"
STATES = ("active", "rotated", "revoked", "unknown")
KINDS = ("pdf", "docx", "xlsx", "pptx", "sbom", "bundle", "audio", "source")


@pytest.fixture(autouse=True)
def clear_secret_environment(monkeypatch) -> None:
    monkeypatch.delenv("AEGISMARK_SECRET", raising=False)


def policy_for(path: Path, public: bytes, state: str) -> Keyring:
    policy = Keyring.init_keyring(path)
    if state != "unknown":
        first = policy.add_key(public, "release", "Publisher", created_at=0)
        if state == "rotated":
            policy.rotate_key(first.key_id, generate_ed25519_keypair()[1], timestamp=1)
        elif state == "revoked":
            policy.revoke_key(first.key_id, "operator revoked signing key", timestamp=1)
    return policy


@pytest.fixture(scope="module")
def signed(tmp_path_factory, audio_wav) -> dict:
    from aegismark.audio import embed_audio
    from aegismark.bundle import create_bundle
    from aegismark.sbom import attest_sbom, generate_sbom

    root = tmp_path_factory.mktemp("signed-trust-artifacts")
    private, public, _ = generate_ed25519_keypair()
    artifacts = {}
    for kind in KINDS:
        directory = root / kind
        directory.mkdir()
        path = directory / "artifact.bin"
        detached = None
        if kind in {"pdf", "docx", "xlsx", "pptx"}:
            path.write_bytes(
                (embed_pdf if kind == "pdf" else embed_office)(
                    make_minimal_pdf() if kind == "pdf" else make_minimal_office(kind),
                    owner="Publisher",
                    asset_id="release",
                    signing_key=private,
                    timestamp=0,
                )
            )
        elif kind == "sbom":
            inventory = directory / "inventory"
            inventory.mkdir()
            (inventory / "asset.txt").write_text("original asset", encoding="utf-8")
            path.write_text(
                json.dumps(
                    attest_sbom(
                        generate_sbom(inventory, timestamp=0),
                        inventory,
                        "Publisher",
                        signing_key=private,
                        timestamp=0,
                    )
                ),
                encoding="utf-8",
            )
        elif kind == "bundle":
            (directory / "asset.txt").write_text("bundle asset", encoding="utf-8")
            create_bundle(
                directory, "Publisher", signing_key=private, timestamp=0, output=path
            )
        elif kind == "audio":
            embedded = embed_audio(
                audio_wav, SECRET, "Publisher", "release", 0, signing_key=private
            )
            path.write_bytes(embedded.wav_bytes)
            Path(str(path) + ".aegismark.json").write_text(
                json.dumps(embedded.receipt), encoding="utf-8"
            )
        else:
            path = path.with_suffix(".py")
            path.write_text(
                embed_code("VALUE = ['fixture']\n", SECRET, "Publisher", timestamp=0),
                encoding="utf-8",
            )
            detached = sign_artifact_receipt(path, SECRET, private, "Publisher")
        artifacts[kind] = {"path": path, "receipt": detached}
    return {"private": private, "public": public, "artifacts": artifacts}


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize("pinned", [False, True])
def test_keyring_enforcement_across_ed25519_receipt_channels(
    signed, tmp_path, kind, state, pinned
) -> None:
    policy = policy_for(tmp_path / "policy.json", signed["public"], state)
    artifact = signed["artifacts"][kind]
    secret = SECRET if kind in {"source", "audio"} else None
    report = inspect_artifact(
        artifact["path"],
        secret,
        receipt=artifact["receipt"],
        public_key=signed["public"] if pinned else None,
        keyring=policy.path,
    )
    trusted = state in {"active", "rotated"}
    assert report["verification_passed"] is trusted, report
    assert report["signature_valid"] is True
    assert report["key_trusted"] is trusted
    assert (
        report["trust_state"]
        == {
            "active": "trusted-active",
            "rotated": "trusted-rotated",
            "revoked": "revoked",
            "unknown": "untrusted-unknown",
        }[state]
    )
    exported = to_c2pa_jsonld(report)["assertions"][0]["verification"]
    assert exported["trust_state"] == report["trust_state"]
    assert exported["verification_passed"] is trusted
    if state == "rotated":
        assert "new signing" in format_summary(report)
    if not trusted:
        assert report["trust_state"] in report["reason"]
    # Existing explicit-pin verification is unaffected by the new policy API.
    legacy = inspect_artifact(
        artifact["path"],
        secret,
        receipt=artifact["receipt"],
        public_key=signed["public"],
    )
    assert legacy["verification_passed"] and "trust_state" not in legacy


@pytest.mark.parametrize("kind", KINDS)
def test_active_keyring_does_not_override_wrong_explicit_pin(
    signed, tmp_path, kind
) -> None:
    policy = policy_for(tmp_path / "policy.json", signed["public"], "active")
    artifact = signed["artifacts"][kind]
    report = inspect_artifact(
        artifact["path"],
        SECRET if kind in {"audio", "source"} else None,
        receipt=artifact["receipt"],
        public_key=generate_ed25519_keypair()[1],
        keyring=policy,
    )
    assert not report["verification_passed"] and not report["key_trusted"]


@pytest.mark.parametrize("kind", ["pdf", "docx", "xlsx", "pptx"])
def test_hmac_behavior_is_unchanged_with_an_empty_keyring(tmp_path, kind) -> None:
    path = tmp_path / "hmac.bin"
    path.write_bytes(
        (embed_pdf if kind == "pdf" else embed_office)(
            make_minimal_pdf() if kind == "pdf" else make_minimal_office(kind),
            SECRET,
            "Publisher",
            timestamp=0,
        )
    )
    policy = Keyring.init_keyring(tmp_path / "policy.json")
    assert inspect_artifact(path, SECRET, keyring=policy) == inspect_artifact(
        path, SECRET
    )


@pytest.mark.parametrize("kind", ["pdf", "docx", "xlsx", "pptx"])
@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize("workers", [1, 4])
def test_audit_trust_states_and_failure_policy(
    signed, tmp_path, kind, state, workers
) -> None:
    root = tmp_path / "assets"
    root.mkdir()
    (root / "signed.bin").write_bytes(signed["artifacts"][kind]["path"].read_bytes())
    policy = policy_for(tmp_path / "policy.json", signed["public"], state)
    report = audit_directory(root, keyring=policy.path, workers=workers)
    expected = "verified" if state in {"active", "rotated"} else "unverified"
    assert report["files"][0]["status"] == expected
    assert report["summary"]["status_counts"][expected] == 1
    assert audit_exit_code(report, fail_on_unverified=True) == (
        0 if expected == "verified" else 1
    )
    assert audit_exit_code(report) == 0
    assert "trust_state" in render_audit_json(report)


def test_policy_does_not_authenticate_bad_signature_or_modified_content(
    signed, tmp_path
) -> None:
    policy = policy_for(tmp_path / "policy.json", signed["public"], "active")
    source = signed["artifacts"]["source"]
    receipt = {**source["receipt"], "ed25519_signature_b64": "AAAA"}
    bad = inspect_artifact(source["path"], SECRET, receipt=receipt, keyring=policy)
    assert not bad["signature_valid"] and not bad["verification_passed"]
    pdf = tmp_path / "changed.pdf"
    pdf.write_bytes(signed["artifacts"]["pdf"]["path"].read_bytes() + b"\n")
    assert not inspect_artifact(pdf, keyring=policy)["verification_passed"]


def test_audio_key_trust_does_not_replace_watermark_recovery(signed, tmp_path) -> None:
    policy = policy_for(tmp_path / "policy.json", signed["public"], "active")
    audio = signed["artifacts"]["audio"]["path"]
    result = inspect_artifact(audio, keyring=policy)
    assert result["signature_valid"] and result["key_trusted"]
    assert not result["verification_passed"] and "secret" in result["reason"]


def test_trust_cli_complete_rotation_and_revocation_lifecycle(tmp_path, capsys) -> None:
    path = tmp_path / "policy.json"
    pub = []
    for i in range(2):
        public_path = tmp_path / f"public-{i}.pem"
        public_path.write_bytes(generate_ed25519_keypair()[1])
        pub.append(public_path)
    assert main(["trust", "init", "--keyring", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["keys"] == []
    assert (
        main(
            [
                "trust",
                "add",
                "--keyring",
                str(path),
                "--public-key",
                str(pub[0]),
                "--label",
                "release",
                "--owner",
                "Publisher",
                "--timestamp",
                "0",
            ]
        )
        == 0
    )
    first = json.loads(capsys.readouterr().out)
    assert (
        main(
            [
                "trust",
                "rotate",
                "--keyring",
                str(path),
                "--key-id",
                first["key_id"],
                "--public-key",
                str(pub[1]),
                "--timestamp",
                "1",
            ]
        )
        == 0
    )
    second = json.loads(capsys.readouterr().out)
    assert second["supersedes_key_id"] == first["key_id"]
    assert (
        main(
            [
                "trust",
                "revoke",
                "--keyring",
                str(path),
                "--key-id",
                first["key_id"],
                "--reason",
                "retired key compromised",
                "--timestamp",
                "2",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["status"] == "revoked"
    assert main(["trust", "list", "--keyring", str(path)]) == 0
    assert {r["status"] for r in json.loads(capsys.readouterr().out)["keys"]} == {
        "active",
        "revoked",
    }
    before = path.read_bytes()
    assert main(["trust", "init", "--keyring", str(path)]) == 2
    assert json.loads(capsys.readouterr().err)["type"] == "ValueError"
    assert path.read_bytes() == before


@pytest.mark.parametrize("state", STATES)
def test_inspect_and_audit_cli_apply_keyring_policy(
    signed, tmp_path, capsys, state
) -> None:
    root = tmp_path / "assets"
    root.mkdir()
    artifact = root / "signed.pdf"
    artifact.write_bytes(signed["artifacts"]["pdf"]["path"].read_bytes())
    policy = policy_for(tmp_path / "policy.json", signed["public"], state)
    expected = 0 if state in {"active", "rotated"} else 1
    assert (
        main(["inspect", str(artifact), "--keyring", str(policy.path), "--json"])
        == expected
    )
    assert json.loads(capsys.readouterr().out)["key_trusted"] is (expected == 0)
    assert (
        main(
            [
                "audit-dir",
                str(root),
                "--keyring",
                str(policy.path),
                "--fail-on-unverified",
            ]
        )
        == expected
    )
    assert json.loads(capsys.readouterr().out)["files"][0]["inspection"]["trust_state"]


def test_log_cli_append_prove_sign_verify_and_detect_rollback(
    signed, tmp_path, capsys
) -> None:
    artifact = signed["artifacts"]["pdf"]["path"]
    receipt = inspect_artifact(artifact)["receipt"]
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    path, proof_path = tmp_path / "transparency.jsonl", tmp_path / "proof.json"
    private_path, public_path = tmp_path / "private.pem", tmp_path / "public.pem"
    private_path.write_bytes(signed["private"])
    public_path.write_bytes(signed["public"])
    for i in range(3):
        assert (
            main(
                [
                    "log",
                    "append",
                    "--log",
                    str(path),
                    "--artifact",
                    str(artifact),
                    "--receipt",
                    str(receipt_path),
                    "--timestamp",
                    str(i),
                ]
            )
            == 0
        )
        entry = json.loads(capsys.readouterr().out)
        assert entry["index"] == i and entry["key_id"] == key_id(signed["public"])
        assert (
            entry["receipt_sha256"]
            == hashlib.sha256(receipt_path.read_bytes()).hexdigest()
        )
    assert (
        main(
            [
                "log",
                "prove",
                "--log",
                str(path),
                "--index",
                "1",
                "--output",
                str(proof_path),
            ]
        )
        == 0
    )
    proof = json.loads(capsys.readouterr().out)
    assert json.loads(proof_path.read_bytes()) == proof
    assert verify_inclusion_proof(
        proof["entry_hash"],
        proof["index"],
        proof["tree_size"],
        proof["proof"],
        proof["merkle_root"],
    )
    assert (
        main(
            [
                "log",
                "checkpoint",
                "--log",
                str(path),
                "--signing-key",
                str(private_path),
                "--timestamp",
                "10",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["tree_size"] == 3
    assert (
        main(["log", "verify", "--log", str(path), "--public-key", str(public_path)])
        == 0
    )
    assert json.loads(capsys.readouterr().out)["signature_valid"]
    policy = policy_for(tmp_path / "policy.json", signed["public"], "active")
    assert (
        main(["log", "verify", "--log", str(path), "--keyring", str(policy.path)]) == 0
    )
    capsys.readouterr()
    path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:-1]))
    assert (
        main(["log", "verify", "--log", str(path), "--public-key", str(public_path)])
        == 1
    )
    assert "truncated" in json.loads(capsys.readouterr().out)["reason"]


@pytest.mark.parametrize("operation", ["prove", "checkpoint"])
def test_log_cli_never_overwrites_log_with_derived_output(
    tmp_path, capsys, operation
) -> None:
    from aegismark.trust.transparency import TransparencyLog

    path = tmp_path / "log.jsonl"
    TransparencyLog(path).append(
        artifact_path="asset.pdf",
        modality="pdf",
        receipt_sha256="a" * 64,
        owner="Publisher",
        asset_id="release",
        key_id="a" * 16,
        timestamp=0,
    )
    before = path.read_bytes()
    args = ["log", operation, "--log", str(path), "--output", str(path)]
    if operation == "prove":
        args += ["--index", "0"]
    assert main(args) == 2
    assert "output" in json.loads(capsys.readouterr().err)["error"]
    assert path.read_bytes() == before


def test_audit_output_cannot_overwrite_keyring(tmp_path, capsys) -> None:
    policy = Keyring.init_keyring(tmp_path / "trust.json")
    root = tmp_path / "assets"
    root.mkdir()
    before = policy.path.read_bytes()
    assert (
        main(
            [
                "audit-dir",
                str(root),
                "--keyring",
                str(policy.path),
                "--output",
                str(policy.path),
            ]
        )
        == 2
    )
    assert "key files" in json.loads(capsys.readouterr().err)["error"]
    assert policy.path.read_bytes() == before


def test_bad_keyring_is_a_configuration_error(signed, tmp_path, capsys) -> None:
    path = tmp_path / "invalid.json"
    path.write_text("{}", encoding="utf-8")
    artifact = signed["artifacts"]["pdf"]["path"]
    assert main(["inspect", str(artifact), "--keyring", str(path), "--json"]) == 2
    assert "schema" in json.loads(capsys.readouterr().err)["error"]


def test_live_trust_benchmark_keeps_acceptance_and_rejections_visible(tmp_path) -> None:
    from aegismark.benchmark.trust import measure_trust

    rows = measure_trust(tmp_path, "Publisher")["trust_results"]
    assert len(rows) == 17
    assert all(r["verification_passed"] is r["expected_verification"] for r in rows)
    states = {r["trust_state"] for r in rows if "trust_state" in r}
    assert states == {
        "trusted-active",
        "trusted-rotated",
        "revoked",
        "untrusted-unknown",
    }
    assert any(
        r["case"] == "log-truncated-tail" and not r["verification_passed"] for r in rows
    )
    assert not list(tmp_path.iterdir())


def test_log_cli_hashes_large_valid_receipt_without_embedding_it(
    signed, tmp_path, capsys
) -> None:
    artifact = signed["artifacts"]["pdf"]["path"]
    receipt = inspect_artifact(artifact)["receipt"]
    receipt_path, log_path = tmp_path / "large.json", tmp_path / "log.jsonl"
    # Whitespace leaves the signed envelope intact while exceeding a log entry's
    # size bound. The log stores only its digest and bounded metadata.
    raw = json.dumps(receipt).encode() + b" " * 20_000
    receipt_path.write_bytes(raw)
    assert (
        main(
            [
                "log",
                "append",
                "--log",
                str(log_path),
                "--artifact",
                str(artifact),
                "--receipt",
                str(receipt_path),
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["receipt_sha256"] == hashlib.sha256(raw).hexdigest()
    assert log_path.stat().st_size < 16 * 1024


def test_log_cli_rejects_oversized_receipt_before_creating_log(
    signed, tmp_path, capsys
) -> None:
    from aegismark.trust.cli import MAX_RECEIPT_BYTES

    receipt, log = tmp_path / "oversized.json", tmp_path / "new.jsonl"
    receipt.write_bytes(b" " * MAX_RECEIPT_BYTES + b"{}")
    assert (
        main(
            [
                "log",
                "append",
                "--log",
                str(log),
                "--artifact",
                str(signed["artifacts"]["pdf"]["path"]),
                "--receipt",
                str(receipt),
            ]
        )
        == 2
    )
    assert "2 MiB" in json.loads(capsys.readouterr().err)["error"]
    assert not log.exists()
