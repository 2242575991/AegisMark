"""Offline capsule trust, archive structure and embedded evidence regressions."""

from __future__ import annotations

import copy
import hashlib
import json
import socket
import stat
import zipfile
from pathlib import Path

import pytest

from aegismark.attest import export_intoto
from aegismark.capsule import (
    MANIFEST,
    pack_capsule,
    render_capsule_report,
    verify_capsule,
)
from aegismark.cli import main
from aegismark.crypto import create_payload
from aegismark.crypto.asymmetric import (
    canonical_json,
    generate_ed25519_keypair,
    sign_provenance_receipt,
)
from aegismark.crypto.statements import sign_statement
from aegismark.dataset import sign_dataset
from aegismark.pdf import embed_pdf, make_minimal_pdf
from aegismark.sbom import attest_intoto, attest_sbom, generate_sbom
from aegismark.stream import sign_stream
from aegismark.trust import Keyring, key_id
from aegismark.trust.transparency import TransparencyLog

UNSAFE_PATHS = [
    "../escape",
    "a/../../escape",
    "/absolute",
    "C:/absolute",
    "C:relative",
    "a\\escape",
    "\\server\\share",
    "a//b",
    "a/./b",
    "a/../b",
    "a/",
    ".",
    "..",
    "",
    " ",
    "\t",
    "a\nb",
    "a\rb",
    "a\x01b",
    "a\x7fb",
    "NUL",
    "nul.txt",
    "CON",
    "con.json",
    "COM1",
    "LPT9.txt",
    "a/AUX",
    "a/PRN.txt",
    "a.",
    "a ",
    "a /b",
    "a./b",
    "a:b",
    "//server/share",
]


@pytest.fixture(params=["hmac", "ed25519"])
def capsule_case(tmp_path, request):
    private, public, _ = generate_ed25519_keypair()
    directory = tmp_path / "payload"
    directory.mkdir()
    (directory / "artifact.bin").write_bytes(b"\xfforiginal offline artifact\x00")
    signing = (
        {"secret": "capsule-secret"}
        if request.param == "hmac"
        else {"signing_key": private}
    )
    verifying = (
        {"secret": "capsule-secret"}
        if request.param == "hmac"
        else {"public_key": public}
    )
    output = tmp_path / "release.aegismark-capsule.zip"
    pack_capsule(directory, output, **signing)
    return directory, output, signing, verifying, private, public


def rewrite(path, *, update=None, remove=(), append=()):
    with zipfile.ZipFile(path) as archive:
        entries = [
            (i, archive.read(i)) for i in archive.infolist() if i.filename not in remove
        ]
    with zipfile.ZipFile(path, "w") as archive:
        for info, raw in entries:
            archive.writestr(info, (update or {}).get(info.filename, raw))
        for info, raw in append:
            archive.writestr(info, raw)


def test_capsule_reproducible_metadata_and_offline_verification(
    capsule_case, monkeypatch, tmp_path
):
    directory, output, signing, verifying, _, _ = capsule_case
    second = tmp_path / "second.aegismark-capsule.zip"
    pack_capsule(directory, second, **signing)
    assert output.read_bytes() == second.read_bytes()
    monkeypatch.setattr(socket, "socket", lambda *a, **k: pytest.fail("network used"))
    first = verify_capsule(output, **verifying)
    assert first["verification_passed"] and first["members_valid"]
    assert first == verify_capsule(output, **verifying)
    with zipfile.ZipFile(output) as archive:
        for info in archive.infolist():
            assert info.date_time == (1980, 1, 1, 0, 0, 0)
            assert stat.S_ISREG(info.external_attr >> 16)
            assert not info.extra


@pytest.mark.parametrize("path", [p for p in UNSAFE_PATHS if p])
def test_unsafe_archive_entries_rejected_before_staging(capsule_case, path):
    _, output, _, verifying, _, _ = capsule_case
    rewrite(output, append=[(path, b"hostile archive member")])
    result = verify_capsule(output, **verifying)
    assert not result["verification_passed"] and result["files"] == []


@pytest.mark.parametrize(
    "mode", [stat.S_IFLNK, stat.S_IFDIR, stat.S_IFIFO, stat.S_IFCHR, stat.S_IFSOCK]
)
def test_non_regular_members_rejected(capsule_case, mode):
    _, output, _, verifying, _, _ = capsule_case
    info = zipfile.ZipInfo("special")
    info.create_system = 3
    info.external_attr = (mode | 0o777) << 16
    rewrite(output, append=[(info, b"../outside")])
    assert not verify_capsule(output, **verifying)["verification_passed"]


@pytest.mark.parametrize(
    "mutation",
    [
        "extra",
        "missing",
        "tamper",
        "signature",
        "manifest-missing",
        "duplicate-case",
        "wrong-key",
        "no-key",
        "invalid-zip",
        "invalid-json",
        "duplicate-json",
        "nonfinite-json",
    ],
)
def test_archive_and_manifest_fail_closed(capsule_case, mutation):
    _, output, _, verifying, _, _ = capsule_case
    if mutation == "extra":
        rewrite(output, append=[("extra.bin", b"extra")])
    elif mutation == "missing":
        rewrite(output, remove=["artifact.bin"])
    elif mutation == "tamper":
        rewrite(output, update={"artifact.bin": b"changed bytes"})
    elif mutation == "manifest-missing":
        rewrite(output, remove=[MANIFEST])
    elif mutation == "duplicate-case":
        rewrite(output, append=[("ARTIFACT.bin", b"other")])
    elif mutation == "signature":
        with zipfile.ZipFile(output) as archive:
            manifest = json.loads(archive.read(MANIFEST))
        manifest["signature_b64"] = "A" * 88
        rewrite(output, update={MANIFEST: canonical_json(manifest)})
    elif mutation == "wrong-key":
        _, wrong, _ = generate_ed25519_keypair()
        verifying = {"secret": "wrong", "public_key": wrong}
    elif mutation == "no-key":
        verifying = {}
    elif mutation == "invalid-zip":
        output.write_bytes(b"not a zip")
    else:
        raw = {
            "invalid-json": b"{",
            "duplicate-json": b'{"statement":1,"statement":2}',
            "nonfinite-json": b'{"statement":NaN}',
        }[mutation]
        rewrite(output, update={MANIFEST: raw})
    result = verify_capsule(output, **verifying)
    assert not result["verification_passed"] and result["reason"]


@pytest.mark.parametrize("format", ["json", "markdown", "html"])
def test_capsule_report_formats_escape_untrusted_evidence(capsule_case, format):
    _, output, _, verifying, _, _ = capsule_case
    result = verify_capsule(output, **verifying)
    result["reason"] = '<script>alert("x")</script>```'
    rendered = render_capsule_report(result, format)
    if format == "json":
        assert json.loads(rendered) == result
    elif format == "html":
        assert "<script>" not in rendered and "&lt;script&gt;" in rendered
    else:
        assert rendered.count("```") == 2


def test_bundled_keyring_never_bootstraps_manifest_trust(tmp_path):
    root = tmp_path / "assets"
    root.mkdir()
    (root / "asset").write_bytes(b"data")
    private, public, _ = generate_ed25519_keypair()
    ring = Keyring.init_keyring(tmp_path / "ring.json")
    record = ring.add_key(public, "publisher", "owner", created_at=0)
    output = tmp_path / "signed.aegismark-capsule.zip"
    pack_capsule(root, output, signing_key=private, keyring=ring)
    assert not verify_capsule(output)["verification_passed"]
    assert verify_capsule(output, public_key=public)["verification_passed"]
    ring.revoke_key(record.key_id, "compromised", timestamp=1)
    assert not verify_capsule(output, public_key=public, keyring=ring)[
        "verification_passed"
    ]
    pack_capsule(root, output, signing_key=private, keyring=ring)
    result = verify_capsule(output, public_key=public)
    assert not result["verification_passed"] and "revoked" in result["reason"]


@pytest.mark.parametrize(
    "kind", ["stream", "dataset", "pdf", "sbom", "dsse", "receipt", "proofs"]
)
def test_embedded_offline_evidence_verified(capsule_case, kind, tmp_path):
    directory, output, signing, verifying, private, public = capsule_case
    secret = signing.get("secret")
    if kind in {"stream", "dsse"}:
        signed = sign_stream(directory / "artifact.bin", timestamp=0, **signing)
        if kind == "dsse":
            (directory / "endorsement.json").write_bytes(
                canonical_json(export_intoto(signed["output"], private, secret=secret))
            )
            # DSSE always uses Ed25519; HMAC manifest/sidecar still use their secret.
            verifying = {**verifying, "public_key": public}
    elif kind == "dataset":
        corpus = directory / "corpus.jsonl"
        corpus.write_bytes(b'{"text":"fixture"}\n')
        sign_dataset(corpus, timestamp=0, **signing)
    elif kind == "pdf":
        (directory / "document.pdf").write_bytes(
            embed_pdf(make_minimal_pdf(), owner="owner", timestamp=0, **signing)
        )
    elif kind == "sbom":
        inventory = directory / "inventory"
        inventory.mkdir()
        (inventory / "file.bin").write_bytes(b"inventory")
        document = attest_sbom(
            generate_sbom(inventory, timestamp=0),
            inventory,
            "publisher",
            timestamp=0,
            **signing,
        )
        (directory / "sbom.json").write_bytes(canonical_json(document))
        (directory / "sbom.intoto.json").write_bytes(
            canonical_json(attest_intoto(document, private, secret=secret))
        )
        verifying = {**verifying, "public_key": public}
    elif kind == "receipt":
        payload = create_payload("watermark-secret", "owner", "asset", timestamp=0)
        receipt = sign_provenance_receipt(
            private,
            modality="repository",
            owner="owner",
            artifact_sha256=hashlib.sha256(
                (directory / "artifact.bin").read_bytes()
            ).hexdigest(),
            watermark_payload=payload,
            secret="watermark-secret",
        )
        (directory / "receipt.json").write_bytes(canonical_json(receipt))
        verifying = {**verifying, "public_key": public}
        # The receipt's optional watermark secret is independent of capsule HMAC.
        if secret:
            receipt = sign_provenance_receipt(
                private,
                modality="repository",
                owner="owner",
                artifact_sha256=hashlib.sha256(
                    (directory / "artifact.bin").read_bytes()
                ).hexdigest(),
                watermark_payload=create_payload(secret, "owner", "asset", timestamp=0),
                secret=secret,
            )
            (directory / "receipt.json").write_bytes(canonical_json(receipt))
    else:
        log = TransparencyLog(tmp_path / "log.jsonl")
        log.path.write_bytes(b"")
        cp0 = log.checkpoint(signing_key=private, timestamp=0)
        log.append(
            artifact_path="artifact.bin",
            modality="stream",
            receipt_sha256="a" * 64,
            owner="owner",
            asset_id="asset",
            key_id=key_id(public),
            timestamp=0,
        )
        cp1 = log.checkpoint(signing_key=private, timestamp=0)
        for name, value in (
            ("cp0.json", cp0.to_dict()),
            ("cp1.json", cp1.to_dict()),
            ("inclusion.json", log.prove_inclusion(0)),
            ("consistency.json", log.prove_consistency(0)),
        ):
            (directory / name).write_bytes(canonical_json(value))
        verifying = {**verifying, "public_key": public}
    pack_capsule(directory, output, **signing)
    result = verify_capsule(output, **verifying)
    assert result["verification_passed"], result
    assert all(r["status"] == "verified" for r in result["files"])
    assert result == verify_capsule(output, **verifying)


@pytest.mark.parametrize(
    "failure",
    [
        "bad-sidecar",
        "missing-artifact",
        "bad-dsse",
        "unknown-receipt",
        "bad-checkpoint",
        "missing-checkpoint",
        "wrong-proof",
        "policy-rejection",
    ],
)
def test_signed_manifest_cannot_hide_invalid_embedded_evidence(
    capsule_case, failure, tmp_path
):
    directory, output, signing, verifying, private, public = capsule_case
    if failure in {"bad-sidecar", "missing-artifact"}:
        signed = sign_stream(directory / "artifact.bin", timestamp=0, **signing)
        if failure == "missing-artifact":
            (directory / "artifact.bin").unlink()
        else:
            data = json.loads(Path(signed["output"]).read_bytes())
            data["chunk_digests"][0] = "0" * 64
            Path(signed["output"]).write_bytes(canonical_json(data))
    elif failure == "bad-dsse":
        (directory / "envelope.json").write_bytes(
            b'{"payloadType":"application/vnd.in-toto+json","payload":"bad","signatures":[]}'
        )
    elif failure == "unknown-receipt":
        (directory / "receipt.json").write_bytes(
            canonical_json(sign_statement({"kind": "unknown"}, "unknown", secret="key"))
        )
    elif failure == "policy-rejection":
        pack_capsule(
            directory,
            output,
            policy={"allowed_algorithms": ["not-an-algorithm"]},
            **signing,
        )
        assert not verify_capsule(output, **verifying)["verification_passed"]
        return
    else:
        log = TransparencyLog(tmp_path / "log.jsonl")
        log.append(
            artifact_path="artifact.bin",
            modality="stream",
            receipt_sha256="a" * 64,
            owner="owner",
            asset_id="asset",
            key_id=key_id(public),
            timestamp=0,
        )
        checkpoint = log.checkpoint(signing_key=private, timestamp=0).to_dict()
        proof = log.prove_inclusion(0)
        if failure == "bad-checkpoint":
            checkpoint["merkle_root"] = "0" * 64
        elif failure == "wrong-proof":
            proof["entry_hash"] = "0" * 64
        (directory / "proof.json").write_bytes(canonical_json(proof))
        if failure != "missing-checkpoint":
            (directory / "checkpoint.json").write_bytes(canonical_json(checkpoint))
        verifying = {**verifying, "public_key": public}
    pack_capsule(directory, output, **signing)
    assert not verify_capsule(output, **verifying)["verification_passed"]


@pytest.mark.parametrize(
    "policy",
    [
        {"require_all_verified": True},
        {"max_unsigned_count": 0},
        {"max_tampered_count": 0},
    ],
)
def test_bundled_and_external_policy_gates(capsule_case, policy):
    directory, output, signing, verifying, _, _ = capsule_case
    pack_capsule(directory, output, policy=policy, **signing)
    result = verify_capsule(output, policy={"require_all_verified": True}, **verifying)
    assert result["verification_passed"] and len(result["policy_results"]) == 2


@pytest.mark.parametrize(
    "name",
    [
        "private.pem",
        "secret.key",
        ".env",
        MANIFEST,
        "capsule_policy.json",
        "capsule_keyring.json",
    ],
)
def test_pack_rejects_secret_and_reserved_files(capsule_case, name):
    directory, output, signing, _, _, _ = capsule_case
    (directory / name).write_bytes(b"sensitive")
    with pytest.raises(ValueError):
        pack_capsule(directory, output, **signing)


def test_pack_rejects_output_inside_input_and_empty_directory(tmp_path):
    root = tmp_path / "input"
    root.mkdir()
    with pytest.raises(ValueError):
        pack_capsule(root, root / "a.aegismark-capsule.zip", secret="key")
    with pytest.raises(ValueError):
        pack_capsule(root, tmp_path / "a.aegismark-capsule.zip", secret="key")


def test_capsule_cli_pack_verify_and_key_output_protection(tmp_path, capsys):
    root = tmp_path / "input"
    root.mkdir()
    (root / "asset.bin").write_bytes(b"original")
    output = tmp_path / "cli.aegismark-capsule.zip"
    assert (
        main(
            [
                "capsule",
                "pack",
                "--input-dir",
                str(root),
                "--output",
                str(output),
                "--secret",
                "key",
            ]
        )
        == 0
    )
    capsys.readouterr()
    for format in ("json", "markdown", "html"):
        assert (
            main(
                [
                    "capsule",
                    "verify",
                    "--input",
                    str(output),
                    "--secret",
                    "key",
                    "--format",
                    format,
                ]
            )
            == 0
        )
        assert capsys.readouterr().out
    original = output.read_bytes()
    assert (
        main(
            [
                "capsule",
                "verify",
                "--input",
                str(output),
                "--secret",
                "key",
                "--output",
                str(output),
            ]
        )
        == 2
    )
    assert output.read_bytes() == original


def test_manifest_role_cannot_downgrade_embedded_signatures(capsule_case):
    directory, output, signing, verifying, _, _ = capsule_case
    sign_stream(directory / "artifact.bin", timestamp=0, **signing)
    pack_capsule(directory, output, **signing)
    with zipfile.ZipFile(output) as archive:
        envelope = json.loads(archive.read(MANIFEST))
    statement = copy.deepcopy(envelope["statement"])
    next(r for r in statement["members"] if r["role"] == "sidecar")["role"] = "artifact"
    rewrite(
        output,
        update={
            MANIFEST: canonical_json(sign_statement(statement, "capsule", **signing))
        },
    )
    assert not verify_capsule(output, **verifying)["verification_passed"]
