"""Standards containers, deterministic inventories and actual trust checks."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.crypto.statements import sign_statement, verify_statement
from aegismark.sbom import attest_sbom, generate_sbom, verify_sbom
from aegismark.sbom.attestation import ATTESTATION

KEY = "sbom-test-secret"
EPOCH = 1_700_000_000


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    root = tmp_path / "repository"
    (root / "src").mkdir(parents=True)
    (root / "src/app.py").write_text("VERSION = '1.0'\n", encoding="utf-8")
    (root / "说明.md").write_text("Original project\n", encoding="utf-8")
    return root


@pytest.fixture(scope="module")
def keys() -> tuple[bytes, bytes, str]:
    return generate_ed25519_keypair()


def envelope(document: dict[str, Any]) -> dict[str, Any]:
    if "bomFormat" in document:
        return json.loads(
            next(p["value"] for p in document["properties"] if p["name"] == ATTESTATION)
        )
    return json.loads(
        next(
            p["comment"][len(ATTESTATION) + 1 :]
            for p in document["annotations"]
            if p["comment"].startswith(ATTESTATION + ":")
        )
    )


@pytest.mark.parametrize("format", ["cyclonedx", "spdx"])
@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
def test_generation_attestation_roundtrip(
    repository: Path, keys: tuple[bytes, bytes, str], format: str, algorithm: str
) -> None:
    document = generate_sbom(
        repository, format, name="demo", version="1.2.3", timestamp=EPOCH
    )
    before = copy.deepcopy(document)
    options = {"secret": KEY} if algorithm == "hmac" else {"signing_key": keys[0]}
    signed = attest_sbom(
        document,
        repository,
        "梁子恒",
        timestamp=EPOCH,
        artifacts=["src/app.py"],
        **options,
    )
    verification = {"secret": KEY} if algorithm == "hmac" else {"public_key": keys[1]}
    result = verify_sbom(json.loads(json.dumps(signed)), repository, **verification)
    assert result["verification_passed"] and result["key_trusted"]
    assert result["files_match"] and result["document_matches"]
    assert (
        result["issuer"] == "梁子恒" and result["timestamp"] == "2023-11-14T22:13:20Z"
    )
    statement = envelope(signed)["statement"]
    assert statement["watermarked_artifacts"][0]["path"] == "src/app.py"
    assert [row["path"] for row in statement["files"]] == ["src/app.py", "说明.md"]
    assert document == before
    assert signed == attest_sbom(
        document,
        repository,
        "梁子恒",
        timestamp=EPOCH,
        artifacts=["src/app.py"],
        **options,
    )


@pytest.mark.parametrize("format", ["cyclonedx", "spdx"])
@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
@pytest.mark.parametrize(
    "mutation",
    [
        "version",
        "hash",
        "component_removed",
        "issuer",
        "timestamp",
        "artifact_digest",
        "file_removed",
        "file_modified",
        "file_added",
    ],
)
def test_tamper_detection(
    repository: Path,
    keys: tuple[bytes, bytes, str],
    format: str,
    algorithm: str,
    mutation: str,
) -> None:
    options = {"secret": KEY} if algorithm == "hmac" else {"signing_key": keys[0]}
    signed = attest_sbom(
        generate_sbom(repository, format, timestamp=EPOCH),
        repository,
        "issuer",
        artifacts=["src/app.py"],
        timestamp=EPOCH,
        **options,
    )
    if mutation == "version":
        if format == "cyclonedx":
            signed["metadata"]["component"]["version"] = "9.9.9"
        else:
            signed["packages"][0]["versionInfo"] = "9.9.9"
    elif mutation == "hash":
        if format == "cyclonedx":
            signed["components"][0]["hashes"][0]["content"] = "0" * 64
        else:
            signed["files"][0]["checksums"][0]["checksumValue"] = "0" * 64
    elif mutation == "component_removed":
        signed["components" if format == "cyclonedx" else "files"].pop()
    elif mutation.startswith("file_"):
        target = repository / "src/app.py"
        if mutation == "file_removed":
            target.unlink()
        elif mutation == "file_modified":
            target.write_text("VERSION = '2.0'\n", encoding="utf-8")
        else:
            (repository / "new.txt").write_text("new", encoding="utf-8")
    else:
        block = envelope(signed)
        if mutation == "artifact_digest":
            block["statement"]["watermarked_artifacts"][0]["sha256"] = "0" * 64
        else:
            block["statement"][mutation] = "forged"
        if format == "cyclonedx":
            signed["properties"][-1]["value"] = json.dumps(block)
        else:
            signed["annotations"][-1]["comment"] = ATTESTATION + ":" + json.dumps(block)
    verification = {"secret": KEY} if algorithm == "hmac" else {"public_key": keys[1]}
    result = verify_sbom(signed, repository, **verification)
    assert not result["verification_passed"] and result["reason"]
    if mutation == "file_removed":
        assert result["missing_files"] == ["src/app.py"]
    if mutation == "file_added":
        assert result["added_files"] == ["new.txt"]
    if mutation == "file_modified":
        assert result["modified_files"] == ["src/app.py"]


@pytest.mark.parametrize("format", ["cyclonedx", "spdx"])
def test_json_reformatting_and_augmentation(repository: Path, format: str) -> None:
    document = generate_sbom(repository, format, timestamp=0)
    if format == "cyclonedx":
        document["properties"] = [{"name": "third-party:note", "value": "preserved"}]
        document["components"].append(
            {"type": "library", "name": "external", "version": "2.0"}
        )
    else:
        document["annotations"] = [
            {
                "annotator": "Person: Tester",
                "annotationType": "OTHER",
                "annotationDate": "1970-01-01T00:00:00Z",
                "comment": "preserved",
            }
        ]
    signed = attest_sbom(document, repository, "owner", secret=KEY, timestamp=0)
    assert "preserved" in json.dumps(signed)
    formatted = json.loads(json.dumps(signed, indent=4, sort_keys=True))
    assert verify_sbom(formatted, repository, secret=KEY)["verification_passed"]
    assert signed == attest_sbom(signed, repository, "owner", secret=KEY, timestamp=0)


@pytest.mark.parametrize("format", ["cyclonedx", "spdx"])
def test_wrong_key_missing_key_and_unsigned(
    repository: Path, keys: tuple[bytes, bytes, str], format: str
) -> None:
    document = generate_sbom(repository, format, timestamp=0)
    assert not verify_sbom(document, repository, secret=KEY)["verification_passed"]
    signed = attest_sbom(document, repository, "owner", secret=KEY)
    assert not verify_sbom(signed, repository, secret="other")["verification_passed"]
    assert not verify_sbom(signed, repository)["verification_passed"]
    signed = attest_sbom(document, repository, "owner", signing_key=keys[0])
    result = verify_sbom(signed, repository)
    assert result["signature_valid"] and not result["key_trusted"]
    assert not result["verification_passed"]
    assert not verify_sbom(
        signed, repository, public_key=generate_ed25519_keypair()[1]
    )["verification_passed"]


@pytest.mark.parametrize("format", ["cyclonedx", "spdx"])
def test_duplicate_attestation_rejected(repository: Path, format: str) -> None:
    signed = attest_sbom(
        generate_sbom(repository, format), repository, "owner", secret=KEY
    )
    field = "properties" if format == "cyclonedx" else "annotations"
    signed[field].append(copy.deepcopy(signed[field][-1]))
    assert not verify_sbom(signed, repository, secret=KEY)["verification_passed"]


@pytest.mark.parametrize(
    "ignored",
    [
        ".git/config",
        ".venv/secret",
        ".secrets/seed",
        ".env",
        "private.pem",
        "build/asset",
        "dist/pkg.whl",
        "__pycache__/a.pyc",
    ],
)
def test_scan_exclusions_do_not_capture_keys(repository: Path, ignored: str) -> None:
    before = generate_sbom(repository, timestamp=0)
    path = repository / ignored
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("not in inventory", encoding="utf-8")
    assert generate_sbom(repository, timestamp=0) == before


def test_explicit_exclusions_are_signed(repository: Path) -> None:
    signed = attest_sbom(
        generate_sbom(repository), repository, "issuer", secret=KEY, exclude=["*.log"]
    )
    (repository / "run.log").write_text("ignored", encoding="utf-8")
    assert verify_sbom(signed, repository, secret=KEY)["verification_passed"]
    block = envelope(signed)
    block["statement"]["excludes"].append("*")
    signed["properties"][-1]["value"] = json.dumps(block)
    assert not verify_sbom(signed, repository, secret=KEY)["verification_passed"]


@pytest.mark.parametrize("timestamp", [-1, 2**32, True, 1.5])
def test_invalid_timestamp(repository: Path, timestamp: Any) -> None:
    with pytest.raises(ValueError, match="timestamp"):
        generate_sbom(repository, timestamp=timestamp)


@pytest.mark.parametrize("bad", ["", " ", "\n"])
def test_blank_issuer_rejected(repository: Path, bad: str) -> None:
    with pytest.raises(ValueError, match="issuer"):
        attest_sbom(generate_sbom(repository), repository, bad, secret=KEY)


@pytest.mark.parametrize(
    "artifact", ["missing.png", "../outside.svg", "/absolute.svg", "src\\app.py"]
)
def test_missing_or_nonportable_artifact_rejected(
    repository: Path, artifact: str
) -> None:
    with pytest.raises(ValueError, match="artifacts"):
        attest_sbom(
            generate_sbom(repository),
            repository,
            "issuer",
            secret=KEY,
            artifacts=[artifact],
        )


@pytest.mark.parametrize(
    "bad",
    [{}, {"bomFormat": "CycloneDX", "specVersion": "1.4"}, {"spdxVersion": "SPDX-3.0"}],
)
def test_unsupported_sbom_rejected(repository: Path, bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="CycloneDX"):
        attest_sbom(bad, repository, "issuer", secret=KEY)
    assert not verify_sbom(bad, repository, secret=KEY)["verification_passed"]


def test_statement_domain_separation_and_exact_key_selection(
    keys: tuple[bytes, bytes, str],
) -> None:
    signed = sign_statement({"issuer": "demo"}, "sbom", secret=KEY)
    assert not verify_statement(signed, "svg", secret=KEY)["verification_passed"]
    for options in ({}, {"secret": KEY, "signing_key": keys[0]}):
        with pytest.raises(ValueError, match="exactly one"):
            sign_statement({}, "sbom", **options)


def test_checkout_location_independent(repository: Path, tmp_path: Path) -> None:
    import shutil

    other = tmp_path / "other"
    shutil.copytree(repository, other)
    assert generate_sbom(repository, name="same", timestamp=0) == generate_sbom(
        other, name="same", timestamp=0
    )


@pytest.mark.parametrize("format", ["cyclonedx", "spdx"])
def test_stale_local_component_hashes_cannot_be_attested(
    repository: Path, format: str
) -> None:
    document = generate_sbom(repository, format)
    (repository / "src/app.py").write_text("changed", encoding="utf-8")
    with pytest.raises(ValueError, match="digest mismatch"):
        attest_sbom(document, repository, "issuer", secret=KEY)


def test_scan_rejects_link_entries(repository: Path, monkeypatch) -> None:
    original = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda p: p.name == "app.py" or original(p))
    with pytest.raises(ValueError, match="symlinks"):
        generate_sbom(repository)
