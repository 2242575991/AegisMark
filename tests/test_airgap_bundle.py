"""Complete air-gap proof replay, archive boundaries and revocation precedence."""

from __future__ import annotations

import copy
import io
import json
import socket
import stat
import zipfile

import pytest

from aegismark._airgap_format import (
    INVENTORY,
    KEYRING,
    ROOT_RECEIPT,
    read_archive,
    safe_name,
)
from aegismark._provenance_input import sha256
from aegismark.airgap_bundle import (
    pack_airgap_bundle,
    render_airgap_report,
    validate_airgap_policy,
    verify_airgap_bundle,
)
from aegismark.cli import main
from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.statements import sign_statement
from aegismark.trust import key_id


@pytest.fixture
def packed(governance_release):
    release = governance_release
    release["packed"] = pack_airgap_bundle(
        release["source"],
        release["output"],
        signing_key=release["pairs"][0][0],
        keyring=release["ring"],
    )
    return release


def rewrite(release, change, *, resign=True):
    content = read_archive(release["output"])
    change(content)
    if resign:
        inventory = json.loads(content[INVENTORY])
        for row in inventory["members"]:
            if row["path"] in content:
                raw = content[row["path"]]
                row.update(sha256=sha256(raw), size=len(raw))
        content[INVENTORY] = canonical_json(inventory) + b"\n"
        receipt = sign_statement(
            {
                "schema_version": 1,
                "kind": "aegismark-airgap-root",
                "inventory_sha256": sha256(canonical_json(inventory)),
            },
            "airgap-bundle",
            signing_key=release["pairs"][0][0],
        )
        content[ROOT_RECEIPT] = canonical_json(receipt) + b"\n"
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, raw in content.items():
            archive.writestr(name, raw)
    release["output"].write_bytes(output.getvalue())


def verify(release, **options):
    return verify_airgap_bundle(release["output"], keyring=release["ring"], **options)


def test_complete_archive_replays_every_proof_and_native_pdf(packed):
    result = verify(packed)
    assert result["verification_passed"], result
    assert result["signature_valid"] and result["key_trusted"]
    assert result["members_valid"] and result["evidence_valid"]
    assert result["member_count"] == 8
    assert all(row["verification_passed"] for row in result["files"])
    assert {r["role"] for r in result["files"]} == {
        "artifact",
        "keyring",
        "sbom",
        "attestation",
        "redacted-proof",
        "repro-check",
    }
    pdf = next(r for r in result["files"] if r["path"] == "manual.pdf")
    assert pdf["evidence_scope"] != "authenticated-member-bytes"
    assert "never disclose this" not in json.dumps(result)


def test_archive_is_byte_reproducible_and_timestamp_is_explicit(packed):
    first = packed["output"].read_bytes()
    second = packed["output"].with_name("second.zip")
    pack_airgap_bundle(
        packed["source"],
        second,
        signing_key=packed["pairs"][0][0],
        keyring=packed["ring"],
    )
    assert second.read_bytes() == first
    with zipfile.ZipFile(second) as archive:
        assert all(
            info.date_time == (1980, 1, 1, 0, 0, 0) for info in archive.infolist()
        )
    assert packed["packed"]["inventory"]["timestamp"] == 0


def test_verification_needs_external_trust_despite_embedded_keys(packed):
    result = verify_airgap_bundle(packed["output"])
    assert not result["verification_passed"] and not result["key_trusted"]
    assert verify_airgap_bundle(
        packed["output"], public_keys=[p for _, p in packed["pairs"]]
    )["verification_passed"]
    assert not verify_airgap_bundle(
        packed["output"], public_keys=[packed["pairs"][2][1]]
    )["verification_passed"]


@pytest.mark.parametrize("number", [0, 1])
def test_external_revocation_overrides_stale_bundled_keyring_and_pins(packed, number):
    packed["ring"].revoke_key(
        packed["pairs"][number][1], "operator revocation", timestamp=1
    )
    result = verify(packed, public_keys=[p for _, p in packed["pairs"]])
    assert not result["verification_passed"]
    assert "revok" in result["reason"]


def test_bundled_revocation_also_narrows_external_trust(packed):
    def change(content):
        raw = json.loads(content[KEYRING])
        for record in raw["keys"]:
            if record["public_key_pem"] == packed["pairs"][1][1].decode():
                record.update(
                    status="revoked", revoked_at=1, revocation_reason="recalled"
                )
        content[KEYRING] = canonical_json(raw)

    rewrite(packed, change)
    assert not verify(packed)["verification_passed"]


@pytest.mark.parametrize(
    "target",
    [
        "manual.pdf",
        "linux.json",
        "sbom.json",
        "witnesses.json",
        "redacted.json",
        "repro.json",
        KEYRING,
        ROOT_RECEIPT,
        INVENTORY,
    ],
)
def test_unsigned_member_tamper_or_root_tamper_fails(packed, target):
    rewrite(packed, lambda c: c.__setitem__(target, c[target] + b" "), resign=False)
    # Root envelope representation is not an additional signed semantic field.
    assert verify(packed)["verification_passed"] == (target == ROOT_RECEIPT)


@pytest.mark.parametrize("target", ["manual.pdf", "linux.json", "windows.json"])
def test_even_authenticated_inventory_cannot_hide_cross_artifact_drift(packed, target):
    rewrite(packed, lambda c: c.__setitem__(target, c[target] + b"tamper"))
    result = verify(packed)
    assert not result["verification_passed"], result


@pytest.mark.parametrize(
    "field,value",
    [
        ("equivalent", False),
        ("difference_count", 1),
        ("differences_truncated", True),
        ("evidence_scope", "forged"),
        ("left", {"kind": "json", "sha256": "f" * 64}),
    ],
)
def test_signed_repro_claims_are_recomputed_instead_of_believed(packed, field, value):
    def change(content):
        report = json.loads(content["repro.json"])
        report[field] = value
        content["repro.json"] = canonical_json(report)

    rewrite(packed, change)
    result = verify(packed)
    assert not result["verification_passed"] and "repro" in result["reason"]


def test_proof_for_other_artifact_is_rejected_even_if_validly_signed(packed):
    from aegismark.redacted_proof import create_redacted_proof

    proof = create_redacted_proof(
        {"artifact_sha256": "f" * 64},
        packed["pairs"][0][0],
        disclose=["/artifact_sha256"],
    )
    rewrite(packed, lambda c: c.__setitem__("redacted.json", canonical_json(proof)))
    result = verify(packed)
    assert not result["verification_passed"] and "cross-artifact" in result["reason"]


def test_hidden_subject_digest_does_not_claim_artifact_binding(packed):
    from aegismark.redacted_proof import create_redacted_proof

    proof = create_redacted_proof({"artifact_sha256": "f" * 64}, packed["pairs"][0][0])
    rewrite(packed, lambda c: c.__setitem__("redacted.json", canonical_json(proof)))
    assert not verify(packed)["verification_passed"]


def test_external_policy_can_only_tighten_and_never_relax_bundled_policy(packed):
    assert not verify(
        packed, policy={"quorum": {"threshold": 3, "fail_on_revoked_cosigner": True}}
    )["verification_passed"]
    assert not verify(packed, policy={"require_watermarks": True})[
        "verification_passed"
    ]
    weak = {
        "quorum": {"threshold": 1, "fail_on_revoked_cosigner": True},
        "required_evidence": [],
    }
    rewrite(
        packed,
        lambda c: c.__setitem__(
            "witnesses.json",
            canonical_json(
                {
                    **json.loads(c["witnesses.json"]),
                    "signatures": json.loads(c["witnesses.json"])["signatures"][:1],
                }
            ),
        ),
    )
    assert not verify(packed, policy=weak)["verification_passed"]


@pytest.mark.parametrize(
    "name",
    [
        "../escape",
        "a/../../escape",
        "/absolute",
        "C:/escape",
        "C:escape",
        "\\server\\file",
        "a\\b",
        "a//b",
        "./a",
        "a/./b",
        "a/../b",
        "a/",
        "",
        " ",
        "\t",
        "a\x00b",
        "a\nb",
        "a\x7fb",
        "con",
        "NUL.txt",
        "COM1",
        "LPT9.txt",
        "trailing.",
        "trailing ",
        "a./b",
        "a /b",
        "x" * 1025,
    ],
)
def test_portable_member_name_rejection(name):
    with pytest.raises(ValueError):
        safe_name(name)


@pytest.mark.parametrize(
    "path",
    [
        "../outside.txt",
        "/absolute.txt",
        "C:/absolute",
        "a\\b",
        "CON.txt",
        "manual.pdf/child",
        "MANUAL.PDF",
    ],
)
def test_unsafe_paths_and_aliases_are_rejected_before_staging(packed, path):
    rewrite(packed, lambda c: c.__setitem__(path, b"bad"), resign=False)
    assert not verify(packed)["verification_passed"]


@pytest.mark.parametrize(
    "mode", [stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR, stat.S_IFDIR]
)
def test_zip_links_directories_and_special_files_are_rejected(packed, mode):
    content = read_archive(packed["output"])
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, raw in content.items():
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (mode | 0o644) << 16
            archive.writestr(info, raw)
    packed["output"].write_bytes(output.getvalue())
    assert not verify(packed)["verification_passed"]


def test_zip_bomb_expansion_ratio_is_bounded(packed):
    content = read_archive(packed["output"])
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in content.items():
            archive.writestr(name, raw)
        archive.writestr("expansion.bin", b"0" * (2 * 1024 * 1024))
    packed["output"].write_bytes(output.getvalue())
    result = verify(packed)
    assert not result["verification_passed"] and "zip-bomb" in result["reason"]


@pytest.mark.parametrize(
    "field", ["quorum", "redacted_threshold", "required_evidence", "require_watermarks"]
)
@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        False,
        0,
        -1,
        1.5,
        "",
        " ",
        "\u2003",
        [],
        {},
        ["unknown"],
        ["sbom", "sbom"],
    ],
)
def test_airgap_policy_rejects_wrong_wire_types(field, value):
    accepted = (field == "require_watermarks" and type(value) is bool) or (
        field == "required_evidence" and value == []
    )
    if accepted:
        validate_airgap_policy({field: value})
    else:
        with pytest.raises((ValueError, TypeError)):
            validate_airgap_policy({field: value})


def test_explicit_bindings_disambiguate_identical_repro_subjects(governance_release):
    release = governance_release
    source = release["source"]
    (source / "clone.json").write_bytes((source / "linux.json").read_bytes())
    with pytest.raises(ValueError, match="ambiguous"):
        pack_airgap_bundle(
            source,
            release["output"],
            signing_key=release["pairs"][0][0],
            keyring=release["ring"],
        )
    packed = pack_airgap_bundle(
        source,
        release["output"],
        signing_key=release["pairs"][0][0],
        keyring=release["ring"],
        bindings={"repro.json": ["linux.json", "windows.json"]},
    )
    assert packed["verification"]["verification_passed"]


def test_failed_pack_preserves_output_and_source_inputs(governance_release):
    release = governance_release
    release["output"].write_bytes(b"previous release")
    (release["source"] / "private.pem").write_bytes(release["pairs"][0][0])
    with pytest.raises(ValueError, match="key material"):
        pack_airgap_bundle(
            release["source"],
            release["output"],
            signing_key=release["pairs"][0][0],
            keyring=release["ring"],
        )
    assert release["output"].read_bytes() == b"previous release"
    assert (release["source"] / "private.pem").read_bytes() == release["pairs"][0][0]


def test_pack_never_overwrites_external_trust_keyring(governance_release):
    release = governance_release
    path = release["ring"].path
    before = path.read_bytes()
    with pytest.raises(ValueError, match="overwrite the trust keyring"):
        pack_airgap_bundle(
            release["source"],
            path,
            signing_key=release["pairs"][0][0],
            keyring=release["ring"],
        )
    assert path.read_bytes() == before


def test_pin_only_bundle_verifies_native_pdf_and_external_owner_metadata(
    governance_release,
):
    release = governance_release
    pins = [public for _, public in release["pairs"]]
    policy = {
        "quorum": {
            "threshold": 2,
            "distinct_owners": True,
            "fail_on_revoked_cosigner": True,
            "signer_metadata": {
                key_id(public): {"owner": "Owner " + str(index)}
                for index, public in enumerate(pins)
            },
        }
    }
    pack_airgap_bundle(
        release["source"],
        release["output"],
        signing_key=release["pairs"][0][0],
        public_keys=pins,
        policy=policy,
    )
    result = verify_airgap_bundle(release["output"], public_keys=pins)
    assert result["verification_passed"], result
    assert KEYRING not in {r["path"] for r in result["files"]}


def test_bundle_inside_source_directory_is_rejected(governance_release):
    release = governance_release
    with pytest.raises(ValueError, match="outside"):
        pack_airgap_bundle(
            release["source"],
            release["source"] / "bundle.zip",
            signing_key=release["pairs"][0][0],
        )


@pytest.mark.parametrize("format", ["json", "markdown", "html"])
def test_bundle_cli_pack_verify_reports_and_fail_closed(
    governance_release, tmp_path, capsys, format
):
    release = governance_release
    signing = tmp_path / "issuer.pem"
    signing.write_bytes(release["pairs"][0][0])
    assert (
        main(
            [
                "bundle",
                "pack-airgap",
                "--input-dir",
                str(release["source"]),
                "--output",
                str(release["output"]),
                "--signing-key",
                str(signing),
                "--keyring",
                str(release["ring"].path),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["verification"]["verification_passed"]
    report = tmp_path / "report.txt"
    assert (
        main(
            [
                "bundle",
                "verify-airgap",
                "--input",
                str(release["output"]),
                "--keyring",
                str(release["ring"].path),
                "--format",
                format,
                "--output",
                str(report),
            ]
        )
        == 0
    )
    assert report.read_text(encoding="utf-8") == capsys.readouterr().out
    assert main(["bundle", "verify-airgap", "--input", str(release["output"])]) == 1


def test_no_network_is_consulted(packed, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("offline verifier attempted network access")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    assert verify(packed)["verification_passed"]


@pytest.mark.parametrize("format", ["json", "markdown", "html"])
def test_report_escaping_and_repeatability(format):
    report = {
        "reason": "</pre><script>bad()</script>```",
        "path": "<img src=x onerror=bad()>",
    }
    before = copy.deepcopy(report)
    rendered = render_airgap_report(report, format)
    assert rendered == render_airgap_report(report, format) and report == before
    if format in {"html", "markdown"}:
        assert "<script" not in rendered and "<img" not in rendered
