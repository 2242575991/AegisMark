"""Evidence scopes, one-time collection, deterministic formats and CLI gates."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from aegismark.attest import export_intoto
from aegismark.audit import STATUSES
from aegismark.capsule import pack_capsule
from aegismark.cli import main
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.dataset import sign_dataset
from aegismark.dataset_stream import stream_sign_jsonl
from aegismark.pdf import embed_pdf, make_minimal_pdf
from aegismark.policy import check_policy
from aegismark.policy_matrix import (
    evaluate_policy_matrix,
    render_matrix_html,
    render_matrix_json,
    render_matrix_markdown,
    render_matrix_sarif,
)
from aegismark.stream import sign_stream
from aegismark.trust import Keyring

RENDERERS = (
    render_matrix_json,
    render_matrix_markdown,
    render_matrix_sarif,
    render_matrix_html,
)
PROFILES = {
    "dev": {"max_tampered_count": 0},
    "staging": {"require_all_verified": True},
    "airgap-prod": {"require_all_verified": True, "require_keyring_trust": True},
}


@pytest.mark.parametrize("status", STATUSES)
@pytest.mark.parametrize("profile", list(PROFILES))
def test_every_cell_matches_existing_policy_semantics(status, profile):
    audit = {"files": [{"path": "a.pdf", "status": status}]}
    report = evaluate_policy_matrix({profile: PROFILES[profile]}, {"audit": audit})
    expected = check_policy(PROFILES[profile], audit)
    cell = report["cells"][0]
    assert {k: cell[k] for k in expected} == expected
    assert report["release_ready"] == expected["policy_passed"]
    assert report["profiles"][0]["policy_passed"] == expected["policy_passed"]


def test_profiles_and_evidence_are_sorted_and_not_mutated():
    profiles = copy.deepcopy(PROFILES)
    evidence = {
        "z": {
            "files": [
                {"path": "b", "status": "verified"},
                {"path": "a", "status": "tampered"},
            ]
        },
        "a": {"files": [{"path": "ok", "status": "verified"}]},
    }
    before = copy.deepcopy(evidence)
    expected = evaluate_policy_matrix(profiles, evidence)
    actual = evaluate_policy_matrix(
        dict(reversed(list(profiles.items()))),
        {
            k: {"files": list(reversed(v["files"]))}
            for k, v in reversed(list(evidence.items()))
        },
    )
    assert actual == expected and evidence == before and profiles == PROFILES
    for renderer in RENDERERS:
        assert renderer(actual) == renderer(expected)
    assert not expected["release_ready"]
    assert len(expected["cells"]) == 6


@pytest.mark.parametrize(
    "status,rule",
    [
        ("unsigned", "max_unsigned_count"),
        ("tampered", "max_tampered_count"),
    ],
)
def test_count_limits_apply_to_combined_release_evidence(status, rule):
    report = evaluate_policy_matrix(
        {"prod": {rule: 1}},
        {
            "first": {"files": [{"path": "same-name", "status": status}]},
            "second": {"files": [{"path": "same-name", "status": status}]},
        },
    )
    assert all(c["policy_passed"] for c in report["cells"])
    assert not report["release_ready"]
    aggregate = report["profiles"][0]["aggregate_result"]
    assert aggregate["artifact_count"] == 2
    assert aggregate["status_counts"][status] == 2
    assert aggregate["violations"][0]["rule_id"] == rule
    for renderer in (render_matrix_markdown, render_matrix_html):
        rendered = renderer(report)
        assert "All evidence (combined)" in rendered and "FAIL" in rendered
    sarif = json.loads(render_matrix_sarif(report))
    assert (
        sarif["runs"][0]["results"][0]["properties"]["evidence"]
        == "All evidence (combined)"
    )


def test_evidence_collection_occurs_once_per_entry_before_profile_checks(monkeypatch):
    import aegismark.policy_matrix as matrix

    original = matrix._normalize
    calls = []

    def collect(value, *args):
        calls.append(value)
        return original(value, *args)

    monkeypatch.setattr(matrix, "_normalize", collect)
    evidence = {
        str(i): {"files": [{"path": "artifact", "status": "verified"}]}
        for i in range(3)
    }
    report = evaluate_policy_matrix(PROFILES, evidence)
    assert len(calls) == 3 and len(report["cells"]) == 9
    with pytest.raises(ValueError):
        evaluate_policy_matrix({"bad": {"unknown": True}}, evidence)
    assert len(calls) == 3


@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
@pytest.mark.parametrize(
    "kind", ["artifact", "stream", "dataset", "dataset-stream", "capsule", "dsse"]
)
def test_all_supported_evidence_kinds_preserve_verification_scope(
    tmp_path, algorithm, kind
):
    private, public, _ = generate_ed25519_keypair()
    signing = {"secret": "fixture"} if algorithm == "hmac" else {"signing_key": private}
    verification = (
        {"secret": "fixture"} if algorithm == "hmac" else {"public_key": public}
    )
    artifact = tmp_path / "asset.pdf"
    artifact.write_bytes(
        embed_pdf(make_minimal_pdf(), owner="fixture", timestamp=0, **signing)
    )
    if kind == "artifact":
        evidence = artifact
    elif kind == "capsule":
        root = tmp_path / "assets"
        root.mkdir()
        (root / "data.bin").write_bytes(b"capsule original fixture")
        evidence = tmp_path / "release.aegismark-capsule.zip"
        pack_capsule(root, evidence, timestamp=0, **signing)
    elif kind == "dsse":
        stream = tmp_path / "weights.bin"
        stream.write_bytes(b"original weights fixture")
        receipt = sign_stream(stream, timestamp=0, **signing)["provenance"]
        evidence = export_intoto(receipt, private, secret=verification.get("secret"))
        verification = {"public_key": public}
    else:
        source = tmp_path / "rows.jsonl"
        source.write_bytes(b'{"id":1}\n{"id":2}\n')
        signer = {
            "stream": sign_stream,
            "dataset": sign_dataset,
            "dataset-stream": stream_sign_jsonl,
        }[kind]
        evidence = Path(signer(source, timestamp=0, **signing)["output"])
    report = evaluate_policy_matrix(
        {"prod": {"require_all_verified": True}}, {"release": evidence}, **verification
    )
    assert report["release_ready"], report
    scope = report["evidence"][0]["evidence_scope"]
    assert "caller-supplied" not in scope
    if kind == "dsse":
        assert "subject content not re-read" in scope
    if kind == "dataset-stream":
        assert "canonical-jsonl-rows" in scope


@pytest.mark.parametrize("streaming", [False, True])
def test_missing_dataset_artifact_never_satisfies_full_verification(
    tmp_path, streaming
):
    source = tmp_path / "rows.jsonl"
    source.write_bytes(b'{"id":1}\n')
    signer = stream_sign_jsonl if streaming else sign_dataset
    sidecar = signer(source, "fixture", timestamp=0)["output"]
    source.unlink()
    report = evaluate_policy_matrix(PROFILES, {"data": sidecar}, secret="fixture")
    assert not report["release_ready"]
    assert (
        report["evidence"][0]["evidence_scope"]
        == "signed-summary-only; artifact unavailable"
    )
    assert not next(c for c in report["cells"] if c["profile"] == "staging")[
        "policy_passed"
    ]


@pytest.mark.parametrize("kind", ["stream", "dataset", "dataset-stream"])
def test_direct_artifact_paths_discover_sidecars_and_tampering(tmp_path, kind):
    source = tmp_path / "rows.jsonl"
    source.write_bytes(b'{"id":1}\n')
    signer = {
        "stream": sign_stream,
        "dataset": sign_dataset,
        "dataset-stream": stream_sign_jsonl,
    }[kind]
    signer(source, "fixture", timestamp=0)
    profiles = {"prod": {"require_all_verified": True, "max_tampered_count": 0}}
    assert evaluate_policy_matrix(profiles, {"data": source}, secret="fixture")[
        "release_ready"
    ]
    source.write_bytes(b'{"id":2}\n')
    report = evaluate_policy_matrix(profiles, {"data": source}, secret="fixture")
    assert (
        not report["release_ready"]
        and report["evidence"][0]["status_counts"]["tampered"] == 1
    )


def test_directory_live_audit_and_revoked_capsule_manifest(tmp_path):
    private, public, _ = generate_ed25519_keypair()
    ring = Keyring.init_keyring(tmp_path / "keyring.json")
    ring.add_key(public, "publisher", "publisher", created_at=0)
    root = tmp_path / "assets"
    root.mkdir()
    (root / "a.pdf").write_bytes(
        embed_pdf(make_minimal_pdf(), owner="fixture", signing_key=private, timestamp=0)
    )
    profiles = {"prod": {"require_all_verified": True}}
    report = evaluate_policy_matrix(profiles, {"directory": root}, keyring=ring)
    assert report["release_ready"]
    assert report["evidence"][0]["evidence_scope"].startswith("live-directory")
    capsule = tmp_path / "release.aegismark-capsule.zip"
    pack_capsule(root, capsule, signing_key=private, timestamp=0)
    ring.revoke_key(public, reason="revoked", timestamp=1)
    rejected = evaluate_policy_matrix(
        profiles, {"capsule": capsule}, keyring=ring, public_key=public
    )
    assert (
        not rejected["release_ready"] and rejected["evidence"][0]["artifact_count"] >= 1
    )


def test_offline_html_markdown_sarif_escape_all_untrusted_names_and_paths():
    label = '<img src=x onerror="alert(1)">|[x] & \n'
    profiles = {label: {"require_all_verified": True}}
    report = evaluate_policy_matrix(
        profiles,
        {
            label: {
                "files": [{"path": "<script>alert(1)<script>", "status": "unsigned"}]
            }
        },
    )
    for renderer in (render_matrix_html, render_matrix_markdown):
        text = renderer(report)
        assert "<img" not in text and "<script>" not in text and "&lt;" in text
    document = render_matrix_html(report)
    assert "<script" not in document and "src=" not in document.replace("src=x", "")
    assert (
        "Content-Security-Policy" in document and "Raw JSON release bundle" in document
    )
    sarif = json.loads(render_matrix_sarif(report))
    assert sarif["version"] == "2.1.0"
    finding = sarif["runs"][0]["results"][0]
    assert finding["properties"]["profile"] == label
    assert finding["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ].startswith("%3Cscript%3E")


@pytest.mark.parametrize("format", ["json", "markdown", "sarif", "html"])
def test_matrix_cli_formats_success_failure_and_explicit_profile_files(
    tmp_path, capsys, format
):
    audit = tmp_path / "audit.json"
    audit.write_text(
        json.dumps({"files": [{"path": "asset", "status": "verified"}]}),
        encoding="utf-8",
    )
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"require_all_verified": True}), encoding="utf-8")
    output = tmp_path / ("matrix." + format)
    command = [
        "policy",
        "matrix",
        "--profile",
        "prod=" + str(policy),
        "--input",
        "audit=" + str(audit),
        "--format",
        format,
        "--output",
        str(output),
    ]
    assert main(command) == 0
    assert capsys.readouterr().out == output.read_text(encoding="utf-8")
    audit.write_text(
        json.dumps({"files": [{"path": "asset", "status": "unsigned"}]}),
        encoding="utf-8",
    )
    assert main(command) == 1
    capsys.readouterr()
    assert main([*command[:-2], "--output", str(policy)]) == 2
    assert "overwrite" in capsys.readouterr().err


def test_matrix_manifest_paths_are_relative_to_manifest_and_duplicate_inputs_reject(
    tmp_path, capsys
):
    profiles = tmp_path / "profiles.json"
    profiles.write_text(
        json.dumps({"prod": {"require_all_verified": True}}), encoding="utf-8"
    )
    root = tmp_path / "evidence"
    root.mkdir()
    (root / "audit.json").write_text(
        json.dumps({"files": [{"path": "a", "status": "verified"}]}), encoding="utf-8"
    )
    manifest = root / "manifest.json"
    manifest.write_text(json.dumps({"audit": "audit.json"}), encoding="utf-8")
    assert (
        main(
            [
                "policy",
                "matrix",
                "--profiles",
                str(profiles),
                "--evidence-manifest",
                str(manifest),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["release_ready"]
    assert (
        main(
            [
                "policy",
                "matrix",
                "--profiles",
                str(profiles),
                "--input",
                "duplicate=a.json",
                "--input",
                "duplicate=b.json",
            ]
        )
        == 2
    )
    assert "duplicate" in capsys.readouterr().err


@pytest.mark.parametrize(
    "suffix", [".aegismark.json", ".aegismark-dataset-stream.json"]
)
def test_matrix_output_cannot_overwrite_implicit_sidecar(tmp_path, capsys, suffix):
    source = tmp_path / "rows.jsonl"
    source.write_bytes(b"{}\n")
    (stream_sign_jsonl if "dataset-stream" in suffix else sign_dataset)(
        source, "fixture", timestamp=0
    )
    sidecar = Path(str(source) + suffix)
    original = sidecar.read_bytes()
    profile = tmp_path / "profiles.json"
    profile.write_text(
        json.dumps({"prod": {"require_all_verified": True}}), encoding="utf-8"
    )
    assert (
        main(
            [
                "policy",
                "matrix",
                "--profiles",
                str(profile),
                "--input",
                "data=" + str(source),
                "--secret",
                "fixture",
                "--output",
                str(sidecar),
            ]
        )
        == 2
    )
    assert "overwrite" in capsys.readouterr().err and sidecar.read_bytes() == original


@pytest.mark.parametrize("bad", [None, [], {}, "", " ", 0, True])
def test_invalid_evidence_sets_reject_before_a_report_can_claim_readiness(bad):
    with pytest.raises(ValueError):
        evaluate_policy_matrix(PROFILES, bad)
