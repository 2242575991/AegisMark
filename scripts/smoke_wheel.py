"""Smoke the built wheel with `python -I scripts/smoke_wheel.py DIST.whl`.

The wheel is first on sys.path; every AegisMark module must originate there.
Existing environment dependencies are reused, without installing an editable
checkout. Disposable artifacts remain beside the wheel and are always removed.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
import warnings
import wave
import xml.etree.ElementTree as ET
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from importlib.metadata import metadata, version
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any


def smoke_wheel(wheel: Path) -> dict[str, Any]:
    if not sys.flags.isolated:
        raise ValueError("run this smoke test with Python -I")
    # -I deliberately ignores PYTHONWARNINGS, so enforce the release gate here too.
    warnings.simplefilter("error")
    wheel = wheel.resolve(strict=True)
    if wheel.suffix != ".whl":
        raise ValueError("provide a built wheel")
    sys.path.insert(0, str(wheel))

    import numpy as np

    import aegismark
    from aegismark.audio import embed_audio
    from aegismark.audio.wav_watermark import MIN_SAMPLES
    from aegismark.audit import audit_directory, audit_exit_code, render_audit_json
    from aegismark.bundle import create_bundle
    from aegismark.cli import main as cli_main
    from aegismark.code import embed_code, embed_text
    from aegismark.crypto.asymmetric import generate_ed25519_keypair
    from aegismark.doctor import run_diagnostics
    from aegismark.image import BlindWatermarker
    from aegismark.inspect import inspect_artifact, to_c2pa_jsonld
    from aegismark.office import (
        OFFICE_FORMATS,
        embed_office,
        make_minimal_office,
        verify_office,
    )
    from aegismark.pdf import embed_pdf, make_minimal_pdf, verify_pdf
    from aegismark.report.junit import render_audit_junit
    from aegismark.report.sarif import render_audit_sarif
    from aegismark.sbom import attest_sbom, generate_sbom
    from aegismark.trust import Keyring, key_id
    from aegismark.trust.proofs import (
        verify_consistency_export,
        verify_inclusion_export,
    )
    from aegismark.trust.transparency import (
        TransparencyLog,
        verify_inclusion_proof,
        verify_log,
    )
    from aegismark.vector import embed_svg
    from aegismark.web.trust import verify_trust_request

    assert aegismark.__version__ == version("aegismark") == "1.11.0"
    package_metadata = metadata("aegismark")
    assert package_metadata["License-Expression"] == "Apache-2.0"
    assert set(package_metadata.get_all("License-File", [])) == {"LICENSE", "NOTICE"}
    assert "Development Status :: 5 - Production/Stable" in package_metadata.get_all(
        "Classifier", []
    )
    assert aegismark.__all__ == ["__version__"]
    assert 'data-tab="pdf"' in files("aegismark.web").joinpath("studio.html").read_text(
        encoding="utf-8"
    )
    assert files("aegismark").joinpath("py.typed").is_file()
    studio_html = (
        files("aegismark.web").joinpath("studio.html").read_text(encoding="utf-8")
    )
    assert 'data-tab="trust"' in studio_html and studio_html.count('role="tab"') == 9
    diagnostic_report = run_diagnostics()
    assert diagnostic_report["ready"], diagnostic_report
    trust_demo = verify_trust_request({"demo": True})
    assert (
        trust_demo["authenticated"] and trust_demo["inclusion"]["verification_passed"]
    )
    demo_inputs = trust_demo["demo_inputs"]
    assert verify_trust_request({**demo_inputs, "proof": trust_demo["inclusion"]})[
        "proof_valid"
    ]
    assert 'data-tab="office"' in files("aegismark.web").joinpath(
        "studio.html"
    ).read_text(encoding="utf-8")
    key = "public-wheel-smoke-fixture"
    owner, epoch = "Wheel smoke publisher", 1_700_000_000
    private, public, _ = generate_ed25519_keypair()
    original = make_minimal_pdf()
    for algorithm in ("HMAC-SHA256", "Ed25519"):
        modality_signing = (
            {"secret": key} if algorithm == "HMAC-SHA256" else {"signing_key": private}
        )
        verification = (
            {"secret": key} if algorithm == "HMAC-SHA256" else {"public_key": public}
        )
        pdf_marked = embed_pdf(
            original, owner=owner, timestamp=epoch, **modality_signing
        )
        assert verify_pdf(pdf_marked, **verification)["verification_passed"]
        assert not verify_pdf(pdf_marked + b"\n", **verification)["verification_passed"]
        assert not verify_pdf(original, **verification)["verification_passed"]
        for format in OFFICE_FORMATS:
            original_office = make_minimal_office(format)
            office = embed_office(
                original_office, owner=owner, timestamp=epoch, **modality_signing
            )
            assert verify_office(office, **verification)["verification_passed"]
            assert not verify_office(original_office, **verification)[
                "verification_passed"
            ]
            with zipfile.ZipFile(io.BytesIO(office)) as archive:
                parts = {name: archive.read(name) for name in archive.namelist()}
            target = {
                "docx": "word/document.xml",
                "xlsx": "xl/worksheets/sheet1.xml",
                "pptx": "ppt/slides/slide1.xml",
            }[format]
            parts[target] += b" "
            office_changed = io.BytesIO()
            with zipfile.ZipFile(office_changed, "w") as archive:
                for name, data in parts.items():
                    archive.writestr(name, data)
            assert not verify_office(office_changed.getvalue(), **verification)[
                "verification_passed"
            ]
    modalities = set()
    with TemporaryDirectory(prefix=".wheel-smoke-", dir=wheel.parent) as temporary:
        root = Path(temporary)
        (root / "document.bin").write_bytes(
            embed_pdf(original, key, owner, timestamp=epoch)
        )
        (root / "source.bin").write_text(
            embed_code("VALUE = ['fixture']\n", key, owner, timestamp=epoch),
            encoding="utf-8",
        )
        (root / "text.bin").write_text(
            embed_text("original procedural words " * 40, key, owner, timestamp=epoch),
            encoding="utf-8",
        )
        (root / "vector.bin").write_text(
            embed_svg(
                '<svg><rect width="10" height="10"/></svg>', key, owner, timestamp=epoch
            ),
            encoding="utf-8",
        )
        from aegismark.benchmark.samples import make_samples

        image = BlindWatermarker(key).embed(
            make_samples()["harbor"], owner, timestamp=epoch
        )
        image.save(root / "image.bin", format="PNG")
        pcm = np.random.default_rng(2027).normal(0, 2400, MIN_SAMPLES + 1024)
        buffer = io.BytesIO()
        with wave.open(buffer, "wb") as wav:
            wav.setparams((1, 2, 44100, 0, "NONE", "not compressed"))
            wav.writeframes(np.rint(pcm).astype("<i2").tobytes())
        audio = embed_audio(buffer.getvalue(), key, owner, timestamp=epoch)
        (root / "audio.bin").write_bytes(audio.wav_bytes)
        (root / "audio.bin.aegismark.json").write_text(
            json.dumps(audio.receipt), encoding="utf-8"
        )
        inventory = root / "inventory"
        inventory.mkdir()
        (inventory / "original.txt").write_text("fixture", encoding="utf-8")
        sbom = attest_sbom(
            generate_sbom(inventory, timestamp=epoch),
            inventory,
            owner,
            secret=key,
            timestamp=epoch,
        )
        (root / "sbom.bin").write_text(json.dumps(sbom), encoding="utf-8")
        for format in OFFICE_FORMATS:
            (root / (format + ".bin")).write_bytes(
                embed_office(make_minimal_office(format), key, owner, timestamp=epoch)
            )
        manifest = root / "bundle.bin"
        create_bundle(root, owner, secret=key, timestamp=epoch, output=manifest)
        for name in (
            "document",
            "source",
            "text",
            "vector",
            "image",
            "audio",
            "sbom",
            "bundle",
            *OFFICE_FORMATS,
        ):
            report = inspect_artifact(root / (name + ".bin"), key)
            assert report["verification_passed"], report
            linked = to_c2pa_jsonld(report)
            assert linked["assertions"][0]["receipt"] == report["receipt"]
            assert linked["assertions"][0]["verification"]["verification_passed"]
            modalities.add(report["modality"])
        assert (
            cli_main(["inspect", str(root / "document.bin"), "--secret", key, "--json"])
            == 0
        )
        assert (
            cli_main(
                ["office", "verify", "--input", str(root / "docx.bin"), "--secret", key]
            )
            == 0
        )
        serial = audit_directory(root, key, workers=1, excludes=("inventory/**",))
        parallel = audit_directory(root, key, workers=4, excludes=("inventory/**",))
        assert render_audit_json(serial) == render_audit_json(parallel)
        assert serial["summary"]["status_counts"]["verified"] == 11, serial
        sarif = json.loads(render_audit_sarif(serial))
        assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"] == []
        assert ET.fromstring(render_audit_junit(serial)).get("failures") == "0"
        from aegismark.audit import render_audit_markdown

        assert "## Modality counts" in render_audit_markdown(serial)
        assert (
            audit_exit_code(serial, fail_on_tampered=True, fail_on_unsigned=True) == 0
        )
        (inventory / "original.txt").write_text("changed", encoding="utf-8")
        assert not inspect_artifact(manifest, key)["verification_passed"]
        trust_root = root / "trust-workflow"
        trust_root.mkdir()
        policy = Keyring.init_keyring(trust_root / "keyring.json")
        old = policy.add_key(public, "release", owner, created_at=0)
        signed_pdf = trust_root / "signed.pdf"
        signed_pdf.write_bytes(
            embed_pdf(original, owner=owner, timestamp=epoch, signing_key=private)
        )
        assert inspect_artifact(signed_pdf, keyring=policy)["verification_passed"]
        next_private, next_public, _ = generate_ed25519_keypair()
        successor = policy.rotate_key(old.key_id, next_public, timestamp=1)
        historical = inspect_artifact(signed_pdf, keyring=policy)
        assert historical["verification_passed"]
        assert historical["trust_state"] == "trusted-rotated"
        # A real keyring rejection must survive packaged SARIF serialization.
        unknown_policy = Keyring.from_json(b'{"schema_version":1,"keys":[]}')
        untrusted_audit = audit_directory(trust_root, keyring=unknown_policy)
        untrusted_results = json.loads(render_audit_sarif(untrusted_audit))["runs"][0][
            "results"
        ]
        assert any(
            row["ruleId"] == "AEGIS-KEY-UNTRUSTED-003" for row in untrusted_results
        )
        log = TransparencyLog(trust_root / "receipts.jsonl")
        log.append(
            artifact_path="signed.pdf",
            modality="pdf",
            receipt_sha256=hashlib.sha256(
                json.dumps(historical["receipt"], sort_keys=True).encode("utf-8")
            ).hexdigest(),
            owner=owner,
            asset_id="smoke",
            key_id=key_id(public),
            timestamp=epoch,
        )
        checkpoint = log.checkpoint(signing_key=next_private, timestamp=epoch)
        assert verify_log(log.path, keyring=policy)["verification_passed"]
        proof = log.prove(0)
        assert verify_inclusion_proof(
            proof["entry_hash"], 0, 1, proof["proof"], checkpoint.merkle_root
        )
        exported = log.prove_inclusion(0)
        assert verify_inclusion_export(exported, checkpoint=checkpoint, keyring=policy)[
            "authenticated"
        ]
        assert verify_consistency_export(log.prove_consistency(0))[
            "verification_passed"
        ]
        log.append(
            artifact_path="second.pdf",
            modality="pdf",
            receipt_sha256="a" * 64,
            owner=owner,
            asset_id="second",
            key_id=successor.key_id,
            timestamp=epoch,
        )
        assert verify_consistency_export(log.prove_consistency(1))[
            "verification_passed"
        ]
        policy.revoke_key(old.key_id, "wheel smoke revocation", timestamp=2)
        assert not inspect_artifact(signed_pdf, keyring=policy)["verification_passed"]
        policy.revoke_key(
            successor.key_id, "wheel smoke signer revocation", timestamp=2
        )
        assert not verify_log(log.path, keyring=policy)["verification_passed"]
        log.path.write_bytes(b"")
        assert not verify_log(log.path, checkpoint=checkpoint, public_key=next_public)[
            "verification_passed"
        ]
        stream_root = root / "stream-workflow"
        stream_root.mkdir()
        private_path, public_path = (
            stream_root / "private.pem",
            stream_root / "public.pem",
        )
        private_path.write_bytes(private)
        public_path.write_bytes(public)
        stream_policy = Keyring.init_keyring(stream_root / "keyring.json")
        stream_policy.add_key(public, "wheel DSSE signer", owner, created_at=0)

        def cli_json(arguments: list[str], expected: int = 0) -> dict[str, Any]:
            captured = io.StringIO()
            with redirect_stdout(captured):
                code = cli_main(arguments)
            assert code == expected, (arguments, code, captured.getvalue())
            result: dict[str, Any] = json.loads(captured.getvalue())
            return result

        for algorithm in ("HMAC-SHA256", "Ed25519"):
            model = stream_root / (algorithm + ".safetensors")
            model.write_bytes(bytes(range(251)) * 256)
            signing = (
                ["--secret", key]
                if algorithm == "HMAC-SHA256"
                else ["--signing-key", str(private_path)]
            )
            verifying = (
                ["--secret", key]
                if algorithm == "HMAC-SHA256"
                else ["--keyring", str(stream_policy.path)]
            )
            streamed = cli_json(
                [
                    "stream",
                    "sign",
                    "--input",
                    str(model),
                    "--chunk-size",
                    "1024",
                    "--timestamp",
                    str(epoch),
                    *signing,
                ]
            )
            assert (
                streamed["provenance"]["statement"]["whole_sha256"]
                == hashlib.sha256(model.read_bytes()).hexdigest()
            )
            assert cli_json(["stream", "verify", "--input", str(model), *verifying])[
                "verification_passed"
            ]
            attestation = stream_root / (algorithm + ".intoto.json")
            cli_json(
                [
                    "attest",
                    "export-intoto",
                    "--input",
                    streamed["output"],
                    "--signing-key",
                    str(private_path),
                    "--output",
                    str(attestation),
                    *(["--secret", key] if algorithm == "HMAC-SHA256" else []),
                ]
            )
            for pinned in (
                ["--public-key", str(public_path)],
                ["--keyring", str(stream_policy.path)],
            ):
                assert cli_json(
                    [
                        "attest",
                        "verify-intoto",
                        "--input",
                        str(attestation),
                        *pinned,
                    ]
                )["verification_passed"]
            changed = bytearray(model.read_bytes())
            changed[1300] ^= 1
            model.write_bytes(changed)
            localized = cli_json(
                [
                    "stream",
                    "verify",
                    "--input",
                    str(model),
                    *verifying,
                ],
                expected=1,
            )
            assert localized["tampered_chunks"] == [1]
            dataset_root = stream_root / (algorithm + "-datasets")
            dataset_root.mkdir()
            for dataset_format in ("jsonl", "csv", "tsv"):
                corpus = dataset_root / ("corpus." + dataset_format)
                rows = [
                    {"id": str(i), "text": f"original fixture row {i}"}
                    for i in range(10)
                ]
                if dataset_format == "jsonl":
                    corpus.write_text(
                        "".join(json.dumps(row) + "\n" for row in rows),
                        encoding="utf-8",
                    )
                else:
                    with corpus.open("w", encoding="utf-8", newline="") as output:
                        writer = csv.DictWriter(
                            output,
                            fieldnames=["id", "text"],
                            delimiter="," if dataset_format == "csv" else "\t",
                        )
                        writer.writeheader()
                        writer.writerows(rows)
                signed_dataset = cli_json(
                    [
                        "dataset",
                        "sign",
                        "--input",
                        str(corpus),
                        "--timestamp",
                        str(epoch),
                        *signing,
                    ]
                )
                assert cli_json(
                    ["dataset", "verify", "--input", str(corpus), *verifying]
                )["verification_passed"]
                if dataset_format == "jsonl":
                    streamed_rows = cli_json(
                        [
                            "dataset",
                            "stream-sign",
                            "--input",
                            str(corpus),
                            "--timestamp",
                            str(epoch),
                            *signing,
                        ]
                    )
                    assert cli_json(
                        ["dataset", "stream-verify", "--input", str(corpus), *verifying]
                    )["verification_passed"]
                    profile = cli_json(["dataset", "profile", "--input", str(corpus)])
                    assert profile["row_count"] == profile["unique_row_count"] == 10
                    assert profile["duplicate_row_count"] == 0
                    rendered_profile = io.StringIO()
                    with redirect_stdout(rendered_profile):
                        assert (
                            cli_main(
                                [
                                    "dataset",
                                    "profile",
                                    "--input",
                                    str(corpus),
                                    "--format",
                                    "markdown",
                                ]
                            )
                            == 0
                        )
                    assert "# JSONL corpus profile" in rendered_profile.getvalue()
                    html_lineage = dataset_root / "stream-lineage.html"
                    captured_lineage = io.StringIO()
                    with redirect_stdout(captured_lineage):
                        assert (
                            cli_main(
                                [
                                    "graph",
                                    "export",
                                    "--input",
                                    streamed_rows["output"],
                                    "--format",
                                    "html",
                                    "--output",
                                    str(html_lineage),
                                    *verifying,
                                ]
                            )
                            == 0
                        )
                    assert "Raw JSON inspector" in html_lineage.read_text(
                        encoding="utf-8"
                    )
                    assert "verified-receipt-signature" in captured_lineage.getvalue()
                    original_rows = corpus.read_bytes()
                    corpus.write_bytes(original_rows + b'{"id":"added","text":"row"}\n')
                    mismatch = cli_json(
                        [
                            "dataset",
                            "stream-verify",
                            "--input",
                            str(corpus),
                            *verifying,
                        ],
                        expected=1,
                    )
                    assert (
                        mismatch["added_rows"] == [10]
                        and mismatch["mismatched_row_count"] == 1
                    )
                    corpus.write_bytes(original_rows)
                marked = dataset_root / ("marked." + dataset_format)
                cli_json(
                    [
                        "dataset",
                        "watermark",
                        "--input",
                        str(corpus),
                        "--output",
                        str(marked),
                        "--columns",
                        "text",
                        "--stealth",
                        "--timestamp",
                        str(epoch),
                        *signing,
                    ]
                )
                # Retain exactly 20% of rows without the original order or sidecar.
                sampled = dataset_root / ("sampled." + dataset_format)
                if dataset_format == "jsonl":
                    sample_rows = marked.read_bytes().splitlines()
                    sampled.write_bytes(sample_rows[7] + b"\n" + sample_rows[2] + b"\n")
                else:
                    with marked.open("r", encoding="utf-8", newline="") as input_stream:
                        sample_rows_dict = list(
                            csv.DictReader(
                                input_stream,
                                delimiter="," if dataset_format == "csv" else "\t",
                            )
                        )
                    with sampled.open("w", encoding="utf-8", newline="") as output:
                        writer = csv.DictWriter(
                            output,
                            fieldnames=["id", "text"],
                            delimiter="," if dataset_format == "csv" else "\t",
                        )
                        writer.writeheader()
                        writer.writerows([sample_rows_dict[7], sample_rows_dict[2]])
                recovered = cli_json(
                    ["dataset", "detect", "--input", str(sampled), *verifying]
                )
                assert recovered["confidence"] == 1 and recovered[
                    "recovered_row_indices"
                ] == [2, 7]
                policy_path = dataset_root / "policy.json"
                policy_path.write_text(
                    json.dumps(
                        {
                            "require_all_verified": True,
                            "allowed_algorithms": [algorithm],
                            "max_tampered_count": 0,
                        }
                    ),
                    encoding="utf-8",
                )
                assert cli_json(
                    [
                        "policy",
                        "check",
                        "--policy",
                        str(policy_path),
                        "--input",
                        signed_dataset["output"],
                        *verifying,
                    ]
                )["policy_passed"]
        html_assets = stream_root / "html-assets"
        html_assets.mkdir()
        (html_assets / "signed.pdf").write_bytes(
            embed_pdf(original, owner=owner, signing_key=private, timestamp=epoch)
        )
        html_output = stream_root / "executive-audit.html"
        html_result = cli_json(
            [
                "audit-dir",
                str(html_assets),
                "--format",
                "html",
                "--output",
                str(html_output),
                "--keyring",
                str(stream_policy.path),
            ]
        )
        assert html_result["summary"]["status_counts"]["verified"] == 1
        html_report = html_output.read_text(encoding="utf-8")
        assert html_report.count('class="kpi"') == 4
        assert (
            "Trust / keyring summary" in html_report
            and "PASS · verified" in html_report
        )
        assert "<script src=" not in html_report and "@import" not in html_report
        baseline_path, current_path = (
            stream_root / "baseline.json",
            stream_root / "current.json",
        )
        baseline_path.write_text(json.dumps(html_result), encoding="utf-8")
        current = json.loads(json.dumps(html_result))
        current["files"][0]["status"] = "tampered"
        current_path.write_text(json.dumps(current), encoding="utf-8")
        diff = cli_json(
            [
                "audit-diff",
                str(baseline_path),
                str(current_path),
                "--fail-on-regression",
            ],
            expected=1,
        )
        assert diff["regressions"]["newly_tampered"] == ["signed.pdf"]
        assert not cli_json(["audit-diff", str(baseline_path), str(baseline_path)])[
            "has_regressions"
        ]
        for algorithm in ("HMAC-SHA256", "Ed25519"):
            payload_root = stream_root / (algorithm + "-capsule")
            payload_root.mkdir()
            model = payload_root / "weights.bin"
            model.write_bytes(bytes(range(251)) * 8)
            signing = (
                ["--secret", key]
                if algorithm == "HMAC-SHA256"
                else ["--signing-key", str(private_path)]
            )
            verifying = (
                ["--secret", key]
                if algorithm == "HMAC-SHA256"
                else ["--public-key", str(public_path)]
            )
            cli_json(
                ["stream", "sign", "--input", str(model), "--timestamp", "0", *signing]
            )
            sbom_root = payload_root / "inventory"
            sbom_root.mkdir()
            (sbom_root / "source.txt").write_text("fixture", encoding="utf-8")
            document = attest_sbom(
                generate_sbom(sbom_root, timestamp=0),
                sbom_root,
                owner,
                timestamp=0,
                **(
                    {"secret": key}
                    if algorithm == "HMAC-SHA256"
                    else {"signing_key": private}
                ),
            )
            sbom_path = payload_root / "sbom.json"
            sbom_path.write_text(json.dumps(document), encoding="utf-8")
            dsse_path = payload_root / "sbom.intoto.json"
            cli_json(
                [
                    "sbom",
                    "attest-intoto",
                    "--input",
                    str(sbom_path),
                    "--output",
                    str(dsse_path),
                    "--signing-key",
                    str(private_path),
                    *(["--secret", key] if algorithm == "HMAC-SHA256" else []),
                ]
            )
            assert cli_json(
                [
                    "attest",
                    "verify-intoto",
                    "--input",
                    str(dsse_path),
                    "--public-key",
                    str(public_path),
                ]
            )["verification_passed"]
            assert not cli_json(
                ["sbom", "diff", str(sbom_path), str(sbom_path), "--fail-on-drift"]
            )["has_drift"]
            current_sbom = stream_root / (algorithm + "-current-sbom.json")
            changed_sbom = json.loads(json.dumps(document))
            changed_sbom["components"][0]["version"] = "2"
            current_sbom.write_text(json.dumps(changed_sbom), encoding="utf-8")
            assert cli_json(
                ["sbom", "diff", str(sbom_path), str(current_sbom), "--fail-on-drift"],
                expected=1,
            )["version_changes"]
            capsule_path = stream_root / (algorithm + ".aegismark-capsule.zip")
            cli_json(
                [
                    "capsule",
                    "pack",
                    "--input-dir",
                    str(payload_root),
                    "--output",
                    str(capsule_path),
                    *signing,
                ]
            )
            capsule_verifying = [
                *verifying,
                *(
                    ["--public-key", str(public_path)]
                    if algorithm == "HMAC-SHA256"
                    else []
                ),
            ]
            assert cli_json(
                ["capsule", "verify", "--input", str(capsule_path), *capsule_verifying]
            )["verification_passed"]
            unverified_inventory = cli_json(
                ["capsule", "inspect", "--input", str(capsule_path)]
            )
            assert unverified_inventory["signature_status"] == "unverified"
            assert not unverified_inventory["verification_passed"]
            assert cli_json(
                [
                    "capsule",
                    "inspect",
                    "--input",
                    str(capsule_path),
                    *capsule_verifying,
                ]
            )["verification_passed"]
            for inventory_format in ("markdown", "html"):
                inventory_output = stream_root / (
                    algorithm + "-inventory." + inventory_format
                )
                inventory_text = io.StringIO()
                with redirect_stdout(inventory_text):
                    assert (
                        cli_main(
                            [
                                "capsule",
                                "inspect",
                                "--input",
                                str(capsule_path),
                                "--format",
                                inventory_format,
                                "--output",
                                str(inventory_output),
                            ]
                        )
                        == 0
                    )
                assert (
                    inventory_output.read_text(encoding="utf-8")
                    == inventory_text.getvalue()
                )
            graph_result = cli_json(
                ["graph", "export", "--input", str(capsule_path), *capsule_verifying]
            )
            assert graph_result["evidence_scope"] == "verified-capsule"
            for format in ("mermaid", "dot", "html"):
                captured = io.StringIO()
                with redirect_stdout(captured):
                    status = cli_main(
                        [
                            "graph",
                            "export",
                            "--input",
                            str(capsule_path),
                            "--format",
                            format,
                            *capsule_verifying,
                        ]
                    )
                assert status == 0 and captured.getvalue().startswith(
                    "flowchart LR"
                    if format == "mermaid"
                    else "<!doctype html>"
                    if format == "html"
                    else "digraph"
                )
        from aegismark.attest import export_intoto, verify_intoto
        from aegismark.quorum import verify_quorum
        from aegismark.stream import sign_stream

        quorum_root = root / "quorum-matrix-workflow"
        quorum_root.mkdir()
        witness_private, witness_public, _ = generate_ed25519_keypair()
        witness_path = quorum_root / "reviewer.key"
        witness_path.write_bytes(witness_private)
        quorum_ring = Keyring.init_keyring(quorum_root / "keyring.json")
        quorum_ring.add_key(public, "publisher", "build-team", created_at=0)
        quorum_ring.add_key(witness_public, "reviewer", "security-team", created_at=0)
        model = quorum_root / "model.bin"
        model.write_bytes(b"original wheel quorum fixture")
        model_receipt = sign_stream(model, signing_key=private, timestamp=0)
        initial = export_intoto(model_receipt["provenance"], private)
        source_envelope = quorum_root / "publisher.intoto.json"
        source_envelope.write_text(json.dumps(initial), encoding="utf-8")
        endorsed_path = quorum_root / "endorsed.intoto.json"
        endorsed = cli_json(
            [
                "attest",
                "cosign",
                "--input",
                str(source_envelope),
                "--output",
                str(endorsed_path),
                "--signing-key",
                str(witness_path),
                "--keyring",
                str(quorum_ring.path),
            ]
        )
        assert endorsed["payload"] == initial["payload"]
        assert endorsed["signatures"][:-1] == initial["signatures"]
        for pin in (public, witness_public):
            assert verify_intoto(endorsed, public_key=pin)["verification_passed"]
        quorum_policy = quorum_root / "quorum-policy.json"
        quorum_policy.write_text(
            json.dumps(
                {
                    "threshold": 2,
                    "distinct_owners": True,
                    "required_roles": ["build", "review"],
                    "signer_metadata": {
                        key_id(public): {"roles": ["build"]},
                        key_id(witness_public): {"roles": ["review"]},
                    },
                }
            ),
            encoding="utf-8",
        )
        quorum_command = [
            "attest",
            "verify-quorum",
            "--input",
            str(endorsed_path),
            "--keyring",
            str(quorum_ring.path),
            "--policy",
            str(quorum_policy),
        ]
        assert cli_json(quorum_command)["trusted_signer_count"] == 2
        for report_format in ("markdown", "sarif"):
            captured = io.StringIO()
            with redirect_stdout(captured):
                assert cli_main([*quorum_command, "--format", report_format]) == 0
            assert captured.getvalue()
        profiles = quorum_root / "profiles.json"
        profiles.write_text(
            json.dumps(
                {
                    "dev": {"max_tampered_count": 0},
                    "airgap-prod": {
                        "require_all_verified": True,
                        "require_keyring_trust": True,
                    },
                }
            ),
            encoding="utf-8",
        )
        matrix_command = [
            "policy",
            "matrix",
            "--profiles",
            str(profiles),
            "--input",
            "model=" + str(model),
            "--input",
            "dsse=" + str(endorsed_path),
            "--keyring",
            str(quorum_ring.path),
        ]
        matrix_report = cli_json(matrix_command)
        assert matrix_report["release_ready"] and len(matrix_report["cells"]) == 4
        for report_format in ("markdown", "sarif", "html"):
            captured = io.StringIO()
            with redirect_stdout(captured):
                assert cli_main([*matrix_command, "--format", report_format]) == 0
            if report_format == "html":
                assert "<script" not in captured.getvalue()
                assert "Raw JSON release bundle" in captured.getvalue()
        from aegismark.redacted_proof import (
            create_redacted_proof,
            verify_redacted_proof,
        )
        from aegismark.repro_check import compare_artifacts

        disclosure_source = quorum_root / "private-audit.json"
        disclosure_source.write_text(
            json.dumps({"owner": owner, "internal_path": "/private/customer/model"}),
            encoding="utf-8",
        )
        disclosure_path = quorum_root / "public-proof.json"
        disclosure = cli_json(
            [
                "redact-proof",
                "create",
                "--input",
                str(disclosure_source),
                "--signing-key",
                str(private_path),
                "--disclose",
                "owner",
                "--output",
                str(disclosure_path),
            ]
        )
        assert "internal_path" not in json.dumps(disclosure)
        assert "/private/customer/model" not in json.dumps(disclosure)
        assert cli_json(
            [
                "redact-proof",
                "verify",
                "--input",
                str(disclosure_path),
                "--public-key",
                str(public_path),
                "--required-path",
                "/owner",
            ]
        )["disclosed_claims"] == {"/owner": owner}
        witness_proof_path = quorum_root / "reviewed-proof.json"
        witnessed = cli_json(
            [
                "redact-proof",
                "cosign",
                "--input",
                str(disclosure_path),
                "--signing-key",
                str(witness_path),
                "--keyring",
                str(quorum_ring.path),
                "--output",
                str(witness_proof_path),
            ]
        )
        assert witnessed["signatures"][:-1] == disclosure["signatures"]
        assert verify_redacted_proof(witnessed, keyring=quorum_ring, threshold=2)[
            "verification_passed"
        ]
        changed_proof = json.loads(json.dumps(witnessed))
        for leaf in changed_proof["leaves"]:
            if leaf["disclosure"]:
                leaf["disclosure"]["value"] = "tampered"
        assert not verify_redacted_proof(changed_proof, keyring=quorum_ring)[
            "verification_passed"
        ]
        dsse_disclosure = create_redacted_proof(
            endorsed, private, disclose=["/statement/_type"]
        )
        assert verify_redacted_proof(dsse_disclosure, public_keys=[public])[
            "verification_passed"
        ]
        left_repro, right_repro = (
            quorum_root / "linux.json",
            quorum_root / "windows.json",
        )
        left_repro.write_text(
            json.dumps({"timestamp": 0, "build_path": "/host-a", "digest": "same"}),
            encoding="utf-8",
        )
        right_repro.write_text(
            json.dumps({"timestamp": 1, "build_path": "C:\\host-b", "digest": "same"}),
            encoding="utf-8",
        )
        repro_policy = quorum_root / "repro-policy.json"
        repro_policy.write_text(
            json.dumps(
                {
                    "volatile_timestamps": ["/timestamp"],
                    "volatile_paths": ["/build_path"],
                }
            ),
            encoding="utf-8",
        )
        repro_command = [
            "repro-check",
            "--left",
            str(left_repro),
            "--right",
            str(right_repro),
        ]
        assert not cli_json(repro_command, expected=1)["equivalent"]
        assert cli_json([*repro_command, "--policy", str(repro_policy)])["equivalent"]
        for report_format in ("json", "markdown", "sarif", "html"):
            captured = io.StringIO()
            with redirect_stdout(captured):
                assert cli_main([*repro_command, "--format", report_format]) == 1
            if report_format == "html":
                assert "<script" not in captured.getvalue()
                assert "Content-Security-Policy" in captured.getvalue()
        assert compare_artifacts(wheel, wheel)["equivalent"]
        assert not compare_artifacts({"watermark_ber": 0}, {"watermark_ber": 0.1})[
            "equivalent"
        ]
        from aegismark.airgap_bundle import pack_airgap_bundle, verify_airgap_bundle
        from aegismark.crypto.asymmetric import canonical_json
        from aegismark.quorum import cosign_intoto
        from aegismark.sbom import attest_intoto
        from aegismark.trust_audit import audit_trust, render_trust_audit_sarif

        release_root = root / "airgap-release"
        release_root.mkdir()
        release_pdf = embed_pdf(
            make_minimal_pdf(), owner=owner, timestamp=0, signing_key=private
        )
        (release_root / "manual.pdf").write_bytes(release_pdf)
        for name, timestamp in (("linux.json", 1), ("windows.json", 2)):
            (release_root / name).write_bytes(
                canonical_json({"timestamp": timestamp, "payload": "same"})
            )
        release_sbom = attest_sbom(
            generate_sbom(release_root, name="Wheel release", timestamp=0),
            release_root,
            owner,
            signing_key=private,
            timestamp=0,
        )
        (release_root / "sbom.json").write_bytes(canonical_json(release_sbom))
        release_dsse = cosign_intoto(
            attest_intoto(release_sbom, private), witness_private, keyring=quorum_ring
        )
        (release_root / "witnesses.json").write_bytes(canonical_json(release_dsse))
        release_proof = create_redacted_proof(
            {"artifact_sha256": hashlib.sha256(release_pdf).hexdigest()},
            private,
            disclose=["/artifact_sha256"],
        )
        (release_root / "redacted.json").write_bytes(canonical_json(release_proof))
        release_repro = compare_artifacts(
            release_root / "linux.json",
            release_root / "windows.json",
            policy={"volatile_timestamps": ["/timestamp"]},
        )
        (release_root / "repro.json").write_bytes(canonical_json(release_repro))
        release_archive = root / "release.airgap.zip"
        release_packed = pack_airgap_bundle(
            release_root, release_archive, signing_key=private, keyring=quorum_ring
        )
        assert release_packed["verification"]["verification_passed"]
        assert verify_airgap_bundle(release_archive, keyring=quorum_ring)[
            "verification_passed"
        ]
        assert not verify_airgap_bundle(release_archive)["verification_passed"]
        assert cli_json(
            [
                "bundle",
                "verify-airgap",
                "--input",
                str(release_archive),
                "--keyring",
                str(quorum_ring.path),
            ]
        )["verification_passed"]
        hygiene = audit_trust(
            quorum_ring, receipts=[release_dsse], at_time=100, fail_on="error"
        )
        assert hygiene["audit_passed"]
        assert json.loads(render_trust_audit_sarif(hygiene))["version"] == "2.1.0"
        assert cli_json(
            [
                "trust",
                "audit",
                "--keyring",
                str(quorum_ring.path),
                "--receipt",
                str(release_root / "witnesses.json"),
                "--at-time",
                "100",
                "--fail-on",
                "error",
            ]
        )["audit_passed"]
        from aegismark.custody_chain import (
            ROLES,
            build_custody_chain,
            verify_custody_chain,
        )
        from aegismark.gate_compare import (
            compare_gate_reports,
            normalize_findings,
            sign_gate_waiver,
        )

        hashes = [
            hashlib.sha256(raw).hexdigest()
            for raw in (
                b"original dataset source",
                b"original model weights",
                release_pdf,
                canonical_json(release_sbom),
                canonical_json(release_dsse),
                canonical_json(release_proof),
                release_archive.read_bytes(),
            )
        ]
        stages = [
            {
                "stage_role": roles[0],
                "input_digests": [hashes[index]],
                "output_digests": [hashes[index + 1]],
            }
            for index, roles in enumerate(ROLES)
        ]
        ledger = build_custody_chain(
            stages,
            witness_private,
            chain_id="wheel-release",
            timestamp=0,
            keyring=quorum_ring,
        )
        assert verify_custody_chain(
            ledger,
            keyring=quorum_ring,
            expected_head_digest=ledger["head_digest"],
        )["verification_passed"]
        stages_path = quorum_root / "stages.json"
        stages_path.write_text(json.dumps(stages), encoding="utf-8")
        ledger_path = quorum_root / "custody.json"
        cli_json(
            [
                "chain",
                "build",
                "--input",
                str(stages_path),
                "--chain-id",
                "wheel-release",
                "--signing-key",
                str(witness_path),
                "--keyring",
                str(quorum_ring.path),
                "--output",
                str(ledger_path),
            ]
        )
        assert json.loads(ledger_path.read_bytes()) == ledger
        gate_baseline = {
            "kind": "aegismark-trust-audit",
            "audit_passed": True,
            "findings": [],
        }
        gate_candidate = {
            "kind": "aegismark-trust-audit",
            "audit_passed": False,
            "findings": [
                {
                    "rule_id": "wheel.review",
                    "severity": "warning",
                    "path": "model.bin",
                    "message": "review required",
                }
            ],
        }
        waiver = sign_gate_waiver(
            {
                "schema_version": 1,
                "kind": "aegismark-gate-waiver",
                "waiver_id": "WHEEL-001",
                "reason": "approved transition",
                "owner": "security",
                "reference": "WHEEL-001 approval",
                "finding_fingerprint": normalize_findings(gate_candidate)[0][
                    "fingerprint"
                ],
                "issued_at": 0,
                "expires_at": 10,
                "max_severity": "warning",
            },
            witness_private,
        )
        assert not compare_gate_reports(gate_baseline, gate_candidate)["gate_passed"]
        assert compare_gate_reports(
            gate_baseline,
            gate_candidate,
            waivers=[waiver],
            at_time=1,
            keyring=quorum_ring,
            require_signed_waivers=True,
        )["gate_passed"]
        baseline_path, candidate_path, waivers_path = (
            quorum_root / name
            for name in ("baseline.json", "candidate.json", "waivers.json")
        )
        for path, data in (
            (baseline_path, gate_baseline),
            (candidate_path, gate_candidate),
            (waivers_path, [waiver]),
        ):
            path.write_text(json.dumps(data), encoding="utf-8")
        gate_command = [
            "gate",
            "compare",
            "--baseline",
            str(baseline_path),
            "--candidate",
            str(candidate_path),
            "--fail-on-regression",
        ]
        assert not cli_json(gate_command, expected=1)["gate_passed"]
        assert cli_json(
            [
                *gate_command,
                "--waivers",
                str(waivers_path),
                "--at-time",
                "1",
                "--require-signed-waivers",
                "--keyring",
                str(quorum_ring.path),
            ]
        )["gate_passed"]
        for report_format in ("markdown", "sarif", "html"):
            for command, status in (
                (
                    [
                        "chain",
                        "verify",
                        "--input",
                        str(ledger_path),
                        "--keyring",
                        str(quorum_ring.path),
                    ],
                    0,
                ),
                (gate_command, 1),
            ):
                captured = io.StringIO()
                with redirect_stdout(captured):
                    assert cli_main([*command, "--format", report_format]) == status
                rendered = captured.getvalue()
                assert rendered
                if report_format == "html":
                    assert (
                        "<script" not in rendered
                        and "Content-Security-Policy" in rendered
                    )
                elif report_format == "sarif":
                    assert json.loads(rendered)["version"] == "2.1.0"
        expired = io.StringIO()
        with redirect_stdout(expired), redirect_stderr(expired):
            assert (
                cli_main(
                    [*gate_command, "--waivers", str(waivers_path), "--at-time", "10"]
                )
                == 2
            )
        changed_ledger = json.loads(json.dumps(ledger))
        changed_ledger["stages"][2]["output_digests"] = ["f" * 64]
        assert not verify_custody_chain(changed_ledger, keyring=quorum_ring)[
            "verification_passed"
        ]
        from aegismark.release_graph import (
            build_release_graph,
            render_release_graph_html,
            verify_release_graph,
        )
        from aegismark.trust_rotation_sim import (
            render_rotation_html,
            rotation_exit_code,
            simulate_rotation,
        )

        graph_nodes = [
            {
                "node_id": "source",
                "artifact_kind": "source-watermark",
                "artifact_sha256": "a" * 64,
                "dependencies": [],
            },
            {
                "node_id": "release",
                "artifact_kind": "release-artifact",
                "artifact_sha256": "b" * 64,
                "dependencies": [{"node_id": "source", "artifact_sha256": "a" * 64}],
            },
        ]
        release_graph = build_release_graph(
            graph_nodes,
            witness_private,
            graph_id="wheel-release",
            deliverables=["release"],
            keyring=quorum_ring,
        )
        graph_verdict = verify_release_graph(release_graph, keyring=quorum_ring)
        assert graph_verdict["verification_passed"]
        assert "<script" not in render_release_graph_html(graph_verdict)
        graph_file = quorum_root / "release-graph.json"
        graph_file.write_text(json.dumps(release_graph), encoding="utf-8")
        assert cli_json(
            [
                "release-graph",
                "verify",
                "--input",
                str(graph_file),
                "--keyring",
                str(quorum_ring.path),
            ]
        )["verification_passed"]
        rotation_before = Keyring.from_json(canonical_json(quorum_ring.to_dict()))
        from aegismark.fleet_benchmark import (
            compare_fleet_benchmarks,
            run_fleet_benchmark,
            verify_fleet_benchmark,
        )
        from aegismark.incident_trace import (
            incident_exit_code,
            render_incident_html,
            trace_incident,
        )

        fleet_receipt = run_fleet_benchmark(witness_private)
        assert len(fleet_receipt["rows"]) == 33
        assert verify_fleet_benchmark(fleet_receipt, keyring=rotation_before)
        assert compare_fleet_benchmarks(
            fleet_receipt, fleet_receipt, keyring=rotation_before
        )["comparison_passed"]
        incident_report = trace_incident(
            [
                {
                    "artifact_id": "graph",
                    "kind": "release-graph",
                    "document": release_graph,
                }
            ],
            [{"kind": "artifact_sha256", "value": "a" * 64}],
            keyring=rotation_before,
        )
        assert incident_report["impacted_release_artifacts"] == ["b" * 64]
        assert incident_exit_code(incident_report, True) == 1
        assert "<script" not in render_incident_html(incident_report)
        rotation_corpus = [
            {
                "artifact_id": "quorum",
                "kind": "quorum",
                "document": release_dsse,
                "quorum_policy": {"threshold": 2, "distinct_owners": True},
            },
            {
                "artifact_id": "graph",
                "kind": "release-graph",
                "document": release_graph,
            },
            {"artifact_id": "custody", "kind": "custody-chain", "document": ledger},
            {
                "artifact_id": "airgap",
                "kind": "airgap-bundle",
                "path": str(release_archive),
            },
        ]
        assert (
            simulate_rotation(rotation_before, quorum_ring, rotation_corpus)["summary"][
                "unaffected"
            ]
            == 4
        )
        quorum_ring.revoke_key(witness_public, "wheel witness revocation", timestamp=1)
        simulation = simulate_rotation(
            rotation_before,
            quorum_ring,
            rotation_corpus,
            public_keys=[public, witness_public],
        )
        assert simulation["summary"]["quorum_below_threshold"] == 2
        assert rotation_exit_code(simulation, True) == 1
        assert "<script" not in render_rotation_html(simulation)
        assert not verify_release_graph(
            release_graph, keyring=quorum_ring, public_keys=[witness_public]
        )["verification_passed"]
        assert not verify_custody_chain(
            ledger, keyring=quorum_ring, public_keys=[witness_public]
        )["verification_passed"]
        try:
            compare_gate_reports(
                gate_baseline,
                gate_candidate,
                waivers=[waiver],
                at_time=1,
                keyring=quorum_ring,
                public_keys=[witness_public],
            )
        except ValueError as exc:
            assert "revoked" in str(exc)
        else:
            raise AssertionError("revoked waiver signer accepted")
        assert not verify_airgap_bundle(
            release_archive, keyring=quorum_ring, public_keys=[public, witness_public]
        )["verification_passed"]
        revoked_audit = audit_trust(quorum_ring, receipts=[release_dsse], at_time=100)
        assert any(
            row["rule_id"] == "trust.revoked_reference"
            for row in revoked_audit["findings"]
        )
        assert not verify_redacted_proof(
            witnessed, keyring=quorum_ring, public_keys=[public, witness_public]
        )["verification_passed"]
        pins = [public, witness_public]
        assert not verify_quorum(
            endorsed, threshold=2, keyring=quorum_ring, public_keys=pins
        )["verification_passed"]
        assert verify_quorum(
            endorsed, threshold=1, keyring=quorum_ring, public_keys=pins
        )["verification_passed"]
        assert not verify_quorum(
            endorsed,
            threshold=1,
            keyring=quorum_ring,
            public_keys=pins,
            fail_on_revoked_cosigner=True,
        )["verification_passed"]
    assert modalities == {
        "image",
        "svg",
        "audio",
        "pdf",
        "source",
        "sbom",
        "bundle",
        *OFFICE_FORMATS,
    }
    origins = {
        name: module.__file__
        for name, module in sys.modules.items()
        if name == "aegismark" or name.startswith("aegismark.")
    }
    assert all(
        origin is not None and str(wheel) in origin for origin in origins.values()
    ), origins
    return {
        "version": aegismark.__version__,
        "wheel": wheel.name,
        "isolated": True,
        "all_aegismark_modules_from_wheel": True,
        "module_count": len(origins),
        "modalities": sorted(modalities),
        "pdf_algorithms": ["HMAC-SHA256", "Ed25519"],
        "jsonld_receipts_preserved": True,
        "packaged_studio_pdf_tab": True,
        "packaged_studio_office_tab": True,
        "packaged_studio_trust_tab": True,
        "doctor_all_probes_passed": True,
        "sarif_export_and_trust_mapping": True,
        "in_memory_checkpoint_and_inclusion": True,
        "production_stable_classifier": True,
        "office_algorithms": ["HMAC-SHA256", "Ed25519"],
        "audit_serial_parallel_identical": True,
        "tamper_rejected": True,
        "trust_rotation_revocation": True,
        "signed_transparency_checkpoint": True,
        "merkle_inclusion_and_rollback_checked": True,
        "portable_inclusion_and_consistency_exports": True,
        "junit_and_markdown_ci_exports": True,
        "packaged_offline_proof_inspector": "inspectMerkleProof"
        in files("aegismark.web").joinpath("studio.html").read_text(encoding="utf-8"),
        "spdx_license_metadata": True,
        "stream_algorithms": ["HMAC-SHA256", "Ed25519"],
        "stream_chunk_tamper_localized": True,
        "intoto_dsse_pin_and_keyring_verified": True,
        "executive_offline_html_cli": True,
        "dataset_sign_verify_all_formats_and_algorithms": True,
        "dataset_watermark_twenty_percent_subset": True,
        "policy_check_verified_sidecars": True,
        "audit_diff_regression_ci_exit": True,
        "capsule_both_algorithms_offline_verified": True,
        "sbom_diff_and_intoto_verified": True,
        "lineage_json_mermaid_dot_verified": True,
        "dataset_stream_both_algorithms_profile_and_localization": True,
        "offline_lineage_html_verified": True,
        "capsule_inventory_unverified_and_authenticated": True,
        "dsse_witness_cosign_exact_payload_and_prior_signatures": True,
        "quorum_distinct_owners_and_roles": True,
        "quorum_revocation_overrides_explicit_pins": True,
        "policy_matrix_multiple_profiles_and_evidence": True,
        "policy_matrix_json_markdown_sarif_offline_html": True,
        "selective_disclosure_hidden_claims_and_indexed_merkle_proofs": True,
        "redacted_ed25519_cosigning_and_revocation_over_pins": True,
        "redacted_dsse_structured_claims": True,
        "repro_explicit_normalization_and_strict_watermark_drift": True,
        "repro_json_markdown_sarif_script_free_html": True,
        "repro_packaged_wheel_members_compared": True,
        "trust_hygiene_ci_gate_sarif_and_revocation": True,
        "airgap_root_sbom_quorum_disclosure_and_replayed_repro": True,
        "airgap_external_revocation_overrides_bundled_snapshot": True,
        "custody_six_stage_ed25519_continuity_and_tamper": True,
        "custody_external_head_and_revocation_over_pins": True,
        "gate_regression_signed_waiver_expiry_and_ci_exit": True,
        "custody_gate_json_markdown_sarif_script_free_html": True,
        "release_dag_signed_edges_topology_and_revocation": True,
        "rotation_native_corpus_airgap_quorum_loss_and_ci_exit": True,
        "fleet_signed_ten_modality_matrix_and_authenticated_compare": True,
        "incident_native_digest_trace_and_impact_ci_gate": True,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path, nargs="?")
    args = parser.parse_args()
    wheel = args.wheel
    if wheel is None:
        candidates = list((Path(__file__).resolve().parents[1] / "dist").glob("*.whl"))
        if not candidates:
            parser.error("build a wheel first or provide DIST.whl")
        wheel = max(candidates, key=lambda path: path.stat().st_mtime_ns)
    print(json.dumps(smoke_wheel(wheel), sort_keys=True))


if __name__ == "__main__":
    main()
