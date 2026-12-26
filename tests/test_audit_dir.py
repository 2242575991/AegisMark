"""Deterministic mixed-modality audits, report escaping and CI policy flags."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from aegismark import audit
from aegismark.audio import embed_audio
from aegismark.audit import (
    MODALITIES,
    audit_directory,
    audit_exit_code,
    render_audit_html,
    render_audit_json,
    render_audit_markdown,
)
from aegismark.bundle import create_bundle
from aegismark.cli import main
from aegismark.code import embed_code, embed_text
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.image import BlindWatermarker
from aegismark.office import OFFICE_FORMATS, embed_office, make_minimal_office
from aegismark.pdf import embed_pdf, make_minimal_pdf
from aegismark.sbom import attest_sbom, generate_sbom
from aegismark.vector import embed_svg

KEY = "directory-audit-functional-secret"


@pytest.fixture(scope="module")
def mixed_directory(tmp_path_factory, samples, audio_wav) -> Path:
    root = tmp_path_factory.mktemp("mixed-audit")
    stream = io.BytesIO()
    BlindWatermarker(KEY).embed(samples["harbor"], "Publisher", timestamp=0).save(
        stream, format="PNG"
    )
    (root / "image.bin").write_bytes(stream.getvalue())
    for name, source in (
        (
            "source.bin",
            embed_code("VALUE = ['fixture']\n", KEY, "Publisher", timestamp=0),
        ),
        (
            "text.bin",
            embed_text("procedural fixture " * 100, KEY, "Publisher", timestamp=0),
        ),
        (
            "svg.bin",
            embed_svg(
                '<svg><rect width="10" height="10"/></svg>',
                KEY,
                "Publisher",
                timestamp=0,
            ),
        ),
    ):
        (root / name).write_text(source, encoding="utf-8")
    (root / "pdf.bin").write_bytes(
        embed_pdf(make_minimal_pdf(), KEY, "Publisher", timestamp=0)
    )
    for format in OFFICE_FORMATS:
        (root / (format + ".bin")).write_bytes(
            embed_office(make_minimal_office(format), KEY, "Publisher", timestamp=0)
        )
    audio = embed_audio(audio_wav, KEY, "Publisher", timestamp=0)
    (root / "audio.bin").write_bytes(audio.wav_bytes)
    (root / "audio.bin.aegismark.json").write_text(
        json.dumps(audio.receipt), encoding="utf-8"
    )
    inventory = root / "inventory"
    inventory.mkdir()
    (inventory / "asset.txt").write_text(
        embed_text("inventory fixture " * 100, KEY, "Publisher", timestamp=0),
        encoding="utf-8",
    )
    (root / "sbom.bin").write_text(
        json.dumps(
            attest_sbom(
                generate_sbom(inventory, timestamp=0),
                inventory,
                "Publisher",
                secret=KEY,
                timestamp=0,
            )
        ),
        encoding="utf-8",
    )
    create_bundle(
        inventory,
        "Publisher",
        secret=KEY,
        timestamp=0,
        output=inventory / "bundle.json",
    )
    return root


@pytest.mark.parametrize("workers", [1, 2, 4, 8])
def test_audit_covers_all_ten_modalities_with_content_detection(
    mixed_directory, workers
) -> None:
    result = audit_directory(mixed_directory, KEY, workers=workers)
    assert set(result["summary"]["modalities"]) == set(MODALITIES)
    assert all(row["verified"] >= 1 for row in result["summary"]["modalities"].values())
    assert result["summary"]["status_counts"]["verified"] == 12
    assert result["summary"]["status_counts"]["skipped"] == 1
    assert (
        result["summary"]["verified_coverage"] == 1.0 and result["summary"]["compliant"]
    )
    assert [row["path"] for row in result["files"]] == sorted(
        row["path"] for row in result["files"]
    )
    assert all(not Path(row["path"]).is_absolute() for row in result["files"])
    for row in result["files"]:
        if "inspection" in row:
            assert row["inspection"]["path"] == row["path"]
    assert (
        audit_exit_code(
            result,
            fail_on_unsigned=True,
            fail_on_tampered=True,
            fail_on_unverified=True,
        )
        == 0
    )


def test_audit_parallel_and_serial_reports_are_byte_identical(mixed_directory) -> None:
    serial = audit_directory(mixed_directory, KEY, workers=1)
    parallel = audit_directory(mixed_directory, KEY, workers=4)
    assert render_audit_json(serial) == render_audit_json(parallel)
    assert render_audit_html(serial) == render_audit_html(parallel)
    assert render_audit_markdown(serial) == render_audit_markdown(parallel)
    assert "directory-audit-functional-secret" not in render_audit_json(serial)


@pytest.mark.parametrize("format", OFFICE_FORMATS)
@pytest.mark.parametrize("state", ["verified", "unsigned", "tampered", "unverified"])
def test_audit_office_statuses_and_trust(tmp_path, format, state) -> None:
    private, public, _ = generate_ed25519_keypair()
    raw = make_minimal_office(format)
    if state != "unsigned":
        raw = embed_office(raw, owner="Publisher", signing_key=private, timestamp=0)
    if state == "tampered":
        from aegismark.office import ooxml_watermark as office

        parts, _, _ = office._unpack(raw)
        parts["new.bin"] = b"new"
        import zipfile

        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            for name, data in parts.items():
                archive.writestr(name, data)
        raw = stream.getvalue()
    (tmp_path / (format + ".dat")).write_bytes(raw)
    report = audit_directory(
        tmp_path, public_key=None if state == "unverified" else public
    )
    assert report["files"][0]["status"] == state
    assert report["summary"]["status_counts"][state] == 1
    assert report["summary"]["verified_coverage"] == float(state == "verified")


@pytest.mark.parametrize(
    "secret,status", [(KEY, "verified"), ("wrong", "tampered"), (None, "unverified")]
)
def test_audit_hmac_missing_and_wrong_key(tmp_path, secret, status) -> None:
    (tmp_path / "document.docx").write_bytes(
        embed_office(make_minimal_office(), KEY, "Publisher", timestamp=0)
    )
    report = audit_directory(tmp_path, secret)
    assert report["files"][0]["status"] == status


@pytest.mark.parametrize("status", audit.STATUSES)
@pytest.mark.parametrize(
    "flag", ["fail_on_tampered", "fail_on_unsigned", "fail_on_unverified"]
)
def test_audit_ci_flags_are_independent(status, flag) -> None:
    counts = {name: int(name == status) for name in audit.STATUSES}
    report = {"summary": {"status_counts": counts}}
    expected = 2 if status == "error" else int(flag == "fail_on_" + status)
    assert audit_exit_code(report, **{flag: True}) == expected


@pytest.mark.parametrize("workers", [0, -1, 33, True, 1.5, "4"])
def test_audit_rejects_invalid_worker_count(tmp_path, workers) -> None:
    with pytest.raises(ValueError, match="workers"):
        audit_directory(tmp_path, workers=workers)


@pytest.mark.parametrize("excludes", ["*.txt", [""], [None]])
def test_audit_rejects_invalid_exclude_values(tmp_path, excludes) -> None:
    with pytest.raises(ValueError, match="excludes"):
        audit_directory(tmp_path, excludes=excludes)


def test_audit_missing_file_and_empty_roots(tmp_path) -> None:
    with pytest.raises(ValueError, match="directory"):
        audit_directory(tmp_path / "missing")
    path = tmp_path / "file.txt"
    path.write_text("fixture", encoding="utf-8")
    with pytest.raises(ValueError, match="directory"):
        audit_directory(path)
    path.unlink()
    report = audit_directory(tmp_path)
    assert report["summary"]["total_files"] == 0
    assert report["summary"]["verified_coverage"] == 0.0
    assert audit_exit_code(report, fail_on_unsigned=True) == 0
    assert "0.00%" in render_audit_html(report)


@pytest.mark.parametrize(
    "patterns,remaining",
    [
        ([], ["nested/keep.txt", "nested/omit.tmp", "root.txt"]),
        (["*.tmp"], ["nested/keep.txt", "root.txt"]),
        (["**/*.txt"], ["nested/omit.tmp"]),
        (["nested/**"], ["root.txt"]),
    ],
)
def test_audit_recursion_and_exclusions(tmp_path, patterns, remaining) -> None:
    for name in (
        "root.txt",
        "nested/keep.txt",
        "nested/omit.tmp",
        ".git/private",
        ".venv/private",
        "__pycache__/cache",
    ):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("ordinary unsigned words", encoding="utf-8")
    report = audit_directory(tmp_path, KEY, excludes=patterns)
    assert [row["path"] for row in report["files"]] == remaining


def test_audit_unreadable_and_unsupported_files_are_not_unsigned(
    tmp_path, monkeypatch
) -> None:
    (tmp_path / "unknown.bin").write_bytes(b"\0\xff")
    assert audit_directory(tmp_path)["files"][0]["status"] == "unsupported"

    def unreadable(*args, **kwargs):
        raise PermissionError("fixture read denied")

    monkeypatch.setattr(audit, "inspect_artifact", unreadable)
    report = audit_directory(tmp_path)
    assert report["files"][0]["status"] == "error" and audit_exit_code(report) == 2


def test_audit_does_not_follow_links(tmp_path, monkeypatch) -> None:
    (tmp_path / "linked.docx").write_bytes(b"must never be read")
    monkeypatch.setattr(audit, "_is_link", lambda path: path.name.startswith("linked"))

    def do_not_read(*args, **kwargs):
        pytest.fail("symbolic link was inspected")

    monkeypatch.setattr(audit, "inspect_artifact", do_not_read)
    result = audit_directory(tmp_path)
    assert result["files"][0]["status"] == "skipped"


@pytest.mark.parametrize("channel", ["image", "source", "svg", "audio"])
def test_key_dependent_absence_is_unverified_without_a_secret(channel) -> None:
    report = {"modality": channel, "verification_passed": False, "detected": False}
    assert audit._status(report, None) == "unverified"
    assert audit._status(report, KEY) == "unsigned"


def test_audit_report_escaping_and_embedded_evidence(tmp_path) -> None:
    (tmp_path / "asset.txt").write_text("unsigned fixture", encoding="utf-8")
    report = audit_directory(tmp_path, KEY)
    report["files"][0].update(
        path="<img onerror='x'>|`\nasset", reason="</script><script>bad()</script>"
    )
    html = render_audit_html(report)
    markdown = render_audit_markdown(report)
    assert "<img onerror" not in html and "<script>bad()" not in html
    assert "&lt;img" in html and "&#124;" in markdown and "&#96;" in markdown
    embedded = html.split('<script id="audit-data" type="application/json">')[1].split(
        "</script>"
    )[0]
    assert json.loads(embedded) == report
    assert json.loads(render_audit_json(report)) == report


@pytest.mark.parametrize("format", ["json", "html", "markdown"])
@pytest.mark.parametrize("output_file", [True, False])
def test_audit_cli_all_formats_and_unsigned_exit(
    tmp_path, capsys, format, output_file
) -> None:
    (tmp_path / "unsigned.docx").write_bytes(make_minimal_office())
    target = tmp_path / (
        "audit." + {"json": "json", "html": "html", "markdown": "md"}[format]
    )
    args = ["audit-dir", str(tmp_path), "--format", format, "--fail-on-unsigned"]
    if output_file:
        args.extend(["--output", str(target)])
    assert main(args) == 1
    captured = capsys.readouterr()
    rendered = target.read_text(encoding="utf-8") if output_file else captured.out
    if format == "json":
        assert json.loads(rendered)["summary"]["status_counts"]["unsigned"] == 1
    elif format == "html":
        assert rendered.startswith("<!doctype html>")
    else:
        assert rendered.startswith("# AegisMark directory audit")
    if output_file:
        assert main(args) == 1
        capsys.readouterr()
        assert rendered == target.read_text(encoding="utf-8")


def test_audit_cli_tampered_failures_and_input_errors(tmp_path, capsys) -> None:
    path = tmp_path / "marked.pdf"
    path.write_bytes(
        embed_pdf(make_minimal_pdf(), KEY, "Publisher", timestamp=0) + b"edit"
    )
    assert (
        main(["audit-dir", str(tmp_path), "--secret", KEY, "--fail-on-tampered"]) == 1
    )
    assert json.loads(capsys.readouterr().out)["files"][0]["status"] == "tampered"
    assert main(["audit-dir", str(tmp_path), "--workers", "0"]) == 2
    assert "workers" in json.loads(capsys.readouterr().err)["error"]
    assert main(["audit-dir", str(tmp_path / "missing")]) == 2
    assert "directory" in json.loads(capsys.readouterr().err)["error"]


def test_audit_cli_cannot_overwrite_verification_key(tmp_path, capsys) -> None:
    key = tmp_path / "key.txt"
    key.write_text(KEY, encoding="utf-8")
    assert (
        main(
            [
                "audit-dir",
                str(tmp_path),
                "--secret-file",
                str(key),
                "--output",
                str(key),
            ]
        )
        == 2
    )
    assert "key files" in json.loads(capsys.readouterr().err)["error"]
    assert key.read_text(encoding="utf-8") == KEY
